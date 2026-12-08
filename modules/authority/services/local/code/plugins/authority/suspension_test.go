package authority_test

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	core "github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"

	"gateway/pkg/business/testkit"
	authorityv1 "gateway/pkg/gen/host/authority/v1"
	authorityplugin "gateway/plugins/authority"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

// The kill switch crosses the wire: an administrator's bearer suspends a
// member, who is then refused at Issue and at Check with the suspension's own
// reason; the history answers who, when and why; Resume restores. An
// organisation is the host operator's alone, who is no caller of the
// interface.
func TestSuspendAndResumeCrossTheWire(t *testing.T) {
	k := testkit.New(t)
	server := grpc.NewServer()
	(&authorityplugin.Plugin{Issuer: k.Issuer}).RegisterGRPC(server)
	listener := bufconn.Listen(1 << 20)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := authorityv1.NewAuthorityServiceClient(conn)
	bearer := func(token string) context.Context {
		t.Helper()
		session, err := k.State.SignIn(token)
		if err != nil {
			t.Fatal(err)
		}
		return metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+session.ID))
	}
	alex, maya := bearer("fixture-alex"), bearer("fixture-maya")
	issue := func() (*authorityv1.IssueResponse, error) {
		return client.Issue(maya, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "records"})
	}
	held, err := issue()
	if err != nil {
		t.Fatal(err)
	}
	check := func() error {
		_, err := client.Check(context.Background(), &authorityv1.CheckRequest{Token: held.GetToken(), Audience: "records"})
		return err
	}
	suspended := func(what string, err error) {
		t.Helper()
		if status.Code(err) != codes.PermissionDenied || !strings.Contains(status.Convert(err).Message(), domain.SuspendedReason+"person maya in organization acme is suspended") ||
			strings.Contains(status.Convert(err).Message(), "an incident") {
			t.Fatalf("%s: %v", what, err)
		}
	}
	subject := &authorityv1.SuspensionSubject{Kind: authorityv1.SuspensionSubjectKind_SUSPENSION_SUBJECT_KIND_PERSON, Id: "maya"}

	if _, err := client.Suspend(context.Background(), &authorityv1.SuspendRequest{Subject: subject, Reason: "an incident"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("a suspension with no signed-in person: %v", err)
	}
	if _, err := client.Suspend(maya, &authorityv1.SuspendRequest{Subject: &authorityv1.SuspensionSubject{Kind: subject.GetKind(), Id: "remi"}, Reason: "an incident"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("a member who does not administer suspends: %v", err)
	}
	placed, err := client.Suspend(alex, &authorityv1.SuspendRequest{Subject: subject, Reason: "an incident"})
	if err != nil {
		t.Fatal(err)
	}
	su := placed.GetSuspension()
	if su.GetSuspensionId() == "" || !su.GetStanding() || su.GetSuspendedBy() != "alex" || su.GetSuspendedByHost() || su.GetReason() != "an incident" ||
		su.GetSuspendedAtUnix() != k.Now.Unix() || su.GetSubject().GetOrganizationId() != "acme" || su.GetSubject().GetId() != "maya" ||
		su.GetSubject().GetKind() != subject.GetKind() || su.GetResumedAtUnix() != 0 {
		t.Fatalf("placed %+v", su)
	}
	_, err = issue()
	suspended("issue while suspended", err)
	suspended("check while suspended", check())

	lifted, err := client.Resume(alex, &authorityv1.ResumeRequest{Subject: subject, Reason: "cleared"})
	if err != nil {
		t.Fatal(err)
	}
	if got := lifted.GetSuspension(); got.GetSuspensionId() != su.GetSuspensionId() || got.GetStanding() || got.GetResumedBy() != "alex" || got.GetResumeReason() != "cleared" || got.GetResumedAtUnix() == 0 {
		t.Fatalf("lifted %+v", got)
	}
	if err := check(); err != nil {
		t.Fatalf("lifting did not restore the capability issued before: %v", err)
	}
	if _, err := issue(); err != nil {
		t.Fatalf("lifting did not restore issuance: %v", err)
	}

	// An organisation is the operator's: refused on the wire, placed through
	// the host, and not an administrator's to lift.
	organisation := &authorityv1.SuspensionSubject{Kind: authorityv1.SuspensionSubjectKind_SUSPENSION_SUBJECT_KIND_ORGANIZATION, Id: "acme"}
	if _, err := client.Suspend(alex, &authorityv1.SuspendRequest{Subject: organisation, Reason: "an incident"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("an administrator suspends their organisation: %v", err)
	}
	operator := core.SuspendRequest{Kind: domain.SubjectOrganization, Subject: "acme", Reason: "an incident"}
	if _, err := k.State.Service().SuspendAsHost(context.Background(), "operator", operator); err != nil {
		t.Fatal(err)
	}
	if err := check(); status.Code(err) != codes.PermissionDenied || !strings.Contains(status.Convert(err).Message(), domain.SuspendedReason+"organization acme is suspended") {
		t.Fatalf("check in a suspended organisation: %v", err)
	}
	if _, err := client.Resume(alex, &authorityv1.ResumeRequest{Subject: organisation}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("an administrator lifts their organisation's suspension: %v", err)
	}
	if _, err := k.State.Service().ResumeAsHost(context.Background(), "operator", operator); err != nil {
		t.Fatal(err)
	}

	listed, err := client.ListSuspensions(alex, &authorityv1.ListSuspensionsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	history := listed.GetSuspensions()
	if len(history) != 2 || history[0].GetSuspensionId() != su.GetSuspensionId() || history[0].GetStanding() || history[1].GetStanding() ||
		history[1].GetSubject().GetKind() != organisation.GetKind() || !history[1].GetSuspendedByHost() || history[1].GetSuspendedBy() != "operator" || !history[1].GetResumedByHost() {
		t.Fatalf("the history is %+v", history)
	}
	if _, err := client.ListSuspensions(maya, &authorityv1.ListSuspensionsRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("a member who does not administer reads the history: %v", err)
	}
}

// A suspended person is given no session, and neither is a member of a
// suspended organisation; lifting restores sign-in.
func TestASuspendedPersonIsRefusedASession(t *testing.T) {
	for name, r := range map[string]core.SuspendRequest{
		"the person":       {Kind: domain.SubjectPerson, Subject: "maya", Organization: "acme", Reason: "an incident"},
		"her organisation": {Kind: domain.SubjectOrganization, Subject: "acme", Reason: "an incident"},
	} {
		t.Run(name, func(t *testing.T) {
			k := testkit.New(t)
			if _, err := k.State.SignIn("fixture-maya"); err != nil {
				t.Fatal(err)
			}
			if _, err := k.State.Service().SuspendAsHost(context.Background(), "operator", r); err != nil {
				t.Fatal(err)
			}
			if _, err := k.State.SignIn("fixture-maya"); !errors.Is(err, domain.ErrSuspended) || status.Code(authorityplugin.Status(err)) != codes.PermissionDenied {
				t.Fatalf("a suspended person signed in: %v", err)
			}
			if _, err := k.State.Service().ResumeAsHost(context.Background(), "operator", r); err != nil {
				t.Fatal(err)
			}
			if _, err := k.State.SignIn("fixture-maya"); err != nil {
				t.Fatalf("lifting did not restore sign-in: %v", err)
			}
		})
	}
}
