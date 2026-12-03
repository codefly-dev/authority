package issuer_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
	"github.com/codefly-dev/core/workcontext/conformance"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"gateway/pkg/business/issuer"
	"gateway/pkg/business/state"
	"gateway/pkg/business/testkit"
	authorityv1 "gateway/pkg/gen/host/authority/v1"
)

// --- the proto moved without moving a byte ------------------------------------

func TestEveryCoreFixturePayloadIsByteIdenticalThroughOurMessage(t *testing.T) {
	fixtures, err := workcontext.Fixtures(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, f := range fixtures {
		payload, _, ok := strings.Cut(f.Token, ".")
		if !ok {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(payload)
		if err != nil {
			continue // a fixture built to be undecodable
		}
		ours := &authorityv1.WorkContextV1{}
		if err := proto.Unmarshal(raw, ours); err != nil {
			continue // likewise
		}
		again, err := proto.MarshalOptions{Deterministic: true}.Marshal(ours)
		if err != nil {
			t.Fatal(err)
		}
		theirs := &basev1.WorkContextV1{}
		if err := proto.Unmarshal(raw, theirs); err != nil {
			continue
		}
		canonical, _ := proto.MarshalOptions{Deterministic: true}.Marshal(theirs)
		if string(again) != string(canonical) {
			t.Fatalf("fixture %q: our bytes differ from core's", f.Name)
		}
		checked++
	}
	if checked < 5 {
		t.Fatalf("only %d fixtures round-tripped; the kit should give more", checked)
	}
}

func TestOurDescriptorsNameTheSameFieldsAndNumbersAsCore(t *testing.T) {
	pairs := []struct {
		ours, theirs protoreflect.MessageDescriptor
	}{
		{(&authorityv1.WorkContextV1{}).ProtoReflect().Descriptor(), (&basev1.WorkContextV1{}).ProtoReflect().Descriptor()},
		{(&authorityv1.WorkSealV1{}).ProtoReflect().Descriptor(), (&basev1.WorkSealV1{}).ProtoReflect().Descriptor()},
		{(&authorityv1.WorkOperationBindingV1{}).ProtoReflect().Descriptor(), (&basev1.WorkOperationBindingV1{}).ProtoReflect().Descriptor()},
		{(&authorityv1.WorkScopeV1{}).ProtoReflect().Descriptor(), (&basev1.WorkScopeV1{}).ProtoReflect().Descriptor()},
		{(&authorityv1.WorkActorV1{}).ProtoReflect().Descriptor(), (&basev1.WorkActorV1{}).ProtoReflect().Descriptor()},
		{(&authorityv1.WorkGrantHopV1{}).ProtoReflect().Descriptor(), (&basev1.WorkGrantHopV1{}).ProtoReflect().Descriptor()},
		{(&authorityv1.WorkApproverV1{}).ProtoReflect().Descriptor(), (&basev1.WorkApproverV1{}).ProtoReflect().Descriptor()},
		{(&authorityv1.ApprovalRequiredV1{}).ProtoReflect().Descriptor(), (&basev1.ApprovalRequiredV1{}).ProtoReflect().Descriptor()},
	}
	for _, p := range pairs {
		if p.ours.Fields().Len() != p.theirs.Fields().Len() {
			t.Fatalf("%s: %d fields here, %d in core", p.ours.Name(), p.ours.Fields().Len(), p.theirs.Fields().Len())
		}
		for i := 0; i < p.ours.Fields().Len(); i++ {
			a, b := p.ours.Fields().Get(i), p.theirs.Fields().Get(i)
			if a.Name() != b.Name() || a.Number() != b.Number() || a.Kind() != b.Kind() || a.Cardinality() != b.Cardinality() {
				t.Fatalf("%s: field %d is %s/%d/%s here and %s/%d/%s in core", p.ours.Name(), i, a.Name(), a.Number(), a.Kind(), b.Name(), b.Number(), b.Kind())
			}
		}
	}
}

// --- the kit, against the verifier Check is built on ---------------------------

func TestCoreConformanceKitPassesThroughCheckShapedVerification(t *testing.T) {
	// Check is core's Verifier with our sources. The kit pins its own sources;
	// run it against a verifier built exactly as Check builds one, so a change
	// in how Check wires the verifier fails here before it fails on a laptop.
	settings := conformance.New(time.Now())
	verifier := &workcontext.Verifier{
		Issuer: settings.Issuer, Audience: settings.Audience, Keys: settings.PublicKeys(),
		Revisions: settings.Revisions, Replay: settings.Replay, Seals: settings.Seals, Grants: settings.Grants,
		Now: settings.Now, TrustTheConformanceFixtureKey: settings.TrustTheConformanceFixtureKey,
	}
	conformance.RunWith(t, settings, func(ctx context.Context, token string) error {
		_, err := verifier.Verify(ctx, token)
		return err
	})
}

// --- the shapes ------------------------------------------------------------------

// person signs a fixture person in and returns a context carrying their session,
// as the transport does from the bearer on a call.
func person(t *testing.T, k *testkit.Kit, token string) context.Context {
	t.Helper()
	sess, err := k.State.SignIn(token)
	if err != nil {
		t.Fatal(err)
	}
	return issuer.WithSession(context.Background(), sess.ID)
}

func scopes(sc ...*basev1.WorkScopeV1) []*authorityv1.WorkScopeV1 {
	var out []*authorityv1.WorkScopeV1
	for _, s := range sc {
		out = append(out, &authorityv1.WorkScopeV1{ResourceKind: s.ResourceKind, Actions: s.Actions, ResourceIds: s.ResourceIds})
	}
	return out
}

func TestAPersonIsIssuedWhatHerRolesHoldAtTheAudienceAndNoMore(t *testing.T) {
	k := testkit.New(t)
	maya := person(t, k, "fixture-maya")
	out, err := k.Issuer.Issue(maya, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "records",
	})
	if err != nil {
		t.Fatal(err)
	}
	wc := out.GetContext()
	if wc.GetOwnerPrincipalId() != "maya" || wc.GetTenantId() != "acme" || wc.GetAudience() != "records" {
		t.Fatalf("context = %v", wc)
	}
	// Maya is the user of the records page: she reads its records, their
	// types and its collections, each as the whole kind, since a role names no
	// resource.
	got := map[string]string{}
	for _, sc := range wc.GetAuthorityScopes() {
		got[sc.GetResourceKind()] = strings.Join(sc.GetActions(), ",")
		if len(sc.GetResourceIds()) != 0 {
			t.Fatalf("the token names no resource: %v", sc)
		}
	}
	if len(got) != 3 || got["records.records"] != "read" || got["records.types"] != "read" || got["records.collection"] != "read" {
		t.Fatalf("the user's scopes = %v", wc.GetAuthorityScopes())
	}
	if wc.GetSeal().GetInstallationId() != state.InstallationID("acme", "records") {
		t.Fatalf("sealed to %q", wc.GetSeal().GetInstallationId())
	}
	if wc.GetAttributionTeamIds()[0] != "finance" {
		t.Fatalf("teams = %v", wc.GetAttributionTeamIds())
	}
	// Asking beyond the role is refused, not narrowed silently.
	_, err = k.Issuer.Issue(maya, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "records",
		Scopes: scopes(testkit.Scope("records.records", "write")),
	})
	if !errors.Is(err, issuer.ErrRefused) {
		t.Fatalf("beyond the role: %v", err)
	}
	// Asking a subset is honoured.
	remi := person(t, k, "fixture-remi")
	out, err = k.Issuer.Issue(remi, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "records",
		Scopes: scopes(testkit.Scope("records.records", "read")),
	})
	if err != nil || len(effectiveScopes(out.GetContext())) != 1 || actions(out.GetContext(), "records.records") != "read" {
		t.Fatalf("subset: %v %v", err, out.GetContext().GetAuthorityScopes())
	}
}

// Documents declares no roles, so nobody's own session holds anything there,
// the organisation's administrators' included, whatever is asked. Its data
// is reached through a role on an installation that binds it.
func TestNobodysOwnSessionHoldsAnythingAtAModuleThatDeclaresNoRoles(t *testing.T) {
	k := testkit.New(t)
	for _, tc := range []struct{ token, kind, action string }{
		{"fixture-maya", "documents", "read"}, {"fixture-remi", "documents", "write"},
		{"fixture-alex", "documents", "ingest"}, {"fixture-alex", "documents.collection", "admin"},
		{"fixture-zoe", "documents", "write"},
	} {
		for _, ask := range [][]*authorityv1.WorkScopeV1{nil, scopes(testkit.Scope(tc.kind, tc.action))} {
			_, err := k.Issuer.Issue(person(t, k, tc.token), &authorityv1.IssueRequest{
				As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "documents", Scopes: ask})
			if !errors.Is(err, issuer.ErrRefused) || !strings.Contains(err.Error(), "documents declares no roles") {
				t.Fatalf("%s at documents asking %v: %v", tc.token, ask, err)
			}
		}
	}
}

func TestAPersonHoldsNothingAtAPageTheyHoldNoRoleOn(t *testing.T) {
	k := testkit.New(t)
	maya := person(t, k, "fixture-alex") // administers acme; seated on no page
	_, err := k.Issuer.Issue(maya, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "model",
	})
	if !errors.Is(err, issuer.ErrRefused) {
		t.Fatalf("model: %v", err)
	}
}

func TestAnUncomposedAudienceIsRefusedByName(t *testing.T) {
	k := testkit.New(t)
	maya := person(t, k, "fixture-maya")
	_, err := k.Issuer.Issue(maya, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "modelservice",
	})
	if !errors.Is(err, state.ErrUnknown) || !strings.Contains(err.Error(), `"modelservice"`) {
		t.Fatalf("the audience typo of this week: %v", err)
	}
}

func TestCheckAcceptsForTheAudienceAndRefusesForAnother(t *testing.T) {
	k := testkit.New(t)
	ctx := context.Background()
	maya := person(t, k, "fixture-maya")
	out, err := k.Issuer.Issue(maya, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "records"})
	if err != nil {
		t.Fatal(err)
	}
	checked, err := k.Issuer.Check(ctx, out.GetToken(), "records", "")
	if err != nil || checked.GetContext().GetOwnerPrincipalId() != "maya" || checked.GetAuthorizationRevision() == 0 {
		t.Fatalf("check: %v %v", err, checked)
	}
	if _, err := k.Issuer.Check(ctx, out.GetToken(), "model", ""); !errors.Is(err, workcontext.ErrInvalid) {
		t.Fatalf("another audience: %v", err)
	}
	if _, err := k.Issuer.Check(ctx, out.GetToken()+"x", "records", ""); err == nil {
		t.Fatal("a tampered token verified")
	}
	if _, err := k.Issuer.Check(ctx, out.GetToken(), "", ""); !errors.Is(err, issuer.ErrRefused) {
		t.Fatalf("a check without an audience: %v", err)
	}
}

func TestAnUninstallRefusesAnOutstandingTokenOnTheNextCheck(t *testing.T) {
	k := testkit.New(t)
	ctx := context.Background()
	wiki, _ := k.State.Installation(state.InstallationID("acme", "wiki"))
	out, err := k.Issuer.Issue(ctx, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_Installation{Installation: &authorityv1.InstallationRef{InstallationId: wiki.ID}}, Actor: &authorityv1.WorkloadCredential{Credential: k.Credential(t, wiki.Target)}, Audience: "wiki",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Issuer.Check(ctx, out.GetToken(), "wiki", ""); err != nil {
		t.Fatalf("before: %v", err)
	}
	if err := k.State.UninstallAsHost(wiki.ID); err != nil {
		t.Fatal(err)
	}
	_, err = k.Issuer.Check(ctx, out.GetToken(), "wiki", "")
	if err == nil || !(errors.Is(err, workcontext.ErrRevoked) || errors.Is(err, workcontext.ErrNoSeal)) {
		t.Fatalf("after the uninstall: %v", err)
	}
}

func TestAPendingInstallationIsIssuedNothing(t *testing.T) {
	k := testkit.New(t)
	ctx := context.Background()
	k.State.OnInstall(func(context.Context, state.Installation) error { return errors.New("not yet") })
	if _, err := k.State.ApplyManifest(testkit.Proposals(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := k.State.InstallAsHost(ctx, "acme", "proposals", "", "alex"); err == nil {
		t.Fatal("the install step failed; Install must say so")
	}
	_, err := k.Issuer.Issue(ctx, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_Installation{Installation: &authorityv1.InstallationRef{InstallationId: state.InstallationID("acme", "proposals")}}, Actor: &authorityv1.WorkloadCredential{Credential: k.Credential(t, "proposals")}, Audience: "documents",
	})
	if err == nil || !strings.Contains(err.Error(), "pending") {
		t.Fatalf("pending installation: %v", err)
	}
}

func TestAWorkloadIsIssuedItsBindingsHeadlessScopesForTheBindingsAudience(t *testing.T) {
	k := testkit.New(t)
	ctx := context.Background()
	cred := k.Credential(t, "documents")
	out, err := k.Issuer.Issue(ctx, &authorityv1.IssueRequest{
		As:       &authorityv1.IssueRequest_Workload{Workload: &authorityv1.WorkloadCredential{Credential: cred}},
		Audience: "model", OrganizationId: "acme", OperationBindingId: "model",
	})
	if err != nil {
		t.Fatal(err)
	}
	wc := out.GetContext()
	if wc.GetOwnerPrincipalId() != "documents" || wc.GetOwnerPrincipalKind() != "service" || wc.GetAudience() != "model" {
		t.Fatalf("context = %v", wc)
	}
	if wc.GetOperationBinding().GetBindingId() != "acme/documents/model" {
		t.Fatalf("binding = %v", wc.GetOperationBinding())
	}
	if _, err := k.Issuer.Check(ctx, out.GetToken(), "model", ""); err != nil {
		t.Fatalf("model refuses documents' own context: %v", err)
	}
	// The refusals a module hits today, each by name.
	cases := []struct {
		name string
		req  *authorityv1.IssueRequest
		want error
		text string
	}{
		{"undeclared binding", &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Workload{Workload: &authorityv1.WorkloadCredential{Credential: cred}}, Audience: "model", OrganizationId: "acme", OperationBindingId: "tracing"}, workcontext.ErrNoBinding, "operation binding"},
		{"binding addressed elsewhere", &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Workload{Workload: &authorityv1.WorkloadCredential{Credential: cred}}, Audience: "documents", OrganizationId: "acme", OperationBindingId: "model"}, issuer.ErrRefused, "addressed to model"},
		{"beyond headless", &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Workload{Workload: &authorityv1.WorkloadCredential{Credential: cred}}, Audience: "model", OrganizationId: "acme", OperationBindingId: "model", Scopes: scopes(testkit.Scope("modelservice.profiles", "admin"))}, issuer.ErrRefused, "beyond"},
		{"no organisation", &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Workload{Workload: &authorityv1.WorkloadCredential{Credential: cred}}, Audience: "model", OperationBindingId: "model"}, issuer.ErrRefused, "organization"},
		{"not the launcher's credential", &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Workload{Workload: &authorityv1.WorkloadCredential{Credential: "x.y"}}, Audience: "model", OrganizationId: "acme", OperationBindingId: "model"}, state.ErrForbidden, "workload credential"},
	}
	for _, c := range cases {
		_, err := k.Issuer.Issue(ctx, c.req)
		if !errors.Is(err, c.want) || !strings.Contains(err.Error(), c.text) {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
}

func TestAWorkloadInfersOnlyOneActiveInstallingOrganization(t *testing.T) {
	for _, tc := range []struct {
		name         string
		revoke       []string
		organization string
		reason       string
	}{
		{"one active organization", []string{"globex"}, "acme", ""},
		{"other active organization", []string{"acme"}, "globex", ""},
		{"ambiguous", nil, "", "ambiguous"},
		{"none", []string{"acme", "globex"}, "", "no active installation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := testkit.New(t)
			for _, org := range tc.revoke {
				if err := k.State.UninstallAsHost(state.InstallationID(org, "documents")); err != nil {
					t.Fatal(err)
				}
			}
			out, err := k.Issuer.Issue(context.Background(), &authorityv1.IssueRequest{
				As:                 &authorityv1.IssueRequest_Workload{Workload: &authorityv1.WorkloadCredential{Credential: k.Credential(t, "documents")}},
				OperationBindingId: "model",
			})
			if tc.reason != "" {
				if !errors.Is(err, issuer.ErrRefused) || !strings.Contains(err.Error(), tc.reason) || !strings.Contains(err.Error(), "must name the organization of the work item") {
					t.Fatalf("want named %s refusal, got %v", tc.reason, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			wc := out.GetContext()
			if wc.GetTenantId() != tc.organization || wc.GetOrganizationId() != tc.organization || wc.GetOwnerPrincipalId() != "documents" || wc.GetAudience() != "model" ||
				wc.GetSeal().GetInstallationId() != state.InstallationID(tc.organization, "documents") || wc.GetOperationBinding().GetBindingId() != tc.organization+"/documents/model" {
				t.Fatalf("inferred context lost its organization or binding: %v", wc)
			}
			if _, err := k.Issuer.Check(context.Background(), out.GetToken(), "model", ""); err != nil {
				t.Fatalf("inferred context is not usable: %v", err)
			}
		})
	}
}

// The hop rule: a module hops only on a person's token addressed to it, names
// the binding it exercises, and the child carries what the person holds through
// that binding at its audience, no more.
func TestAChildHopAttenuatesAndNamesItsActorAndItsBinding(t *testing.T) {
	k := testkit.New(t)
	ctx := context.Background()
	maya := person(t, k, "fixture-maya")
	parent, err := k.Issuer.Issue(maya, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "org-directory", OperationBindingId: "records"})
	if err != nil {
		t.Fatal(err)
	}
	page := &authorityv1.WorkloadCredential{Credential: k.Credential(t, "org-directory")}
	child, err := k.Issuer.Issue(ctx, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_ParentToken{ParentToken: parent.GetToken()}, Actor: page,
		Audience: "records", OperationBindingId: "records", Scopes: scopes(testkit.Scope("records.records", "read")),
	})
	if err != nil {
		t.Fatal(err)
	}
	wc := child.GetContext()
	if wc.GetOwnerPrincipalId() != "maya" || len(wc.GetActorChain()) != 1 || wc.GetActorChain()[0].GetPrincipalId() != "org-directory" || wc.GetOperationBinding().GetBindingId() != "acme/org-directory/records" {
		t.Fatalf("child = owner %s actors %v binding %v", wc.GetOwnerPrincipalId(), wc.GetActorChain(), wc.GetOperationBinding())
	}
	if _, err := k.Issuer.Check(ctx, child.GetToken(), "records", ""); err != nil {
		t.Fatalf("child check: %v", err)
	}
	if _, err := k.Issuer.Issue(ctx, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_ParentToken{ParentToken: parent.GetToken()}, Actor: page,
		Audience: "records", OperationBindingId: "records", Scopes: scopes(testkit.Scope("records.records", "write")),
	}); !errors.Is(err, issuer.ErrRefused) {
		t.Fatalf("widening: %v", err)
	}
	if _, err := k.Issuer.Issue(ctx, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_ParentToken{ParentToken: parent.GetToken()}, Actor: page, Audience: "records",
	}); !errors.Is(err, issuer.ErrRefused) {
		t.Fatalf("a hop that names no binding: %v", err)
	}
	elsewhere, err := k.Issuer.Issue(maya, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "records"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Issuer.Issue(ctx, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_ParentToken{ParentToken: elsewhere.GetToken()}, Actor: page,
		Audience: "records", OperationBindingId: "records", Scopes: scopes(testkit.Scope("records.records", "read")),
	}); !errors.Is(err, issuer.ErrRefused) {
		t.Fatalf("a module hops only on a token addressed to it: %v", err)
	}
	if _, err := k.Issuer.Issue(ctx, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_ParentToken{ParentToken: parent.GetToken()}, Audience: "records",
	}); err == nil {
		t.Fatal("a child without an actor")
	}
}

func TestKeysLetAnIndependentVerifierCheckWhatWasIssued(t *testing.T) {
	_, ed, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		algorithm, typ string
		key            crypto.Signer
	}{
		{workcontext.Algorithm, workcontext.Typ, ed}, {workcontext.AlgorithmMLDSA87, workcontext.TypV2, pq},
	} {
		t.Run(tc.algorithm, func(t *testing.T) {
			k := testkit.NewWithSigner(t, tc.key)
			maya := person(t, k, "fixture-maya")
			out, err := k.Issuer.Issue(maya, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "records"})
			if err != nil {
				t.Fatal(err)
			}
			wc := out.GetContext()
			if wc.GetTyp() != tc.typ || wc.GetAlgorithm() != tc.algorithm || wc.GetOwnerPrincipalId() != "maya" {
				t.Fatal("issuer lost the signing profile or person owner")
			}
			keys := k.Issuer.Keys()
			if len(keys.GetKeys()) != 1 {
				t.Fatalf("published %d Work Context keys", len(keys.GetKeys()))
			}
			published := keys.GetKeys()[0]
			if published.GetAlgorithm() != tc.algorithm || published.GetPurpose() != "work-context" || published.GetKeyId() != wc.GetKeyId() {
				t.Fatal("published key doesn't match the signed claims")
			}
			public, err := workcontext.ParseVerificationKey(published.GetAlgorithm(), published.GetPublicKey())
			if err != nil {
				t.Fatal(err)
			}
			verifier := &workcontext.Verifier{Issuer: keys.GetIssuer(), Audience: "records", VerificationKeys: workcontext.VerificationKeys{published.GetKeyId(): public}, Revisions: k.State.Service().Revisions(), Seals: k.State.Service().Seals(), Grants: noGrants{}, Replay: workcontext.NewMemoryReplayStore()}
			if _, err = verifier.Verify(t.Context(), out.GetToken()); err != nil {
				t.Fatalf("independent verification: %v", err)
			}
			checked, err := k.Issuer.Check(t.Context(), out.GetToken(), "records", "")
			if err != nil || !proto.Equal(checked.GetContext(), wc) {
				t.Fatalf("local issuer check did not return the issued claims: %v", err)
			}
		})
	}
}

func TestTTLIsClampedToTheCeiling(t *testing.T) {
	k := testkit.New(t)
	maya := person(t, k, "fixture-maya")
	out, err := k.Issuer.Issue(maya, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "records", TtlSeconds: 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := time.Unix(out.GetExpiresAtUnix(), 0).Sub(k.Now); got < issuer.MaxTTL || got > issuer.MaxTTL+2*time.Second {
		t.Fatalf("ttl = %s", got)
	}
}

func TestAnIssueNamesWhomItIsForAndItsAudience(t *testing.T) {
	k := testkit.New(t)
	if _, err := k.Issuer.Issue(context.Background(), &authorityv1.IssueRequest{Audience: "documents"}); !errors.Is(err, issuer.ErrRefused) {
		t.Fatalf("no owner: %v", err)
	}
	if _, err := k.Issuer.Issue(context.Background(), &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}}); !errors.Is(err, issuer.ErrRefused) {
		t.Fatalf("no audience: %v", err)
	}
}

// A caller that names the binding it exercises need not know where it points:
// the audience is the binding's, for a workload and for a hop.
func TestABindingNamingIssueMayLeaveItsAudienceToTheBinding(t *testing.T) {
	k := testkit.New(t)
	ctx := context.Background()
	page := &authorityv1.WorkloadCredential{Credential: k.Credential(t, "org-directory")}
	own, err := k.Issuer.Issue(ctx, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_Workload{Workload: page}, OrganizationId: "acme", OperationBindingId: "records"})
	if err != nil || own.GetContext().GetAudience() != "records" {
		t.Fatalf("a workload's issue took its audience from the binding: %v %v", own.GetContext().GetAudience(), err)
	}
	maya := person(t, k, "fixture-maya")
	parent, err := k.Issuer.Issue(maya, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "org-directory", OperationBindingId: "records"})
	if err != nil {
		t.Fatal(err)
	}
	child, err := k.Issuer.Issue(ctx, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_ParentToken{ParentToken: parent.GetToken()}, Actor: page,
		OperationBindingId: "records", Scopes: scopes(testkit.Scope("records.records", "read"))})
	if err != nil || child.GetContext().GetAudience() != "records" {
		t.Fatalf("a hop took its audience from the binding: %v %v", child.GetContext().GetAudience(), err)
	}
	if _, err := k.Issuer.Issue(maya, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}}); !errors.Is(err, issuer.ErrRefused) {
		t.Fatalf("a person's issue still names its audience: %v", err)
	}
}

// The fixture once generated a developer role holding every action of every
// delivered kind: an organisation role reaching every module. It is gone. The
// developer holds what an installation's role gives them and nothing else:
// nothing at a page they hold no role on, nothing at a module that declares
// none, whatever is asked.
func TestTheDeveloperHoldsNoGeneratedRole(t *testing.T) {
	k := testkit.New(t)
	held, err := k.PersonScopes(t, "dev", "records")
	if !errors.Is(err, issuer.ErrRefused) || len(held) != 0 || !strings.Contains(err.Error(), "dev holds no role on records") {
		t.Fatalf("dev at records: %v %v", held, err)
	}
	if _, err := k.State.ApplyManifest(state.Manifest{Name: "probe", Principal: "probe", Kind: "module", Generation: 1,
		ResourceKinds: []*basev1.WorkScopeV1{testkit.Scope("probe.items", "run")}}); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"fixture-dev", "fixture-alex", "fixture-maya"} {
		for _, ask := range [][]*authorityv1.WorkScopeV1{nil, scopes(testkit.Scope("probe.items", "run"))} {
			out, err := k.Issuer.Issue(person(t, k, token), &authorityv1.IssueRequest{
				As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "probe", Scopes: ask})
			if !errors.Is(err, issuer.ErrRefused) || out != nil || !strings.Contains(err.Error(), "probe declares no roles") {
				t.Fatalf("%s at a module declaring no roles, asking %v: %v %v", token, ask, out, err)
			}
		}
	}
	// Seated as the page's user, the developer holds that role's reach.
	k.Seat(t, "records", state.UserRole, "dev")
	if held, err = k.PersonScopes(t, "dev", "records"); err != nil || len(held) != 3 {
		t.Fatalf("dev, seated as user of records: %v %v", held, err)
	}
}

// Team attribution is a set on the signed wire. Fixture order must not make a
// valid person unusable by modules that require canonical attribution.
func TestPersonIssuanceCanonicalizesTeamsWithoutChangingTheSession(t *testing.T) {
	for _, duplicate := range []bool{false, true} {
		name := "fixture-order"
		if duplicate {
			name = "duplicate-membership"
		}
		t.Run(name, func(t *testing.T) {
			k := testkit.New(t)
			if duplicate {
				err := k.State.LoadFixture(context.Background(), []byte(`people:
  - id: alex
    fixture_token: fixture-alex
    organization: acme
    roles: [admin]
    teams: [finance, engineering, finance]
`))
				if err != nil {
					t.Fatal(err)
				}
			}
			session, err := k.State.SignIn("fixture-alex")
			if err != nil {
				t.Fatal(err)
			}
			before := slices.Clone(session.Teams)
			ctx := issuer.WithSession(context.Background(), session.ID)
			// Alex is seated as evaluation's admin: his administrator role
			// reaches no module.
			k.Seat(t, "evaluation", state.AdminRole, "alex")
			out, err := k.Issuer.Issue(ctx, &authorityv1.IssueRequest{
				As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "evaluation",
			})
			if err != nil {
				t.Fatal(err)
			}
			checked, err := k.Issuer.Check(ctx, out.GetToken(), "evaluation", "")
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"engineering", "finance"}
			if got := checked.GetContext().GetAttributionTeamIds(); !slices.Equal(got, want) {
				t.Fatalf("signed attribution teams = %v, want %v", got, want)
			}
			after, err := k.State.Session(session.ID)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(after.Teams, before) {
				t.Fatalf("issuance changed session teams from %v to %v", before, after.Teams)
			}
		})
	}
}

// Globex's documents role names the collection kind, and Omar holds none of
// it; documents checks owners, so on their own session neither reaches a
// collection there (RBAC-4a).
func TestNoOrganizationRoleReadsDocumentsCollectionsOnItsOwnSession(t *testing.T) {
	k := testkit.New(t)
	for _, token := range []string{"fixture-zoe", "fixture-omar"} {
		t.Run(token, func(t *testing.T) {
			_, err := k.Issuer.Issue(person(t, k, token), &authorityv1.IssueRequest{
				As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "documents",
				Scopes: scopes(testkit.Scope("documents.collection", "read")),
			})
			if !errors.Is(err, issuer.ErrRefused) {
				t.Fatalf("a collection read on the person's own session at documents: %v", err)
			}
		})
	}
}

// noGrants is a module verifier's grant source when it accepts no approval grant.
type noGrants struct{}

func (noGrants) Grant(context.Context, string) (*workcontext.Grant, error) {
	return nil, errors.New("no approval grants")
}
