package conformance

import (
	"fmt"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// contractReason is a reason text the contract states: the only kind of
// text this suite requires of a refusal. Everything else a host says in a
// refusal is its own wording, and the suite holds it to the status code
// alone (refused).
//
// The contract specifies a refusal by its code. A widening ask, a revoked
// capability, a role nobody holds and a missing binding are all
// PermissionDenied, and what the host writes beside the code is prose it
// chose: the suite once matched that prose ("widens", "holds no role",
// "revoked", some sixty texts), so a host built on this repository's core
// passed by construction and one with its own decision text failed for its
// wording. Where a case must tell two refusals of one code apart, it cannot
// today; a structured reason on the wire is what would let it.
type contractReason string

// The reason texts a host is held to, each where the contract states it.
// TestEveryReasonAHostIsHeldToIsStatedByTheContract holds this list to those
// documents, and the README's "Reason texts a host is held to" to this list.
const (
	// reasonSuspended begins the reason of every refusal a suspension
	// causes, at Issue and at Check (authority.proto, Suspend).
	reasonSuspended contractReason = "suspended: "
	// reasonNothingResumed is Resume on a subject that is not suspended,
	// NotFound (authority.proto, Resume).
	reasonNothingResumed contractReason = "nothing was resumed"
	// reasonNothingRevoked is Revoke of a grant that is not there, NotFound,
	// the same whether it never existed (access.proto, Revoke).
	reasonNothingRevoked contractReason = "nothing was revoked"
	// The three answers about an access revision (access.proto,
	// AccessRevision): one another organization issued, one this host never
	// issued, and a state the host cannot reach or that a grant moved past.
	reasonRevisionForeign contractReason = "revision_foreign"
	reasonRevisionUnknown contractReason = "revision_unknown"
	reasonStaleRevision   contractReason = "stale_revision"
	// reasonApproval begins the named reason of every refusal of an
	// installation approval, FailedPrecondition (installation.proto,
	// ConsentApproval; this package's README, "Reviewed installation
	// consent"): INSTALLATION_APPROVAL_REQUIRED and the rest.
	reasonApproval contractReason = "INSTALLATION_APPROVAL_"
)

// approvalReason is the name that follows reasonApproval in the refusal of
// an installation approval: the only thing refusedNaming takes beside a
// contractReason, and only these.
type approvalReason string

// The names installation.proto states for a refused approval.
const (
	approvalRequired          approvalReason = "REQUIRED"
	approvalGenerationChanged approvalReason = "GENERATION_CHANGED"
	approvalRevisionChanged   approvalReason = "REVISION_CHANGED"
	approvalDigestChanged     approvalReason = "DIGEST_CHANGED"
	approvalReachChanged      approvalReason = "REACH_CHANGED"
)

// approvalReasons is every approvalReason.
var approvalReasons = []approvalReason{approvalRequired, approvalGenerationChanged, approvalRevisionChanged, approvalDigestChanged, approvalReachChanged}

// stated is where the contract states a reason text: a document, from the
// repository's root, and the element of it that does (an rpc or a message,
// by the words its declaration starts with). The element's own comment, and
// for a message its body, is what states the text: a text that happens to
// appear elsewhere in the file states nothing.
type stated struct{ document, element string }

const (
	authorityProto    = "modules/authority/contracts/api/local/grpc/proto/host/authority/v1/authority.proto"
	accessProto       = "modules/authority/contracts/api/local/grpc/proto/host/access/v1/access.proto"
	installationProto = "modules/authority/contracts/api/local/grpc/proto/host/installation/v1/installation.proto"
)

// contractReasons is every contractReason, and where the contract states it.
var contractReasons = map[contractReason]stated{
	reasonSuspended:       {authorityProto, "rpc Suspend("},
	reasonNothingResumed:  {authorityProto, "rpc Resume("},
	reasonNothingRevoked:  {accessProto, "rpc Revoke("},
	reasonRevisionForeign: {accessProto, "message AccessRevision "},
	reasonRevisionUnknown: {accessProto, "message AccessRevision "},
	reasonStaleRevision:   {accessProto, "rpc ListViewerGrants("},
	reasonApproval:        {installationProto, "message ConsentApproval "},
}

// refused holds a refusal to its status code, which is what the contract
// specifies: the call failed with code, so nothing was returned (an ask
// refused, never trimmed and served). expecting says, for the reader and
// the log, which refusal the case expects; it is not matched against what
// the host wrote, which is the host's own wording.
func refused(t testing.TB, err error, code codes.Code, expecting string) {
	t.Helper()
	if status.Code(err) != code {
		t.Fatalf("want %s (%s); got %v", code, expecting, err)
	}
	if err != nil {
		t.Logf("refusal: %s: %s", code, status.Convert(err).Message())
	}
}

// refusedNaming holds a refusal to its code and to a reason text the
// contract states. more, when given, is the approval's name that follows
// reasonApproval, one of those the contract states and no other text.
func refusedNaming(t testing.TB, err error, code codes.Code, reason contractReason, more ...approvalReason) {
	t.Helper()
	text := string(reason)
	for _, name := range more {
		text += string(name)
	}
	if message := status.Convert(err).Message(); status.Code(err) != code || !strings.Contains(message, text) {
		t.Fatalf("want %s with the reason the contract states, %q; got %v", code, text, err)
	}
	t.Logf("refusal: %s: %s", code, status.Convert(err).Message())
}

// sameRefusal holds two refusals to being one answer: the same code, and the
// same words once what each caller named itself is taken out (named: the
// ids the two requests differ by, which a refusal may echo). It is how a
// case tells refusals apart, or holds that a caller cannot, without
// requiring any wording of a host: a refusal that must disclose nothing is
// compared with the refusal of the thing it must not be told from.
func sameRefusal(t testing.TB, what string, a, b error, named ...string) {
	t.Helper()
	if err := told(what, a, b, named...); err != nil {
		t.Fatal(err)
	}
}

// told is sameRefusal's answer as an error, for a line a host may declare
// it does not hold yet (gap): nil when the two refusals are one answer, and
// how they are told apart when they are not.
func told(what string, a, b error, named ...string) error {
	said := func(err error) string {
		text := status.Convert(err).Message()
		for _, name := range named {
			if name != "" {
				text = strings.ReplaceAll(text, name, "…")
			}
		}
		return text
	}
	if a == nil || b == nil {
		return fmt.Errorf("%s: one of the two was not refused at all: %v, %v", what, a, b)
	}
	if status.Code(a) != status.Code(b) || said(a) != said(b) {
		return fmt.Errorf("%s: the two are told apart:\n  %s: %s\n  %s: %s", what, status.Code(a), said(a), status.Code(b), said(b))
	}
	return nil
}

// differentRefusal holds two refusals to not being one answer: where the
// codes are the same, the words differ once what each request named is taken
// out. It is how a case holds that a host does not answer one refusal with
// another's reason (a module not served told its delegation was revoked)
// without requiring any wording: only that the two are not said alike.
func differentRefusal(t testing.TB, what string, a, b error, named ...string) {
	t.Helper()
	said := func(err error) string {
		text := status.Convert(err).Message()
		for _, name := range named {
			if name != "" {
				text = strings.ReplaceAll(text, name, "…")
			}
		}
		return text
	}
	if a == nil || b == nil {
		t.Fatalf("%s: one of the two was not refused at all: %v, %v", what, a, b)
	}
	if status.Code(a) == status.Code(b) && said(a) == said(b) {
		t.Fatalf("%s: the two are answered alike, %s: %s", what, status.Code(a), said(a))
	}
}
