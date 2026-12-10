package conformance

import (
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

// contractReasons is every contractReason, and the document that states it,
// from the repository's root.
var contractReasons = map[contractReason]string{
	reasonSuspended:       "modules/authority/contracts/api/local/grpc/proto/host/authority/v1/authority.proto",
	reasonNothingResumed:  "modules/authority/contracts/api/local/grpc/proto/host/authority/v1/authority.proto",
	reasonNothingRevoked:  "modules/authority/contracts/api/local/grpc/proto/host/access/v1/access.proto",
	reasonRevisionForeign: "modules/authority/contracts/api/local/grpc/proto/host/access/v1/access.proto",
	reasonRevisionUnknown: "modules/authority/contracts/api/local/grpc/proto/host/access/v1/access.proto",
	reasonStaleRevision:   "modules/authority/contracts/api/local/grpc/proto/host/access/v1/access.proto",
	reasonApproval:        "modules/authority/contracts/api/local/grpc/proto/host/installation/v1/installation.proto",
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
// contract states. more, when given, follows reason in the text the
// contract names (an approval's named reason: reasonApproval, "REQUIRED").
func refusedNaming(t testing.TB, err error, code codes.Code, reason contractReason, more ...string) {
	t.Helper()
	text := string(reason) + strings.Join(more, "")
	if message := status.Convert(err).Message(); status.Code(err) != code || !strings.Contains(message, text) {
		t.Fatalf("want %s with the reason the contract states, %q; got %v", code, text, err)
	}
	t.Logf("refusal: %s: %s", code, status.Convert(err).Message())
}
