package authority_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// A setup credential is verified under the keys the host publishes, whichever
// way the host supplies them. A host states its verification keys as the
// legacy map (Config.Keys) or as a typed source (Config.VerificationKeys,
// which is what carries a key that is not Ed25519), never both. Every other
// verification read the typed keys; VerifyInstallationStep built its
// inspector from the legacy map alone, so on a host with a typed source that
// map was empty and every installation step was answered "inspector holds no
// verification key": no solution could be set up there.
//
// The host here supplies a typed source and no legacy map (rotating): the
// setup credential it issues is verified, directly and through CheckMethod
// at the setup method, and an ordinary capability checks beside it, so the
// keys are there and it is the setup path alone that is asked.
func TestASetupCredentialIsVerifiedUnderATypedKeySourceWithNoLegacyKeyMap(t *testing.T) {
	t.Parallel()
	h, _ := rotating(t)
	approval := h.approval(globex, "b")
	admin := h.admin(globex)
	inst, err := h.svc.Install(h.ctx, admin, globex, "b", "", admin.ID, approval, func(context.Context, domain.Installation) error { return awaitingStep })
	if !errors.Is(err, awaitingStep) || inst.Status != domain.Pending {
		t.Fatalf("Install: %v (%s)", err, inst.Status)
	}
	attempt := authority.InstallationStepAttempt{InstallationID: inst.ID, Organization: inst.Organization, Target: inst.Target, TargetID: approval.TargetID,
		Revision: inst.Revision, Generation: approval.Generation, Consent: inst.Consent, Digest: approval.Digest}
	issued, err := h.svc.IssueInstallationStep(h.ctx, attempt, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// The control: the same host verifies an ordinary capability.
	own, err := h.svc.IssueForPerson(h.ctx, h.person("maya"), authority.IssueRequest{Audience: "a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.svc.Check(h.ctx, own.Token, "a"); err != nil {
		t.Fatalf("an ordinary capability on a host with a typed key source: %v", err)
	}
	if _, _, err := h.svc.VerifyInstallationStep(h.ctx, issued.Token, attempt.TargetID); err != nil {
		t.Fatalf("a setup credential on a host that supplies typed verification keys and no legacy map: %v", err)
	}
	if _, _, _, err := h.svc.CheckMethod(h.ctx, issued.Token, attempt.TargetID, authority.InstallationStepRPCMethod, false); err != nil {
		t.Fatalf("the same, through CheckMethod at the setup method: %v", err)
	}
}
