package hop

import (
	"crypto/mldsa"
	"testing"
	"time"

	authorityv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/authority/v1"
	core "github.com/codefly-dev/core/workcontext"
)

// A v2 Work Context reaches the same admission and replay checks as v1.
func TestMLDSAWorkContextWithPublishedHopAdmission(t *testing.T) {
	signer, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	algorithm, raw, err := core.MarshalVerificationKey(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	a := core.Authority{Issuer: "local", KeyID: "v2", Signer: signer, Revisions: core.FixtureRevisions(), Seals: core.FixtureSeals()}
	token, _, err := a.Start(t.Context(), core.StartInput{TenantID: core.FixtureTenant, OwnerPrincipalID: core.FixturePrincipal, OwnerPrincipalKind: "human", OrganizationID: core.FixtureOrganization, TaskID: core.FixtureTask, Audience: "records", ReplayPolicy: core.ReplaySingleUse, InstallationID: core.FixtureInstallation, TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	source := &keys{response: &authorityv1.KeysResponse{Issuer: a.Issuer, Keys: []*authorityv1.PublicKey{{KeyId: a.KeyID, Purpose: workContextPurpose, Algorithm: algorithm, PublicKey: raw}}, AdmissionKeys: []*authorityv1.PublicKey{publishedHop("proof")}}}
	v, err := NewVerifier(t.Context(), source, "records", core.NewMemoryReplayStore())
	if err != nil {
		t.Fatal(err)
	}
	md := forwarded(t, token, "proof", "")
	id, err := v.Verify(t.Context(), md, "/test.Service/Read")
	if err != nil || id.Owner != core.FixturePrincipal {
		t.Fatalf("owner %q, err %v", id.Owner, err)
	}
	if _, err := v.Verify(t.Context(), md, "/test.Service/Read"); err == nil {
		t.Fatal("replayed the admitted request")
	}
}
