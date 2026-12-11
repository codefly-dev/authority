package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gateway/pkg/business/delivery"
	"gateway/pkg/business/issuer"
	"gateway/pkg/business/state"
	"gateway/pkg/business/testkit"
	authorityv1 "gateway/pkg/gen/host/authority/v1"
	compositionv1 "gateway/pkg/gen/host/composition/v1"
	"gateway/pkg/wiring"
	"gateway/plugins/composition"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	signing "github.com/codefly-dev/authority/libraries/delivery/go"
	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity"
	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity/native"
	"github.com/codefly-dev/core/configurations"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/resources"
	codefly "github.com/codefly-dev/sdk-go"
	"google.golang.org/protobuf/proto"
)

// releaseKey is one release key a run's trust directory may pin.
func releaseKey(t *testing.T, id string) *solutionhost.InMemorySigner {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := solutionhost.NewInMemorySigner(id, key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// pinTrust writes the verification policy a run writes for its host into
// directory, pinning exactly these release keys: the trust directory the
// service reads when it starts (delivery.VerifierFromDirectory).
func pinTrust(t *testing.T, directory string, pinned ...*solutionhost.InMemorySigner) {
	t.Helper()
	type signer struct {
		Name      string               `json:"name"`
		Kind      solutionhost.KeyKind `json:"kind"`
		KeyID     string               `json:"keyId"`
		PublicKey string               `json:"publicKey"`
		Domains   []string             `json:"domains"`
	}
	var policy struct {
		Signers []signer `json:"signers"`
	}
	for _, key := range pinned {
		der, err := x509.MarshalPKIXPublicKey(key.Public())
		if err != nil {
			t.Fatal(err)
		}
		policy.Signers = append(policy.Signers, signer{Name: key.KeyID(), Kind: solutionhost.KeyKindRelease, KeyID: key.KeyID(),
			PublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), Domains: []string{"local"}})
	}
	data, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "verification_policy.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The service itself, started durable on its Postgres store with a delivery
// trust directory, over two delivered modules, after the release key one of
// them was signed under was taken out of the directory. It cannot read that
// module's kept delivery again (its authority document no longer verifies),
// so it refuses that module, by name, and serves everything else: the other
// delivered module, sign-in, the kill switches and a role revocation. It is
// refused where a module is reached: at Issue, at Check, at the verification
// of its workloads, and at a hop to it or by it. The record stays: the start
// after the key is pinned again serves it.
//
// This is the wiring in work.go. Before, that start named the delivery in a
// warning and served the module as the earlier binary had composed it; with
// the re-read at start taken out of work.go, this test fails.
func TestTheDurableLocalAuthorityStartedWithTrustRefusesTheOneModuleWhoseKeptDeliveryItCannotReadAgain(t *testing.T) {
	connection := storeDatabase(t)
	ctx := context.Background()
	const unpinned, kept = "delivered-under-a-key-unpinned-since", "delivered-under-a-key-still-pinned"
	key, kit := bootEnvironment(t)
	t.Setenv(key("durability"), "store")
	t.Setenv(resources.ServiceSecretConfigurationKeyFromUnique(resources.ServiceUnique("authority", "store"), "postgres", "read-write-connection"), connection)
	// The host's coordinate, which a run's workspace configuration states.
	infos, err := configurations.LoadConfigurationInformationsFromFiles(ctx, filepath.Dir(testkit.DefaultCompositionPath()))
	if err != nil {
		t.Fatal(err)
	}
	infos = append(infos, &basev1.ConfigurationInformation{Name: "federation",
		ConfigurationValues: []*basev1.ConfigurationValue{{Key: "SOLUTION_HOST_COORDINATE", Value: "local"}}})
	if err := codefly.InjectConfigurations(&basev1.Configuration{Origin: resources.ConfigurationWorkspace, Infos: infos}); err != nil {
		t.Fatal(err)
	}
	trust := t.TempDir()
	t.Setenv(delivery.TrustAnchorEnvironment, trust)
	first, second := releaseKey(t, "release-unpinned-since"), releaseKey(t, "release-still-pinned")

	// The run's launcher starts each module's process and its delivery
	// workload, and the anchor the service reads vouches for them.
	deliveryWorkload := func(module string) workloadidentity.Workload {
		return workloadidentity.Workload{TrustDomain: "local.test", Module: module, Service: workloadidentity.DeliveryService, Instance: module + "-delivery-1"}
	}
	for _, module := range []string{unpinned, kept} {
		kit.Launcher.Declare(testkit.Workload(module))
		kit.Launcher.Declare(deliveryWorkload(module))
	}
	if err := kit.Launcher.Anchor().WriteFile(os.Getenv(native.AnchorEnvironment)); err != nil {
		t.Fatal(err)
	}
	workload := func(module string) string { return kit.Credential(t, module) }
	carrier := func(module string) string {
		token, err := kit.Launcher.Issue(native.Subject{Workload: deliveryWorkload(module), Container: "delivery"}, Audience)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	// deliver delivers generation 1 of module with the authority's document
	// beside it, both signed by signer, to the service as it runs.
	deliver := func(module string, signer *solutionhost.InMemorySigner) error {
		kind := module + ".thing"
		all := &authorityv1.WorkScopeV1{ResourceKind: kind, Actions: []string{"read", "write"}}
		m := &solutionhost.ModuleManifest{
			Schema: solutionhost.SchemaModuleManifestV1, Binding: module, Alias: module, Kind: solutionhost.KindSolution, Generation: 1,
			Host:      solutionhost.HostTarget{Coordinate: "local", Domain: "local"},
			Release:   solutionhost.Release{Publisher: "conformance", Name: module, Version: "0.1.0"},
			Workloads: []solutionhost.Workload{{Service: module, Container: "app"}},
			Authority: &solutionhost.Authority{Principal: module, ResourceKinds: []string{kind}, InstallationRole: "solution"},
		}
		payload, err := solutionhost.SignedPayload(m)
		if err != nil {
			t.Fatal(err)
		}
		envelope, err := solutionhost.SignEnvelope(payload, signer)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(payload)
		document, err := (proto.MarshalOptions{Deterministic: true}).Marshal(&compositionv1.AuthorityManifestV1{
			Module: module, Generation: 1, CoreManifestDigest: "sha256:" + hex.EncodeToString(sum[:]),
			ScopeCeilings: []*authorityv1.WorkScopeV1{all}, InstallationRole: "solution", OwnerAware: true,
			Roles: []*compositionv1.RoleV1{{Name: state.AdminRole, Scopes: []*authorityv1.WorkScopeV1{all}},
				{Name: state.UserRole, Scopes: []*authorityv1.WorkScopeV1{{ResourceKind: kind, Actions: []string{"read"}}}},
				// The role the solution's own installation acts in.
				{Name: "solution"}}})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := signing.Sign(document, signer.KeyID(), signer.Sign)
		if err != nil {
			t.Fatal(err)
		}
		_, err = composition.New().(*composition.Plugin).ApplyManifest(ctx, &compositionv1.ApplyManifestRequest{
			Carrier:   &compositionv1.SignedManifestV1{Document: payload, Envelope: envelope},
			Authority: &compositionv1.SignedManifestV1{Document: document, Envelope: signed}, Credential: carrier(module)})
		return err
	}
	// issued is what person is issued at audience, signed in afresh.
	issued := func(token, audience string) (*authorityv1.IssueResponse, error) {
		sess, err := wiring.State().SignIn(token)
		if err != nil {
			return nil, err
		}
		return wiring.Issuer().Issue(issuer.WithSession(ctx, sess.ID), &authorityv1.IssueRequest{
			As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: audience})
	}
	const refusal = "held from an earlier start"
	served := func(module string) {
		t.Helper()
		if err := wiring.State().RefusedModule(module); err != nil {
			t.Fatalf("%s is refused: %v", module, err)
		}
		if _, err := wiring.State().VerifyWorkload(ctx, workload(module)); err != nil {
			t.Fatalf("a workload of %s is not verified: %v", module, err)
		}
		if _, err := wiring.Issuer().Check(ctx, "no capability", module, ""); err == nil || strings.Contains(err.Error(), refusal) {
			t.Fatalf("a check at %s does not reach the core: %v", module, err)
		}
		if _, err := issued("dev-alice", module); err != nil {
			t.Fatalf("an administrator of %s's installation is issued nothing at it: %v", module, err)
		}
	}

	signedAt := signingAsTheStart(t)
	// The first start pins both keys, and both modules are delivered to it.
	pinTrust(t, trust, first, second)
	stop, err := configureLocalAuthority(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for module, signer := range map[string]*solutionhost.InMemorySigner{unpinned: first, kept: second} {
		if err := deliver(module, signer); err != nil {
			t.Fatalf("delivering %s: %v", module, err)
		}
		if _, err := wiring.State().InstallAsHost(ctx, "acme", module, "", "alice"); err != nil {
			t.Fatalf("installing %s: %v", module, err)
		}
		if _, err := wiring.State().Service().GrantRoleAsHost(ctx, authority.RoleRequest{Organization: "acme", InstallationID: state.InstallationID("acme", module), Role: state.AdminRole, PersonID: "alice"}); err != nil {
			t.Fatalf("granting %s's admin role: %v", module, err)
		}
		served(module)
	}
	stop()

	// The next start: the first key is no longer in the trust directory.
	pinTrust(t, trust, second)
	stop, err = configureLocalAuthority(ctx, nil)
	if err != nil {
		t.Fatalf("a durable start that cannot read one kept delivery again did not start: it must serve every other module: %v", err)
	}
	st, is := wiring.State(), wiring.Issuer()
	if _, composed := st.Module(unpinned); !composed {
		t.Fatal("the delivered module's records are gone: the case would prove nothing")
	}
	if err := st.RefusedModule(unpinned); err == nil || !strings.Contains(err.Error(), refusal) {
		t.Fatalf("a start with its trust serves the module of a kept delivery it could not read again: %v", err)
	}
	if _, err := issued("dev-alice", unpinned); err == nil || !strings.Contains(err.Error(), refusal) {
		t.Fatalf("an issue at that module, to an administrator of its installation: %v", err)
	}
	// A capability this start finds authentic at the module, signed with
	// the start's own key, is told why it is refused, by the core.
	if _, err := is.Check(ctx, signedAt(unpinned), unpinned, ""); err == nil || !strings.Contains(err.Error(), refusal) {
		t.Fatalf("a check, at that module, of a capability the host signed for it: %v; want it refused for the module being held", err)
	}
	// A token that proves nothing is refused there as it is anywhere, and
	// told nothing of the module (authority-core, unserved.go). This once
	// required the opposite: that a made-up token be told the module is
	// held.
	if _, err := is.Check(ctx, "no capability", unpinned, ""); err == nil || strings.Contains(err.Error(), refusal) {
		t.Fatalf("a check of a token that proves nothing at that module: %v; want it refused and told nothing of the module", err)
	}
	if _, err := st.VerifyWorkload(ctx, workload(unpinned)); err == nil || !strings.Contains(err.Error(), refusal) {
		t.Fatalf("a workload of that module is verified: %v", err)
	}
	// The other delivered module is served, and a hop from it to the refused
	// one, and one the refused one would make, are both refused.
	served(kept)
	parent, err := issued("dev-alice", kept)
	if err != nil {
		t.Fatal(err)
	}
	hop := func(actor, audience string) error {
		_, err := is.Issue(ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_ParentToken{ParentToken: parent.GetToken()},
			Actor: &authorityv1.WorkloadCredential{Credential: workload(actor)}, Audience: audience})
		return err
	}
	if err := hop(kept, unpinned); err == nil {
		t.Fatal("a hop to the refused module, by a module that is served, was issued")
	}
	if err := hop(unpinned, kept); err == nil || !strings.Contains(err.Error(), refusal) {
		t.Fatalf("a hop made by the refused module: %v", err)
	}

	// A role revocation works: bob is granted the served module's user role,
	// issued through it, and loses it when the administrator revokes it.
	svc := st.Service()
	grant := authority.RoleRequest{Organization: "acme", InstallationID: state.InstallationID("acme", kept), Role: state.UserRole, PersonID: "bob"}
	if _, err := svc.GrantRoleAsHost(ctx, grant); err != nil {
		t.Fatal(err)
	}
	held, err := issued("dev-bob", kept)
	if err != nil {
		t.Fatalf("bob, granted the role, is issued nothing: %v", err)
	}
	// The kill switches work: bob suspended signs in nowhere and what he
	// holds is refused; resumed, he signs in and it checks again.
	suspension := authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "bob", Organization: "acme", Reason: "a start that refuses one module still serves the kill switches"}
	if _, err := svc.SuspendAsHost(ctx, "operator", suspension); err != nil {
		t.Fatalf("suspending a person on a start that refuses one module: %v", err)
	}
	if _, err := st.SignIn("dev-bob"); err == nil {
		t.Fatal("a suspended person signs in")
	}
	if _, err := is.Check(ctx, held.GetToken(), kept, ""); err == nil || !strings.Contains(err.Error(), "suspended") {
		t.Fatalf("a suspended person's capability, checked: %v", err)
	}
	if _, err := svc.ResumeAsHost(ctx, "operator", suspension); err != nil {
		t.Fatal(err)
	}
	if _, err := is.Check(ctx, held.GetToken(), kept, ""); err != nil {
		t.Fatalf("a resumed person's capability, checked: %v", err)
	}
	alice, err := st.SignIn("dev-alice")
	if err != nil {
		t.Fatal(err)
	}
	administrator, err := st.Caller(alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RevokeRole(ctx, administrator, grant); err != nil {
		t.Fatalf("revoking a role on a start that refuses one module: %v", err)
	}
	if _, err := is.Check(ctx, held.GetToken(), kept, ""); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("the capability a revoked role gave, checked: %v", err)
	}
	if _, err := issued("dev-bob", kept); err == nil {
		t.Fatal("bob is issued the role that was revoked")
	}
	stop()

	// The key is pinned again: the next start reads the delivery, and serves it.
	pinTrust(t, trust, first, second)
	stop, err = configureLocalAuthority(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	served(unpinned)
	served(kept)
}
