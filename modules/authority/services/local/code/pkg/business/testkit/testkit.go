// Package testkit composes a local authority for tests: the fixture, a launcher
// key, two modules and a solution, as a local run would deliver them.
package testkit

import (
	"crypto"
	"maps"
	"slices"

	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	delivery "github.com/codefly-dev/authority/libraries/delivery/go"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity"
	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity/native"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"gopkg.in/yaml.v3"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	conformance "github.com/codefly-dev/authority/libraries/conformance/go"

	"gateway/pkg/business/issuer"
	"gateway/pkg/business/state"
)

// Kit is a composed local authority.
type Kit struct {
	State    *state.State
	Issuer   *issuer.Issuer
	Launcher *native.Issuer // the run's launcher, as the CLI is one
	Now      time.Time

	decisions *decisions
}

// decisions keeps every decision the kit's core made, as a host's journal
// would (authority.Config.Decisions), for a test that reads what was recorded.
type decisions struct {
	mu   sync.Mutex
	made []authority.Decision
}

func (d *decisions) record(_ context.Context, made authority.Decision) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.made = append(d.made, made)
	return nil
}

// ConformanceDecisions is Decisions as the conformance suite reads them
// (conformance.Fixture.Decisions).
func (k *Kit) ConformanceDecisions() []conformance.DecisionRecord {
	var out []conformance.DecisionRecord
	for _, d := range k.Decisions() {
		out = append(out, conformance.DecisionRecord{ID: d.ID, Kind: string(d.Kind), Outcome: string(d.Outcome), Code: d.Code, Reason: d.Reason,
			Audience: d.Audience, Method: d.Method, Owner: d.Owner, Advisory: d.Advisory,
			Actor: d.Actor, Delegation: d.Delegation, Binding: d.Binding})
	}
	return out
}

// InProcessModules are the suite's modules a conformance host lists as
// permitted the in-process enforcement profile: the ones its freshness and
// profile cases deliver under it. conformance-unlisted is deliberately not
// one.
var InProcessModules = []string{"conformance-fresh-declared", "conformance-fresh-approved", "conformance-fresh-revoked", "conformance-fresh-revoked-live", "conformance-fresh-down", "conformance-fresh-suspended", "conformance-fresh-delegated", "conformance-fresh-dep-vault", "conformance-fresh-listed", "conformance-profiles"}

// Decisions is every decision the kit's authority has made so far, admitted
// checks included, oldest first.
func (k *Kit) Decisions() []authority.Decision {
	k.decisions.mu.Lock()
	defer k.decisions.mu.Unlock()
	return slices.Clone(k.decisions.made)
}

// Audience is the name the launcher issues credentials to: this host.
const Audience = "https://authority.local.test"

// Workload is the process the launcher started for a module, as it declares it.
func Workload(module string) workloadidentity.Workload {
	return workloadidentity.Workload{TrustDomain: "local.test", Module: module, Service: module, Instance: module + "-1"}
}

// Credential is what the launcher signed for one module's process.
func (k *Kit) Credential(t *testing.T, module string) string {
	t.Helper()
	token, err := k.Launcher.Issue(native.Subject{Workload: Workload(module), Container: module}, Audience)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// ServiceWorkload is one service of a module, where a module runs more than
// the one named after it.
func ServiceWorkload(module, service string) workloadidentity.Workload {
	return workloadidentity.Workload{TrustDomain: "local.test", Module: module, Service: service, Instance: service + "-1"}
}

// ServiceCredential is what the launcher signed for one service of a module.
func (k *Kit) ServiceCredential(t *testing.T, module, service string) string {
	t.Helper()
	token, err := k.Launcher.Issue(native.Subject{Workload: ServiceWorkload(module, service), Container: service}, Audience)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// HopWorkload is the hop as the launcher starts it: the authority module's
// hop service, the one workload that registers admission keys.
// EdgeWorkload is the module edge's process, as the launcher declares it.
func EdgeWorkload() workloadidentity.Workload {
	return workloadidentity.Workload{TrustDomain: HopWorkload().TrustDomain, Module: issuer.EdgeModule, Service: issuer.EdgeService, Instance: "edge-1"}
}

func HopWorkload() workloadidentity.Workload {
	return workloadidentity.Workload{TrustDomain: "local.test", Module: issuer.HopModule, Service: issuer.HopService, Instance: "hop-1"}
}

// HopCredential is what the launcher signed for the hop's process.
func (k *Kit) HopCredential(t *testing.T) string {
	t.Helper()
	return k.HopInstanceCredential(t, HopWorkload().Instance)
}

// EdgeCredential is what the launcher signed for the module edge's process.
func (k *Kit) EdgeCredential(t *testing.T) string {
	t.Helper()
	token, err := k.Launcher.Issue(native.Subject{Workload: EdgeWorkload(), Container: issuer.EdgeService}, Audience)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// HopInstanceCredential is what the launcher signed for one hop process,
// named by its instance: another instance is another hop process (a
// restart under a new instance, or a rotation's new hop).
func (k *Kit) HopInstanceCredential(t *testing.T, instance string) string {
	t.Helper()
	workload := HopWorkload()
	workload.Instance = instance
	token, err := k.Launcher.Issue(native.Subject{Workload: workload, Container: issuer.HopService}, Audience)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// HopBoundCredential is what a launcher that binds the admission key signs
// for one hop process: the credential names the instance and the public half
// of the seed the launcher delivered to it (native.Subject.Key).
func (k *Kit) HopBoundCredential(t *testing.T, instance string, public ed25519.PublicKey) string {
	t.Helper()
	workload := HopWorkload()
	workload.Instance = instance
	token, err := k.Launcher.Issue(native.Subject{Workload: workload, Container: issuer.HopService}.BindKey(public), Audience)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// Scope builds one scope.
func Scope(kind string, actions ...string) *basev1.WorkScopeV1 {
	return &basev1.WorkScopeV1{ResourceKind: kind, Actions: actions}
}

// Evaluation is a module page declaring roles: its user reads runs and
// scores, its admin holds everything it serves. A person reaches it through
// one of those roles on its installation and through nothing else.
func Evaluation(generation uint64) state.Manifest {
	served := []*basev1.WorkScopeV1{Scope("evaluation.runs", "read", "write"), Scope("evaluation.online", "read"), Scope("evaluation.definitions", "publish"),
		Scope("evaluation.datasets", "write"), Scope("evaluation.labels", "write", "approve", "admin")}
	return state.Manifest{Name: "evaluation", Principal: "evaluation", Kind: "module", Generation: generation,
		Page: true, InstallationRole: domain.NoInstallationRole, ResourceKinds: served,
		Roles: map[string][]*basev1.WorkScopeV1{
			state.AdminRole: served,
			state.UserRole:  {Scope("evaluation.runs", "read"), Scope("evaluation.online", "read")},
		}}
}

// Documents is a module with one binding towards model. It declares no roles
// and checks owners, as the document store does: a person's own session holds
// nothing there, and a solution's or a page's role reaches its own
// installation's data through its binding.
func Documents(generation uint64) state.Manifest {
	return state.Manifest{Name: "documents", Principal: "documents", Kind: "module", Generation: generation, OwnerAware: true,
		ResourceKinds: []*basev1.WorkScopeV1{Scope("documents", "read", "write", "ingest"), Scope("documents.collection", "read", "transfer", "admin")},
		Bindings: map[string]state.Binding{
			"model": {ID: "model", Audience: "model",
				InvokeScopes: []*basev1.WorkScopeV1{Scope("modelservice.profiles", "invoke", "read"), Scope("modelservice.datasets", "read")}, HeadlessScopes: []*basev1.WorkScopeV1{Scope("modelservice.profiles", "invoke", "read")}},
			"runtime-admission": {ID: "runtime-admission", Audience: "runtime",
				InvokeScopes: []*basev1.WorkScopeV1{Scope("runtime.task", "admit", "read")}, HeadlessScopes: []*basev1.WorkScopeV1{Scope("runtime.task", "read")}},
		},
	}
}

// Model is the module documents calls, a module page declaring roles: its
// user reads profiles, its admin invokes and administers them. It checks
// owners of its datasets; its profiles are shared, so a role holds them
// unselected, and an installation's datasets are its own.
func Model(generation uint64) state.Manifest {
	return state.Manifest{Name: "model", Principal: "model", Kind: "module", Generation: generation, OwnerAware: true,
		Page: true, InstallationRole: domain.NoInstallationRole,
		SharedKinds:   []string{"modelservice.profiles"},
		ResourceKinds: []*basev1.WorkScopeV1{Scope("modelservice.profiles", "invoke", "read", "admin"), Scope("modelservice.datasets", "read")},
		Roles: map[string][]*basev1.WorkScopeV1{
			state.AdminRole: {Scope("modelservice.profiles", "invoke", "read", "admin"), Scope("modelservice.datasets", "read")},
			state.UserRole:  {Scope("modelservice.profiles", "read")},
		}}
}

// Runtime is the module documents fans work out through.
func Runtime(generation uint64) state.Manifest {
	return state.Manifest{Name: "runtime", Principal: "runtime", Kind: "module", Generation: generation,
		ResourceKinds: []*basev1.WorkScopeV1{Scope("runtime.task", "admit", "read")}}
}

// Records is a module page declaring roles, which the directory page reads.
// Its user reads records and its admin writes them; each role reaches the
// model through its binding, as documents does, so a person's chain crosses
// modules on the role they hold here. It checks no owner, as the record
// store does.
func Records(generation uint64) state.Manifest {
	return state.Manifest{Name: "records", Principal: "records", Kind: "module", Generation: generation,
		Page: true, InstallationRole: domain.NoInstallationRole,
		ResourceKinds: []*basev1.WorkScopeV1{Scope("records.records", "read", "write"), Scope("records.types", "read"), Scope("records.collection", "read", "admin")},
		Roles: map[string][]*basev1.WorkScopeV1{
			state.AdminRole: {Scope("records.records", "read", "write"), Scope("records.types", "read"), Scope("records.collection", "read", "admin"),
				Scope("modelservice.profiles", "invoke", "read"), Scope("modelservice.datasets", "read")},
			state.UserRole: {Scope("records.records", "read"), Scope("records.types", "read"), Scope("records.collection", "read"), Scope("modelservice.profiles", "read")},
		},
		Bindings: map[string]state.Binding{"model": Documents(generation).Bindings["model"]}}
}

// OrgDirectory is a module page declaring roles; it reads and writes records
// for a person through its binding records, which is the binding its hop on
// their context names, and a lookup through it reads alone. Its user reads
// through each binding and its admin writes. It checks no owner, as the
// directory does.
func OrgDirectory(generation uint64) state.Manifest {
	return state.Manifest{Name: "org-directory", Principal: "org-directory", Kind: "module", Generation: generation,
		Page: true, InstallationRole: domain.NoInstallationRole,
		ResourceKinds: []*basev1.WorkScopeV1{Scope("directory.entry", "read", "write")},
		Roles: map[string][]*basev1.WorkScopeV1{
			state.AdminRole: {Scope("directory.entry", "read", "write"), Scope("records.records", "read", "write"), Scope("documents", "read", "write")},
			state.UserRole:  {Scope("directory.entry", "read"), Scope("records.records", "read"), Scope("documents", "read")},
		},
		Bindings: map[string]state.Binding{
			"records": {ID: "records", Audience: "records",
				InvokeScopes: []*basev1.WorkScopeV1{Scope("records.records", "read", "write")}, HeadlessScopes: []*basev1.WorkScopeV1{Scope("records.records", "read")},
				LookupScopes: []*basev1.WorkScopeV1{Scope("records.records", "read")}},
			// The page asks documents for a person: the first hop of a delegate chain.
			"documents": {ID: "documents", Audience: "documents",
				InvokeScopes: []*basev1.WorkScopeV1{Scope("documents", "read", "write")}, HeadlessScopes: []*basev1.WorkScopeV1{Scope("documents", "read")},
				LookupScopes: []*basev1.WorkScopeV1{Scope("documents", "read")}},
		}}
}

// Wiki is a solution.
func Wiki(generation uint64) state.Manifest {
	return state.Manifest{Name: "wiki", Principal: "wiki", Kind: "solution", InstallationRole: "solution", Generation: generation, OwnerAware: true,
		ResourceKinds: []*basev1.WorkScopeV1{Scope("wiki.page", "read", "write", "publish")},
		Roles: map[string][]*basev1.WorkScopeV1{
			"solution":      {Scope("wiki.page", "read")},
			state.AdminRole: {Scope("wiki.page", "read", "write", "publish")},
			state.UserRole:  {Scope("wiki.page", "read")},
		}}
}

// ReleaseKeyID names the release key the kit pins; its seed is fixed so a run
// reproduces its signatures, and no deployed anchor ever pins it.
const ReleaseKeyID = "local-authority-release"

func releaseSigner() *solutionhost.InMemorySigner {
	seed := sha256.Sum256([]byte("local authority release key: " + ReleaseKeyID))
	signer, err := solutionhost.NewInMemorySigner(ReleaseKeyID, ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		panic(err)
	}
	return signer
}

// ReleaseVerifier pins the kit's release key for the host domain.
func ReleaseVerifier(t *testing.T, domain string) *solutionhost.Verifier {
	t.Helper()
	return releaseVerifier(t, domain, releaseSigner())
}

// NewRelease gives an isolated fixture its own delivery signing key and trust.
func NewRelease(t *testing.T, domain string) (*solutionhost.InMemorySigner, *solutionhost.Verifier) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := solutionhost.NewInMemorySigner(ReleaseKeyID, key)
	if err != nil {
		t.Fatal(err)
	}
	return signer, releaseVerifier(t, domain, signer)
}

// NewReleaseKey is a release key of its own, under id: what a publisher
// that rotates its key signs with next.
func NewReleaseKey(t *testing.T, id string) *solutionhost.InMemorySigner {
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

// Pinning is the trust of a host that pins exactly these release keys for
// domain: the verifier of a delivery's manifest, and the keys by id for the
// authority's document delivered with it.
func Pinning(t *testing.T, domain string, signers ...*solutionhost.InMemorySigner) (*solutionhost.Verifier, map[string]crypto.PublicKey) {
	t.Helper()
	var pins []solutionhost.PinnedKey
	keys := map[string]crypto.PublicKey{}
	for _, signer := range signers {
		der, err := x509.MarshalPKIXPublicKey(signer.Public())
		if err != nil {
			t.Fatal(err)
		}
		pins = append(pins, solutionhost.PinnedKey{KeyID: signer.KeyID(), PublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
			Kind: solutionhost.KeyKindRelease, OwnershipDomains: []string{domain}})
		keys[signer.KeyID()] = signer.Public()
	}
	set, err := solutionhost.NewPinnedKeySet(pins...)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := solutionhost.NewVerifier(set)
	if err != nil {
		t.Fatal(err)
	}
	return verifier, keys
}

func releaseVerifier(t *testing.T, domain string, signer *solutionhost.InMemorySigner) *solutionhost.Verifier {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	pem := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	keys, err := solutionhost.NewPinnedKeySet(solutionhost.PinnedKey{KeyID: ReleaseKeyID, PublicKeyPEM: pem, Kind: solutionhost.KeyKindRelease, OwnershipDomains: []string{domain}})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := solutionhost.NewVerifier(keys)
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

// SignDocument signs a manifest document with the kit's release key: the DSSE
// envelope a carrier pairs with the document.
func SignDocument(document []byte) ([]byte, error) {
	return solutionhost.SignEnvelope(document, releaseSigner())
}

// SignAuthority signs the authority's own document with the same release key.
func SignAuthority(document []byte) ([]byte, error) {
	signer := releaseSigner()
	return delivery.Sign(document, signer.KeyID(), signer.Sign)
}

// ReleaseKeys pins the kit's release key by id, for the authority's document.
func ReleaseKeys() map[string]crypto.PublicKey {
	return map[string]crypto.PublicKey{ReleaseKeyID: releaseSigner().Public()}
}

// CarrierAuthority admits a credential as the named module's own workload under
// the launcher: on a native run the module's process delivers its own manifest.
// A module's first manifest arrives before it is composed, so the credential is
// attested by the anchor alone and not by the composition.
func (k *Kit) CarrierAuthority(ctx context.Context, credential, module string) error {
	attester, err := native.NewAttester(k.Launcher.Anchor())
	if err != nil {
		return err
	}
	attested, err := attester.Attest(ctx, credential, Audience)
	if err != nil {
		return err
	}
	if attested.Workload.Module != module {
		return fmt.Errorf("the carrier is %s, not %s", attested.Workload.Module, module)
	}
	return nil
}

// Proposals is a second solution, composed by tests that install one.
func Proposals(generation uint64) state.Manifest {
	return state.Manifest{Name: "proposals", Principal: "proposals", Kind: "solution", InstallationRole: "solution", Generation: generation, OwnerAware: true,
		ResourceKinds: []*basev1.WorkScopeV1{Scope("proposals.item", "read", "write")},
		Roles: map[string][]*basev1.WorkScopeV1{
			"solution":      nil,
			state.AdminRole: {Scope("proposals.item", "read", "write")},
			state.UserRole:  {Scope("proposals.item", "read")},
		}}
}

// Seated is who the kit seats on its module pages, by role: Maya is the user
// and Rémi the admin of records, the directory, evaluation and the model. Alex and Zoë
// administer their organisations and hold no role on any of them; the
// composition document seats the wiki's people.
func Seated() map[string][]string {
	return map[string][]string{state.UserRole: {"maya"}, state.AdminRole: {"remi"}}
}

// seat grants each role of each module page the kit composes to the people
// Seated names, at Acme.
func (k *Kit) seated() error {
	for _, page := range []string{"records", "org-directory", "evaluation", "model"} {
		// In one order every time: two starts seat alike, grant for grant.
		seats := Seated()
		for _, role := range slices.Sorted(maps.Keys(seats)) {
			for _, person := range seats[role] {
				if err := k.State.GrantRole(domain.RoleGrant{InstallationID: state.InstallationID("acme", page), Role: role, PersonID: person}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Matrix states what the fixture grants, allow and deny: the roles of an
// installation at its target, a solution's or a module page's, and nothing
// else. No organisation role reaches a module, the administrator's included,
// and nothing crosses organisations.
func Matrix() []conformance.Expectation {
	allow := func(token, audience, kind, action string) conformance.Expectation {
		return conformance.Expectation{Token: token, Audience: audience, Kind: kind, Action: action, Allowed: true}
	}
	deny := func(token, audience, kind, action string) conformance.Expectation {
		return conformance.Expectation{Token: token, Audience: audience, Kind: kind, Action: action}
	}
	return []conformance.Expectation{
		// Documents declares no roles: nobody's own session holds anything
		// there, the organisation's administrator's included.
		deny("fixture-maya", "documents", "documents", "read"), deny("fixture-maya", "documents", "documents", "write"),
		deny("fixture-remi", "documents", "documents", "write"), deny("fixture-remi", "documents", "documents", "ingest"),
		deny("fixture-alex", "documents", "documents", "ingest"), deny("fixture-alex", "documents", "documents.collection", "admin"),
		deny("fixture-alex", "documents", "documents.collection", "share"),
		// Records, a module page: Maya its user reads, Rémi its admin writes,
		// and Alex, who administers Acme and holds no role on it, is refused.
		allow("fixture-maya", "records", "records.records", "read"), deny("fixture-maya", "records", "records.records", "write"),
		allow("fixture-remi", "records", "records.records", "write"), deny("fixture-remi", "records", "records.types", "write"),
		deny("fixture-alex", "records", "records.records", "read"), deny("fixture-dev", "records", "records.records", "read"),
		deny("fixture-no-roles", "records", "records.records", "read"),
		// Evaluation, a module page: its user reads runs and scores, its admin
		// runs, publishes and approves, and no organisation role does either.
		allow("fixture-maya", "evaluation", "evaluation.runs", "read"), deny("fixture-maya", "evaluation", "evaluation.runs", "write"),
		deny("fixture-maya", "evaluation", "evaluation.labels", "approve"),
		allow("fixture-remi", "evaluation", "evaluation.runs", "write"), allow("fixture-remi", "evaluation", "evaluation.online", "read"),
		allow("fixture-remi", "evaluation", "evaluation.labels", "approve"), allow("fixture-remi", "evaluation", "evaluation.definitions", "publish"),
		deny("fixture-alex", "evaluation", "evaluation.labels", "approve"), deny("fixture-alex", "evaluation", "evaluation.runs", "read"),
		deny("fixture-dev", "evaluation", "evaluation.labels", "approve"), deny("fixture-dev", "evaluation", "evaluation.runs", "write"),
		// The model, a module page: its user reads profiles and invokes none,
		// and nobody unseated holds anything.
		allow("fixture-maya", "model", "modelservice.profiles", "read"), deny("fixture-maya", "model", "modelservice.profiles", "invoke"),
		deny("fixture-alex", "model", "modelservice.profiles", "read"), deny("fixture-no-roles", "model", "modelservice.profiles", "read"),
		// The wiki: the installation's roles. Rémi, an admin of records, is a
		// user at the wiki like Maya: a user reads and asks, and only the
		// wiki's admin writes and publishes.
		allow("fixture-alex", "wiki", "wiki.page", "publish"), allow("fixture-maya", "wiki", "wiki.page", "read"),
		deny("fixture-maya", "wiki", "wiki.page", "write"), deny("fixture-maya", "wiki", "wiki.page", "publish"),
		allow("fixture-remi", "wiki", "wiki.page", "read"), deny("fixture-remi", "wiki", "wiki.page", "write"),
		deny("fixture-remi", "wiki", "wiki.page", "publish"),
		// Globex: its own installation of the wiki, and nothing at Acme's
		// pages or at a module with no roles.
		allow("fixture-zoe", "wiki", "wiki.page", "publish"), allow("fixture-omar", "wiki", "wiki.page", "read"),
		deny("fixture-omar", "wiki", "wiki.page", "write"), deny("fixture-omar", "wiki", "wiki.page", "publish"), deny("fixture-zoe", "documents", "documents", "write"),
		deny("fixture-zoe", "documents", "documents.collection", "read"),
		deny("fixture-omar", "documents", "documents.collection", "read"),
		deny("fixture-omar", "documents", "documents", "read"),
		deny("fixture-zoe", "records", "records.records", "read"), deny("fixture-omar", "records", "records.records", "read"),
	}
}

// testkitDir locates the checked-out test assets even when Go trims source paths.
func testkitDir() string {
	_, file, _, _ := runtime.Caller(0)
	if filepath.IsAbs(file) {
		return filepath.Dir(file)
	}
	dir, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return filepath.Join(dir, "pkg", "business", "testkit")
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			panic("local authority test assets require a checkout of the gateway module")
		}
		dir = parent
	}
}

// FixturePath is the test kit's fixture (fixture.yaml beside this file): the
// matrix the authority's tests run on. It is not the fixture a run is given;
// ShippedFixturePath is.
func FixturePath() string {
	return filepath.Join(testkitDir(), "fixture.yaml")
}

// ShippedFixturePath is the fixture a run is given (`--fixture local`): the
// three people a walk needs, of Acme, and Zoë, who administers Globex.
func ShippedFixturePath() string {
	return filepath.Join(testkitDir(), "..", "..", "..", "fixtures", "local.yaml")
}

// CompositionPath is the test kit's fixture-composition document.
func CompositionPath() string {
	return filepath.Join(testkitDir(), "testdata", "composition.yaml")
}

// DefaultCompositionPath is the empty fixture-composition document the
// authority module ships for a composition that supplies none.
func DefaultCompositionPath() string {
	return filepath.Join(testkitDir(), "..", "..", "..", "..", "..", "..", "configurations", "local", "fixture-composition.yaml")
}

// Bare is a state and an issuer with nothing composed and no fixture loaded.
func Bare(t *testing.T) *Kit {
	t.Helper()
	// Existing fixtures keep their readable epoch and advancing wall clock.
	now := time.Date(2026, 10, 21, 12, 0, 0, 0, time.UTC)
	started := time.Now()
	k := bareWithClock(t, func() time.Time { return now.Add(time.Since(started)) })
	k.Now = now
	return k
}

func bareWithClock(t *testing.T, clock func() time.Time) *Kit {
	t.Helper()
	_, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return bareWithSigner(t, clock, signing)
}

func bareWithSigner(t *testing.T, clock func() time.Time, signing crypto.Signer) *Kit {
	t.Helper()
	launcher := newLauncher(t)
	// The kit is a local run: it serves advice, as the local authority does
	// when the composition names its run "local".
	cfg := issuer.Config(Audience, "local-1", signing, clock)
	cfg.Advisory = true
	// And the local profile: the one host that may observe agent bounds.
	cfg.LocalProfile = true
	made := &decisions{}
	cfg.Decisions = made.record
	st, err := state.New(launcher.Anchor(), Audience, cfg)
	if err != nil {
		t.Fatal(err)
	}
	is, err := issuer.NewWithSigningKey(st, Audience, "local-1", signing.Public())
	if err != nil {
		t.Fatal(err)
	}
	return &Kit{State: st, Launcher: launcher, Now: clock(), Issuer: is, decisions: made}
}

// newLauncher is a run's launcher with every workload the kit's tests start
// declared.
func newLauncher(t *testing.T) *native.Issuer {
	t.Helper()
	launcher, err := native.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	// The launcher declares the processes it starts, one per module; its anchor
	// vouches for exactly those.
	// The suite's own modules are declared too: the suite delivers their
	// manifests from their own workloads.
	// robin and assistant are declared for the artifact tests, which compose
	// them themselves.
	for _, module := range []string{"conformance-production-withdrawn", "conformance-production-narrowed", "conformance-production-late", "conformance-production-revoked", "conformance-production-uninstalled", "conformance-production-replica-revoked", "conformance-production-replica-uninstalled", "conformance-production-replica-late", "conformance-fresh-unserved", "conformance-fresh-unserved-target", "conformance-fresh-unserved-onward", "conformance-production", "model", "runtime", "records", "org-directory", "documents", "wiki", "proposals", "conformance-probe", "conformance-probe-relay", "conformance-unsigned", "conformance-uninstalled", "conformance-solution", "conformance-methods", "conformance-resource-method", "robin", "assistant", "evaluation", "principal-a", "principal-b", "principal-c", "principal-store", "principal-legacy-store", "conformance-owner-a", "conformance-owner-b", "conformance-store", "conformance-declared", "conformance-declared-store", "conformance-page-module", "conformance-page-calls", "conformance-page-ledger", "conformance-page-store", "conformance-page-attach", "conformance-headless-roles", "conformance-redelivered", "conformance-reach", "conformance-reach-store", "conformance-through", "conformance-through-relay", "conformance-through-other-relay", "conformance-through-vault", "conformance-through-vault-paged", "conformance-through-paged", "conformance-reread", "conformance-reread-vault", "conformance-dependency", "conformance-dependency-desk", "conformance-dependency-desk-bad", "conformance-dependency-vault", "conformance-consent-caller", "conformance-consent-book", "conformance-unattended", "conformance-fresh-declared", "conformance-fresh-approved", "conformance-fresh-revoked", "conformance-fresh-revoked-live", "conformance-fresh-down", "conformance-fresh-suspended", "conformance-fresh-delegated", "conformance-fresh-dep-vault", "conformance-fresh-listed", "conformance-profiles", "conformance-enforcement", "conformance-unlisted", "conformance-unprotected", "conformance-fresh-delegate", "conformance-fresh-dep", "conformance-fresh-dep-desk"} {
		launcher.Declare(Workload(module))
	}
	// The delegation cases' modules, which the suite names itself.
	for _, module := range conformance.DelegationModules() {
		launcher.Declare(Workload(module))
	}
	launcher.Declare(HopWorkload())
	launcher.Declare(EdgeWorkload())
	// The production suite's narrowed module runs a second service.
	launcher.Declare(ServiceWorkload("conformance-production-narrowed", "probe"))
	return launcher
}

// New composes the suite's modules, loads the fixture, applies the test
// kit's composition document, which installs the wiki, and seats the kit's
// people on its module pages (Seated).
func New(t *testing.T) *Kit {
	t.Helper()
	return compose(t, Bare(t), whole)
}

// NewWithSigner composes the same fixture with the requested Work Context signer.
func NewWithSigner(t *testing.T, signing crypto.Signer) *Kit {
	t.Helper()
	return compose(t, bareWithSigner(t, time.Now, signing), whole)
}

// NewWithClock composes an isolated host using the caller's issuance/check clock.
func NewWithClock(t *testing.T, clock func() time.Time) *Kit {
	t.Helper()
	return compose(t, bareWithClock(t, clock), whole)
}

// Conformance is New with the fixture's people, roles and teams alone: what
// the fixture seats on every role-gated target (its `installations` rows) is
// left out. The conformance suite and the carrier lifecycle tests hold the
// installation interface to the exact grants of targets they install
// themselves, so the host's own standing people would be a second actor in
// every assertion; the saas host's harness seeds its own people the same way
// (host-interface-conformance.yaml), without the row standing for every target.
func Conformance(t *testing.T) *Kit {
	t.Helper()
	return compose(t, Bare(t), withoutStanding)
}

// ConformanceWithClock is Conformance with the caller's clock.
func ConformanceWithClock(t *testing.T, clock func() time.Time) *Kit {
	t.Helper()
	return compose(t, bareWithClock(t, clock), withoutStanding)
}

func whole(data []byte) []byte { return data }

// withoutStanding is the fixture with its installations rows removed.
func withoutStanding(data []byte) []byte {
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		panic(err)
	}
	delete(doc, "installations")
	out, err := yaml.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return out
}

func compose(t *testing.T, k *Kit, fixture func([]byte) []byte) *Kit {
	t.Helper()
	if err := composed(k, fixture); err != nil {
		t.Fatal(err)
	}
	return k
}

// composed is compose, answering why it could not.
func composed(k *Kit, fixture func([]byte) []byte) error {
	for _, m := range []state.Manifest{Model(1), Runtime(1), Records(1), OrgDirectory(1), Documents(1), Wiki(1), Evaluation(1)} {
		if _, err := k.State.ApplyManifest(m); err != nil {
			return err
		}
	}
	// The fixture and the composition are loaded after the modules are
	// composed: a module installation exists per organisation, and the
	// composition installs the wiki.
	for _, load := range []struct {
		path  string
		apply func([]byte) error
	}{
		{FixturePath(), func(data []byte) error { return k.State.LoadFixture(context.Background(), fixture(data)) }},
		{CompositionPath(), func(data []byte) error { _, err := k.State.ApplyComposition(context.Background(), data); return err }},
	} {
		data, err := os.ReadFile(load.path)
		if err != nil {
			return err
		}
		if err := load.apply(data); err != nil {
			return err
		}
	}
	// The kit's own seats are seeding, as the fixture's are: a process that
	// starts over a seeded store grants nothing again.
	if !k.State.Restarted() {
		return k.seated()
	}
	return nil
}
