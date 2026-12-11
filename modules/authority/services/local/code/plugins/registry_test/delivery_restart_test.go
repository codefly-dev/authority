// What the local authority admitted of a delivery, across a restart, and
// when the process dies between admitting it and applying it. Run with every
// go test, on journals in the process; the production profile holds the
// same over the wire on Postgres (conformance RunProduction).
package registry_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	delivery "github.com/codefly-dev/authority/libraries/delivery/go"
	"google.golang.org/protobuf/proto"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	"github.com/codefly-dev/authority/libraries/solutionhost/go"

	"gateway/pkg/business/state"
	"gateway/pkg/business/testkit"
	compositionv1 "gateway/pkg/gen/host/composition/v1"
)

// deliver delivers one generation of module to the host serving, as the CLI
// does: removed delivers its withdrawal.
func deliver(t *testing.T, host *served, signer *solutionhost.InMemorySigner, module string, generation uint64, removed bool) error {
	t.Helper()
	m := &solutionhost.ModuleManifest{
		Schema: solutionhost.SchemaModuleManifestV1, Binding: module, Alias: module, Kind: solutionhost.Kind("module"), Generation: generation, Removed: removed,
		Host:    solutionhost.HostTarget{Coordinate: "local", Domain: "local"},
		Release: solutionhost.Release{Publisher: "conformance", Name: module, Version: "0.1.0"},
	}
	if !removed {
		m.Workloads = []solutionhost.Workload{{Service: module, Container: "app"}}
		m.Authority = &solutionhost.Authority{Principal: module, ResourceKinds: []string{"conformance.production-withdrawn"}}
	}
	payload, err := solutionhost.SignedPayload(m)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := solutionhost.SignEnvelope(payload, signer)
	if err != nil {
		t.Fatal(err)
	}
	_, err = compositionv1.NewCompositionServiceClient(host.conn).ApplyManifest(context.Background(), &compositionv1.ApplyManifestRequest{
		Carrier: &compositionv1.SignedManifestV1{Document: payload, Envelope: envelope}, Credential: host.kit.Credential(t, module)})
	return err
}

// A withdrawal is admitted before it is applied, in the store. A process
// that dies between the two leaves a withdrawal admitted and a module still
// standing; the process that starts next withdraws it before it serves, and
// a later generation is refused, as a withdrawal is terminal. Kept after it
// was applied, the same death left a module the next process had never
// admitted: it took the generation the first had refused.
func TestAWithdrawalTheProcessDiedInTheMiddleOfIsFinishedByTheNextStart(t *testing.T) {
	const module = "conformance-production-withdrawn"
	o := testkit.NewOutliving(t)
	signer, verifier := testkit.NewRelease(t, "local")
	host := serve(t, o, signer, verifier)
	if err := deliver(t, host, signer, module, 1, false); err != nil {
		t.Fatal(err)
	}
	standing := func(host *served) bool {
		inst, ok := host.kit.State.Installation(state.InstallationID("acme", module))
		return ok && inst.Status == domain.Active
	}
	if !standing(host) {
		t.Fatal("the delivered module is not installed: the case would prove nothing")
	}
	// The store takes the admission and refuses what follows it.
	journal := o.Journal.(*memstore.MemoryJournal)
	down := errors.New("the process died here")
	journal.FailOn = func(commit int) error {
		if commit >= 2 {
			return down
		}
		return nil
	}
	if err := deliver(t, host, signer, module, 2, true); err == nil {
		t.Fatal("a withdrawal the store took half of was reported made")
	}
	journal.FailOn = nil
	if !standing(host) {
		t.Fatal("the module was withdrawn after all: the case would prove nothing of a withdrawal cut short")
	}

	host.stop()
	host = serve(t, o, signer, verifier)
	if standing(host) {
		t.Fatal("the withdrawal the last process admitted and did not apply was not finished: the module is installed")
	}
	if err := deliver(t, host, signer, module, 3, false); err == nil {
		t.Fatal("a generation after a withdrawal admitted before the restart is admitted after it")
	}
	// The withdrawal delivered again is a replay, and changes nothing.
	if err := deliver(t, host, signer, module, 2, true); err != nil {
		t.Fatalf("the withdrawal, delivered again after the restart: %v", err)
	}
}

// carried is one generation of module as the CLI delivers it, signed.
func carried(t *testing.T, signer *solutionhost.InMemorySigner, module string, generation uint64, removed bool) (payload, envelope []byte) {
	t.Helper()
	m := &solutionhost.ModuleManifest{
		Schema: solutionhost.SchemaModuleManifestV1, Binding: module, Alias: module, Kind: solutionhost.Kind("module"), Generation: generation, Removed: removed,
		Host:    solutionhost.HostTarget{Coordinate: "local", Domain: "local"},
		Release: solutionhost.Release{Publisher: "conformance", Name: module, Version: "0.1.0"},
	}
	if !removed {
		m.Workloads = []solutionhost.Workload{{Service: module, Container: "app"}}
		m.Authority = &solutionhost.Authority{Principal: module, ResourceKinds: []string{"conformance.production-withdrawn"}}
	}
	payload, err := solutionhost.SignedPayload(m)
	if err != nil {
		t.Fatal(err)
	}
	if envelope, err = solutionhost.SignEnvelope(payload, signer); err != nil {
		t.Fatal(err)
	}
	return payload, envelope
}

// deliverInProcess delivers one generation of module with the authority's
// document beside it, declaring the in-process enforcement profile.
func deliverInProcess(t *testing.T, host *served, signer *solutionhost.InMemorySigner, module string, generation uint64) error {
	t.Helper()
	payload, envelope, document, signed := inProcessDelivery(t, signer, module, generation)
	_, err := compositionv1.NewCompositionServiceClient(host.conn).ApplyManifest(context.Background(), &compositionv1.ApplyManifestRequest{
		Carrier:   &compositionv1.SignedManifestV1{Document: payload, Envelope: envelope},
		Authority: &compositionv1.SignedManifestV1{Document: document, Envelope: signed}, Credential: host.kit.Credential(t, module)})
	return err
}

// inProcessDelivery is one generation of module and the authority's
// document beside it, declaring the in-process enforcement profile, signed.
func inProcessDelivery(t *testing.T, signer *solutionhost.InMemorySigner, module string, generation uint64) (payload, envelope, document, signed []byte) {
	t.Helper()
	payload, envelope = carried(t, signer, module, generation, false)
	sum := sha256.Sum256(payload)
	document, err := (proto.MarshalOptions{Deterministic: true}).Marshal(&compositionv1.AuthorityManifestV1{
		Module: module, Generation: generation, CoreManifestDigest: "sha256:" + hex.EncodeToString(sum[:]), Enforcement: domain.EnforcementInProcess})
	if err != nil {
		t.Fatal(err)
	}
	if signed, err = delivery.Sign(document, signer.KeyID(), signer.Sign); err != nil {
		t.Fatal(err)
	}
	return payload, envelope, document, signed
}

func heldOf(host *served, module string) (state.HeldDelivery, uint64) {
	for _, held := range host.kit.State.HeldDeliveries() {
		if manifest, err := held.Carrier.Manifest(); err == nil && manifest.Alias == module {
			return held, manifest.Generation
		}
	}
	return state.HeldDelivery{}, 0
}

// What a host holds of a delivery says, in its type, who verified it. The
// process that admitted it holds a *solutionhost.Delivered, which only the
// verifier makes. The process that starts next holds a RestoredDelivery: the
// journal's word that an earlier process verified and admitted it, which
// this one did not. The signature is kept beside the bytes, so the delivery
// verifies again, on demand, against the keys the host pins.
func TestARestoredDeliveryIsNotOneThisProcessVerifiedAndItsSignatureIsKept(t *testing.T) {
	const module = "conformance-production-late"
	o := testkit.NewOutliving(t)
	signer, verifier := testkit.NewRelease(t, "local")
	host := serve(t, o, signer, verifier)
	if err := deliver(t, host, signer, module, 1, false); err != nil {
		t.Fatal(err)
	}
	held, _ := heldOf(host, module)
	if _, verified := held.Carrier.(*solutionhost.Delivered); !verified {
		t.Fatalf("the process that verified the delivery holds it as %T", held.Carrier)
	}

	host.stop()
	host = serve(t, o, signer, verifier)
	held, generation := heldOf(host, module)
	if generation != 1 {
		t.Fatalf("after the restart the host holds generation %d of the delivery", generation)
	}
	restored, ok := held.Carrier.(*state.RestoredDelivery)
	if !ok {
		t.Fatalf("after the restart the delivery is held as %T: a process that verified nothing holds what reads as verified", held.Carrier)
	}
	if len(held.Envelope) == 0 {
		t.Fatal("the signature the delivery was verified under was not kept")
	}
	again, err := solutionhost.VerifyDelivered(context.Background(), &solutionhost.Signed{Document: restored.Payload(), Envelope: restored.Envelope()}, verifier)
	if err != nil {
		t.Fatalf("the kept delivery does not verify again against the pinned keys: %v", err)
	}
	if again.Signer() != restored.Signer() {
		t.Fatalf("verified again, the delivery is signed by %+v; the journal says %+v", again.Signer(), restored.Signer())
	}
}

// A start over deliveries an earlier process kept reads each again. What
// the store holds was composed by the binary that ran before: where that
// one read a declaration more widely than this one does, the module is
// narrowed when this one starts, with no redelivery. Left to the module's
// next release, the wider reading stood for as long as nobody released.
func TestAStartReadsAgainTheDeliveriesItKeptAndNarrowsWhatAnOlderReaderComposed(t *testing.T) {
	const module, extra = "conformance-production-late", "conformance.read-by-the-older-binary"
	o := testkit.NewOutliving(t)
	signer, verifier := testkit.NewRelease(t, "local")
	host := serve(t, o, signer, verifier)
	if err := deliver(t, host, signer, module, 1, false); err != nil {
		t.Fatal(err)
	}
	// The older binary read one more kind out of the same delivery.
	wider, ok := host.kit.State.Module(module)
	if !ok {
		t.Fatal("the delivered module is not composed")
	}
	wider.ResourceKinds = append(wider.ResourceKinds, testkit.Scope(extra, "read"))
	if err := host.kit.State.HoldComposed(wider); err != nil {
		t.Fatal(err)
	}
	serves := func(host *served) bool {
		m, _ := host.kit.State.Module(module)
		for _, kind := range m.ResourceKinds {
			if kind.GetResourceKind() == extra {
				return true
			}
		}
		return false
	}
	if !serves(host) {
		t.Fatal("the store does not hold the older reading: the case would prove nothing")
	}

	host.stop()
	host = serve(t, o, signer, verifier)
	if serves(host) {
		t.Fatal("after the restart the module still serves what only the older binary read out of its delivery: the start did not read the kept delivery again")
	}
	if _, generation := heldOf(host, module); generation != 1 {
		t.Fatalf("the re-read changed the generation held to %d", generation)
	}
}

// An admission the core never took does not stay in the way. The process
// keeps the admission of a generation and dies before the core applies it;
// by the time it is delivered again the core refuses it (the host's rules
// changed). The binding goes back to the admission before it, so the
// generation that follows, or a withdrawal at that generation, is decided
// against what the core actually holds. Left standing, the refused
// generation answered every later delivery at its number as a rewrite.
func TestAnAdmissionTheCoreRefusesAtItsReplayIsCleared(t *testing.T) {
	const module = "conformance-production-narrowed"
	o := testkit.NewOutliving(t)
	o.Enforcement = map[string]string{module: domain.EnforcementInProcess}
	signer, verifier := testkit.NewRelease(t, "local")
	host := serve(t, o, signer, verifier)
	if err := deliverInProcess(t, host, signer, module, 1); err != nil {
		t.Fatal(err)
	}
	// Generation 2 is admitted and kept; the store takes nothing after that.
	journal := o.Journal.(*memstore.MemoryJournal)
	down := errors.New("the process died here")
	journal.FailOn = func(commit int) error {
		if commit >= 2 {
			return down
		}
		return nil
	}
	if err := deliverInProcess(t, host, signer, module, 2); err == nil {
		t.Fatal("a generation the store took half of was reported applied")
	}
	journal.FailOn = nil
	if kept := string(host.kit.State.Store().Record("host/deliveries")); !strings.Contains(kept, `"Unapplied":true`) {
		t.Fatal("the admission of generation 2 was not kept as one still to apply: the case would prove nothing")
	}
	if _, generation := heldOf(host, module); generation != 1 {
		t.Fatalf("with generation 2 admitted and not applied, the host holds generation %d, want the 1 the core holds", generation)
	}

	// The next run's composition no longer permits the in-process profile.
	host.stop()
	o.Enforcement = nil
	host = serve(t, o, signer, verifier)
	if err := deliverInProcess(t, host, signer, module, 2); err == nil {
		t.Fatal("the core applied a generation under a profile the host no longer permits")
	}
	if _, generation := heldOf(host, module); generation != 1 {
		t.Fatalf("after the core refused generation 2 at its replay the host holds generation %d of the binding, want the 1 the core holds", generation)
	}
	// A withdrawal at that generation is decided against generation 1.
	if err := deliver(t, host, signer, module, 2, true); err != nil {
		t.Fatalf("a withdrawal at the generation of the refused admission: %v", err)
	}
}

// A start that cannot read its kept deliveries again does not serve them on
// the earlier reading. With no delivery trust (no verifier, no pinned keys:
// the service started without its trust directory) nothing tells whether
// this binary reads a kept delivery as the one before it did, so each module
// a kept delivery composed is refused by name: nothing is checked at it and
// its workloads are not verified. Everything else is served. Left as it was,
// the module went on serving whatever the older binary had read.
func TestAStartThatCannotReadItsKeptDeliveriesAgainRefusesTheirModulesAndServesTheRest(t *testing.T) {
	const module = "conformance-production-late"
	o := testkit.NewOutliving(t)
	signer, verifier := testkit.NewRelease(t, "local")
	host := serve(t, o, signer, verifier)
	if err := deliver(t, host, signer, module, 1, false); err != nil {
		t.Fatal(err)
	}
	if _, err := host.kit.State.VerifyWorkload(context.Background(), host.kit.Credential(t, module)); err != nil {
		t.Fatalf("the delivered module's workload is not verified by the process that admitted it: %v", err)
	}
	host.stop()

	// The next process, started with no delivery trust: it reads nothing again.
	k := o.Boot(t)
	if got := k.State.UnreadModules(); !slices.Equal(got, []string{module}) {
		t.Fatalf("a start that reads no kept delivery again refuses %v, want %s alone", got, module)
	}
	if err := k.State.RefusedModule(module); err == nil || !strings.Contains(err.Error(), "held from an earlier start") {
		t.Fatalf("the module of a kept delivery nothing read again: %v", err)
	}
	if _, err := k.State.VerifyWorkload(context.Background(), k.Credential(t, module)); err == nil {
		t.Fatal("a workload of a module whose kept delivery was not read again is verified")
	}
	if err := o.CheckAt(t, k, module); !testkit.NotServed(err) || !strings.Contains(err.Error(), "held from an earlier start") {
		t.Fatalf("a check of a capability at the module of a kept delivery nothing read again: %v", err)
	}
	if _, err := k.Issuer.Check(context.Background(), "any", module, ""); err == nil || testkit.NotServed(err) {
		t.Fatalf("a check of a token that proves nothing at that module: %v; want it refused and told nothing of the module", err)
	}
	// Everything else is served.
	if err := k.State.RefusedModule("records"); err != nil {
		t.Fatalf("a module no delivery composed is refused: %v", err)
	}
	if _, err := k.PersonIssue(t, "maya", "records"); err != nil {
		t.Fatalf("a module no delivery composed issues nothing: %v", err)
	}
	// The delivery is still held: a start with its trust reads it again.
	if _, generation := heldOf(&served{kit: k}, module); generation != 1 {
		t.Fatalf("the refused module's kept delivery is held at generation %d", generation)
	}
}
