// What the local authority admitted of a delivery, across a restart, and
// when the process dies between admitting it and applying it. Run with every
// go test, on journals in the process; the production profile holds the
// same over the wire on Postgres (conformance RunProduction).
package registry_test

import (
	"context"
	"errors"
	"testing"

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
