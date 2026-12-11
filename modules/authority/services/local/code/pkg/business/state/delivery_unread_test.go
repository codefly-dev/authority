package state

import (
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/solutionhost/go"
)

// A kept delivery that does not read is an error to whoever reads the kept
// deliveries, never a record left out.
func TestAKeptDeliveryThatDoesNotReadFailsTheStartThatCannotReadItAgain(t *testing.T) {
	s := &State{deliveries: map[string]*appliedDelivery{
		"a-binding": {carrier: &RestoredDelivery{payload: []byte("not a manifest")}},
	}}
	if _, err := s.KeptDeliveries(); err == nil || !strings.Contains(err.Error(), "a-binding") {
		t.Fatalf("the kept deliveries leave out a record that does not read: %v", err)
	}
	// The same of the admission a record still to apply replaces.
	s.deliveries["a-binding"] = &appliedDelivery{carrier: s.deliveries["a-binding"].carrier, unapplied: true,
		replaced: &appliedDelivery{carrier: &RestoredDelivery{payload: []byte("nor this")}}}
	if _, err := s.KeptDeliveries(); err == nil {
		t.Fatal("a replaced delivery that does not read was passed over")
	}
}

// A host may hand a held carrier to another reader. Mutating that reader's
// decoded value must never change what subsequent workload checks see.
func TestRestoredDeliveryKeepsAPrivateReadingOfTheSignedBytes(t *testing.T) {
	manifest := &solutionhost.ModuleManifest{
		Schema:  solutionhost.SchemaModuleManifestV1,
		Binding: "test.local.reader", Alias: "reader", Kind: solutionhost.KindModule,
		Generation: 2, Removed: true,
		Host:    solutionhost.HostTarget{Coordinate: "test", Domain: "test"},
		Release: solutionhost.Release{Publisher: "test", Name: "reader", Version: "1.0.0"},
	}
	payload, err := solutionhost.SignedPayload(manifest)
	if err != nil {
		t.Fatal(err)
	}
	r, err := restoredOf(keptDelivery{Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	external, err := r.carrier.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	external.Removed = false
	for range 2 {
		held, err := r.readManifest()
		if err != nil || held == nil || !held.Removed || held != r.manifest {
			t.Fatalf("the held reading changed or was decoded again: %v", err)
		}
	}
}
