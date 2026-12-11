package state

import (
	"strings"
	"testing"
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
