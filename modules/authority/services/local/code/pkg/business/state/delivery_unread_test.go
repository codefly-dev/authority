package state

import (
	"strings"
	"testing"
)

// A kept delivery that does not read cannot be named, so it cannot be
// refused: the start is told, and fails, where skipping the record would
// have served whatever module it composed.
func TestAKeptDeliveryThatDoesNotReadFailsTheStartThatCannotReadItAgain(t *testing.T) {
	s := &State{deliveries: map[string]*appliedDelivery{
		"a-binding": {carrier: &RestoredDelivery{payload: []byte("not a manifest")}},
	}}
	refused, err := s.RefuseUnreadDeliveries()
	if err == nil || !strings.Contains(err.Error(), "a-binding") {
		t.Fatalf("a kept delivery that does not read was passed over: refused %v, error %v", refused, err)
	}
	if _, err := s.KeptDeliveries(); err == nil {
		t.Fatal("the kept deliveries leave out a record that does not read")
	}
	// The same of the admission a record still to apply replaces.
	s.deliveries["a-binding"] = &appliedDelivery{carrier: s.deliveries["a-binding"].carrier, unapplied: true,
		replaced: &appliedDelivery{carrier: &RestoredDelivery{payload: []byte("nor this")}}}
	if _, err := s.RefuseUnreadDeliveries(); err == nil {
		t.Fatal("a replaced delivery that does not read was passed over")
	}
}
