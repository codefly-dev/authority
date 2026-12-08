package memstore

import (
	"slices"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

var _ authority.SuspensionTx = tx{}

func (t tx) Suspension(id string) (domain.Suspension, error) {
	su, ok := t.s.suspensions[id]
	if !ok {
		return su, missing("suspension", id)
	}
	return su, nil
}

func (t tx) Suspensions(organization string) ([]domain.Suspension, error) {
	return t.suspensions(func(su domain.Suspension) bool {
		return organization == "" || su.Organization == "" || su.Organization == organization
	}), nil
}

func (t tx) StandingSuspensions(organization string) ([]domain.Suspension, error) {
	return t.suspensions(func(su domain.Suspension) bool {
		return su.Standing() && (su.Organization == "" || su.Organization == organization)
	}), nil
}

// suspensions lists those keep admits, in the order they were placed.
func (t tx) suspensions(keep func(domain.Suspension) bool) []domain.Suspension {
	var out []domain.Suspension
	for _, id := range t.s.suspensionOrder {
		if su := t.s.suspensions[id]; keep(su) {
			out = append(out, su)
		}
	}
	return out
}

// PutSuspension keeps su by id, at the place it was first put. There is no
// delete: a suspension is lifted, never removed.
func (t tx) PutSuspension(su domain.Suspension) error {
	t.mustWrite()
	if _, kept := t.s.suspensions[su.ID]; !kept {
		t.s.suspensionOrder = append(slices.Clone(t.s.suspensionOrder), su.ID)
	}
	t.s.suspensions[su.ID] = su
	return nil
}
