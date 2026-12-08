package memstore

import (
	"cmp"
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

// suspensions lists those keep admits, oldest first and by id within one instant.
func (t tx) suspensions(keep func(domain.Suspension) bool) []domain.Suspension {
	var out []domain.Suspension
	for _, su := range t.s.suspensions {
		if keep(su) {
			out = append(out, su)
		}
	}
	slices.SortFunc(out, func(a, b domain.Suspension) int {
		return cmp.Or(a.SuspendedAt.Compare(b.SuspendedAt), cmp.Compare(a.ID, b.ID))
	})
	return out
}

// PutSuspension keeps su by id. There is no delete: a suspension is lifted,
// never removed.
func (t tx) PutSuspension(su domain.Suspension) error {
	t.mustWrite()
	t.s.suspensions[su.ID] = su
	return nil
}
