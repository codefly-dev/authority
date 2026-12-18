package authority

import (
	"context"
	"errors"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// AppTx extends the transaction that owns the installation. Older stores
// can still serve ordinary pages. A host must support AppTx on every
// serving instance before it enables protected installations.
type AppTx interface {
	// AppPolicy returns domain.ErrNotFound if the installation has no policy.
	AppPolicy(organization, installationID string) (domain.AppPolicy, error)
	PutAppPolicy(domain.AppPolicy) error
	DeleteAppPolicy(organization, installationID string) error
}

// AppTargetProtected is an additional veto for legacy routes that can bypass
// a mint. Only a verified organization narrows this check. An opaque bearer
// cannot establish which installation the request addresses.
func (s *Service) AppTargetProtected(ctx context.Context, organization, target string) (bool, error) {
	if target == "" {
		return false, domain.Malformed("missing route target")
	}
	protected := false
	err := s.store.Read(ctx, func(tx Tx) error {
		apps, ok := underOverlay(tx).(AppTx)
		if !ok {
			return domain.NotNow("this store cannot verify app protection")
		}
		all, err := tx.Installations(organization)
		if err != nil {
			return err
		}
		for _, inst := range all {
			if inst.Target != target || (organization != "" && inst.Organization != organization) {
				continue
			}
			_, err := apps.AppPolicy(inst.Organization, inst.ID)
			if errors.Is(err, domain.ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			protected = true
			break
		}
		return nil
	})
	return protected, err
}
