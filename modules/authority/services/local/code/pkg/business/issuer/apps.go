package issuer

import (
	"context"
	"slices"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/delivery/go"
	"github.com/codefly-dev/authority/libraries/solutionhost/go"
)

// Apps resolves both credentials before selecting any installation.
func (i *Issuer) Apps(ctx context.Context, edge string, verifier *solutionhost.Verifier) (authority.AppAPI, error) {
	who, err := i.signedIn(ctx)
	if err != nil {
		return authority.AppAPI{}, err
	}
	w, err := i.state.AttestWorkload(ctx, edge)
	if err != nil || w.Module != EdgeModule || w.Service != EdgeService {
		return authority.AppAPI{}, domain.Refuse("the module edge is required")
	}
	return authority.AppAPI{Core: i.svc, Person: who, Projection: func(ctx context.Context, target string) (domain.AppPolicy, error) {
		kept, err := i.state.KeptDeliveries()
		if err != nil {
			return domain.AppPolicy{}, err
		}
		var policy domain.AppPolicy
		for _, d := range kept {
			if !slices.Contains(d.Modules, target) {
				continue
			}
			if verifier == nil || d.Unapplied || policy.Target != "" || d.Latest.Authority == nil {
				return domain.AppPolicy{}, domain.NotNow("no unambiguous applied solution release")
			}
			signed, err := solutionhost.VerifyDelivered(ctx, &solutionhost.Signed{Document: d.Latest.Carrier.Payload(), Envelope: d.Latest.Envelope}, verifier)
			if err != nil {
				return domain.AppPolicy{}, domain.NotNow("solution signature is unavailable")
			}
			m, err := signed.Manifest()
			if err != nil || m.Removed || m.Alias != target || m.Binding != d.Binding || m.Authority == nil || m.Kind != "solution" || len(m.Apps) == 0 {
				return domain.AppPolicy{}, domain.NotNow("no signed app projection")
			}
			policy = domain.AppPolicy{Target: target, Digest: delivery.Digest(signed.Payload()), Generation: m.Generation, Apps: m.Apps}
		}
		if policy.Target == "" {
			return domain.AppPolicy{}, domain.Missing("signed app projection")
		}
		return policy, nil
	}}, nil
}
