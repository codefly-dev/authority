package authority

import (
	"context"
	"strings"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
)

// AppAdmissionTx stores a short-lived receipt for an admitted app call.
// A receipt is bound to both token and method and never authorizes a call.
type AppAdmissionTx interface {
	PutAppAdmission(key string, now, until time.Time) error
	AppAdmitted(key string, now time.Time) (bool, error)
}

func isAppTask(wc *basev1.WorkContextV1) bool {
	return strings.HasPrefix(wc.GetTaskId(), appTaskPrefix)
}

// Untrusted input selects the stricter read-back path only.
func isAppParent(token string) bool {
	d, err := workcontext.Decode(token)
	return err == nil && isAppTask(d.Context())
}

func appAdmissionKey(fingerprint, method string) string {
	return "app-admission/v1/" + workcontext.Fingerprint(fingerprint+"\x00"+method)
}

func (s *Service) recordAppAdmission(ctx context.Context, v *workcontext.Verified, method string) error {
	return s.store.Write(ctx, func(tx Tx) error {
		a, ok := underOverlay(tx).(AppAdmissionTx)
		if !ok {
			return domain.NotNow("this store cannot record an app admission")
		}
		return a.PutAppAdmission(appAdmissionKey(v.SHA256(), method), s.Now(), time.Unix(v.Context().GetExpiresAtUnix(), 0))
	})
}

// Only the authenticated destination can ask about a successful app call.
// ReadBack checks live seals without consuming again and yields no Verified
// credential. Rebuild membership and method policy in the receipt snapshot.
func (s *Service) currentApp(ctx context.Context, token string, actor Workload) (domain.Installation, string, error) {
	var zero domain.Installation
	if err := strictSignature(token); err != nil {
		return zero, "", err
	}
	var dest domain.Module
	if err := s.store.Read(ctx, func(tx Tx) error {
		var err error
		dest, err = tx.ModuleNamed(actor.Module)
		return notFound(err)
	}); err != nil {
		return zero, "", err
	}
	v, err := s.verifier(ctx, dest.Principal)
	if err != nil {
		return zero, "", err
	}
	inspector := inspectorOf(v)
	if _, err := inspector.Inspect(token, dest.Principal); err != nil {
		return zero, "", err
	}
	read, err := s.minter().ReadBack(ctx, token, workcontext.ReadBackCheck{Audience: dest.Principal, Grants: v.Grants})
	if err != nil {
		return zero, "", err
	}
	wc := read.Context()
	if !isAppTask(wc) || actor.Organization != "" && actor.Organization != wc.GetTenantId() {
		return zero, "", domain.Refuse("wrong app destination")
	}
	if s.cfg.CheckSession != nil {
		if err := s.cfg.CheckSession(ctx, rootSession(wc)); err != nil {
			return zero, "", err
		}
	}
	var inst domain.Installation
	var namespace string
	err = s.store.Read(ctx, func(tx Tx) error {
		a, ok := underOverlay(tx).(AppAdmissionTx)
		if !ok {
			return domain.NotNow("this store cannot confirm app admission")
		}
		if err := s.unservedCapability(tx, wc); err != nil {
			return err
		}
		if err := delegationsStandIn(tx, wc); err != nil {
			return err
		}
		if err := suspendedIn(tx, wc); err != nil {
			return err
		}
		if err := s.validateAppRoute(tx, wc, func(method string) error {
			admitted, err := a.AppAdmitted(appAdmissionKey(read.SHA256(), method), s.Now())
			if err != nil {
				return err
			}
			if !admitted {
				return domain.Refuse("app metadata requires an admitted call")
			}
			return nil
		}); err != nil {
			return err
		}
		current, err := tx.ModuleNamed(actor.Module)
		if err != nil {
			return notFound(err)
		}
		if current.Principal != wc.GetAudience() {
			return domain.Refuse("the destination changed")
		}
		inst, err = installationOf(tx, wc.GetTenantId(), current.Name)
		if err != nil {
			return err
		}
		if inst.Status != domain.Active {
			return domain.Missing("no active destination installation")
		}
		owner, err := decide.ScopesOwner(read.EffectiveScopes())
		if err != nil {
			return err
		}
		namespace = decide.Namespace(inst)
		if owner != "" {
			source, err := tx.InstallationByPrincipal(owner)
			if err != nil {
				return err
			}
			if source.Status != domain.Active || source.Organization != inst.Organization || source.ID != wc.GetSeal().GetInstallationId() {
				return domain.Refuse("invalid app owner")
			}
			namespace = decide.Namespace(source)
		}
		return nil
	})
	if err != nil {
		return zero, "", err
	}
	return inst, namespace, nil
}
