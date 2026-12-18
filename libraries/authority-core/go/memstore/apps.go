package memstore

import (
	"encoding/binary"
	"slices"
	"strings"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

var _ authority.AppTx = tx{}

func (t tx) AppPolicy(org, id string) (domain.AppPolicy, error) {
	p, ok := t.s.apps[id]
	if !ok || org == "" || p.Organization != org || t.s.installations[id].Organization != org {
		return domain.AppPolicy{}, missing("app policy", id)
	}
	return clonePolicy(p), nil
}

func (t tx) PutAppPolicy(p domain.AppPolicy) error {
	t.mustWrite()
	i, ok := t.s.installations[p.InstallationID]
	if !ok || p.Organization == "" || i.Organization != p.Organization || i.Target != p.Target || i.Status != domain.Active {
		return missing("installation", p.InstallationID)
	}
	if p.Revision != i.Revision || p.Revision <= t.s.apps[i.ID].Revision {
		return authority.ErrConflict
	}
	for _, g := range p.Grants {
		if !t.s.teams[i.Organization][g.Team] {
			return missing("team", g.Team)
		}
	}
	t.s.apps[i.ID] = clonePolicy(p)
	return nil
}

func (t tx) DeleteAppPolicy(org, id string) error {
	t.mustWrite()
	if org == "" || t.s.installations[id].Organization != org {
		return missing("installation", id)
	}
	delete(t.s.apps, id)
	return nil
}

// Policies in the map are immutable so snapshots can share them.
func clonePolicy(p domain.AppPolicy) domain.AppPolicy {
	p.Grants = slices.Clone(p.Grants)
	p.Suspended = slices.Clone(p.Suspended)
	p.Apps = slices.Clone(p.Apps)
	for i := range p.Apps {
		a := &p.Apps[i]
		a.Actions = slices.Clone(a.Actions)
		for j, action := range a.Actions {
			if action.Call != nil {
				call := *action.Call
				call.Scopes = slices.Clone(call.Scopes)
				a.Actions[j].Call = &call
			}
		}
	}
	return p
}

// A directory deletion ends grants even if the same team ID is reused.
// Membership changes and their person epochs are owned by the directory.
func (s *Store) dropAppTeam(org, team string) {
	for id, p := range s.apps {
		belongs := func(g domain.AppGrant) bool { return g.Team == team }
		if p.Organization != org || !slices.ContainsFunc(p.Grants, belongs) {
			continue
		}
		i := s.installations[id]
		i.Revision++
		p.Revision = i.Revision
		p.Grants = slices.DeleteFunc(slices.Clone(p.Grants), belongs)
		s.apps[id], s.installations[id] = p, i
	}
}

var _ authority.AppAdmissionTx = tx{}

func (t tx) PutAppAdmission(key string, now, until time.Time) error {
	if !until.After(now) {
		return domain.Refuse("app admission expired")
	}
	for k, v := range t.s.records {
		if strings.HasPrefix(k, "app-admission/v1/") && (len(v) != 8 || int64(binary.BigEndian.Uint64(v)) <= now.Unix()) {
			t.PutRecord(k, nil)
		}
	}
	t.PutRecord(key, binary.BigEndian.AppendUint64(nil, uint64(until.Unix())))
	return nil
}

func (t tx) AppAdmitted(key string, now time.Time) (bool, error) {
	v := t.Record(key)
	return len(v) == 8 && int64(binary.BigEndian.Uint64(v)) > now.Unix(), nil
}
