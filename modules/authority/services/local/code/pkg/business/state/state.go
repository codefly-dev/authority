// Package state is the local authority's host half: the fixture it boots on
// (organisations, roles, people and their sign-in tokens), the composition as
// delivered, the open sessions, delivery admission and method admission. What
// the authority decides and records (modules, installations, role grants,
// delegations, revisions, and every issuance) is the generic authority core's,
// over its in-memory store: this package seeds that store and asks the core.
package state

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/access"
	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	"github.com/codefly-dev/authority/libraries/authority-core/go/scope"
	fixturecomposition "github.com/codefly-dev/authority/libraries/fixture-composition/go"
	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity"
	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity/native"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
	"github.com/google/uuid"
	"gopkg.in/yaml.v3"
)

// Errors a caller distinguishes for what this host decides itself; what the
// core decides arrives as a domain.Refusal with its code.
var (
	ErrUnknown         = errors.New("state: unknown")
	ErrUnauthenticated = errors.New("state: unauthenticated")
	ErrForbidden       = errors.New("state: forbidden")
	ErrStale           = errors.New("state: generation is not newer")
)

// Scope is one (kind, actions) pair a stand-in module serves, as the
// fixture-composition document spells it.
type Scope = fixturecomposition.Scope

// Person is a fixture person.
type Person struct {
	Name         string   `yaml:"name"`
	ID           string   `yaml:"id"`
	Email        string   `yaml:"email"`
	FixtureToken string   `yaml:"fixture_token"`
	Organization string   `yaml:"organization"`
	Roles        []string `yaml:"roles"`
	Teams        []string `yaml:"teams"`
}

// Role is an organisation role: a name people of one organisation hold. It
// decides administration only (the core's decide.IsAdministrator reads the
// name) and grants nothing at any module, so it carries no scope. A fixture
// that still states scopes, or the generated developer role that held every
// delivered kind, is refused by name (LoadFixture).
type Role struct {
	Organization string    `yaml:"organization"`
	Name         string    `yaml:"name"`
	Generated    bool      `yaml:"generated,omitempty"`
	Scopes       yaml.Node `yaml:"scopes"`
}

// The core's objects, as this host names them.
type (
	Manifest     = domain.Module
	MethodPolicy = domain.MethodPolicy
	Binding      = domain.Binding
	Installation = domain.Installation
	Status       = domain.Status
	Delegation   = domain.Delegation
	InstallStep  = authority.InstallStep
)

// The installation states, the two page roles and the wildcards.
const (
	Pending   = domain.Pending
	Active    = domain.Active
	Revoked   = domain.Revoked
	AdminRole = domain.AdminRole
	UserRole  = domain.UserRole
	AnyAction = scope.AnyAction
	AnyKind   = scope.AnyKind
)

// The core's scope algebra, for this host's own checks.
var (
	Normalize   = scope.Normalize
	Intersect   = scope.Intersect
	Attenuates  = scope.Attenuates
	HoldsAction = scope.HoldsAction
)

// InstallationID is the id of org's installation of target: a canonical UUID
// named by organisation and target, so a module's stored rows still name the
// installation after the authority restarts with its fixture.
func InstallationID(org, target string) string { return authority.StableInstallationID(org, target) }

// Namespace is the source an installation's authored content belongs to,
// named by the host so a module never chooses it: "<organization>.<target>".
func Namespace(i Installation) string { return decide.Namespace(i) }

// DelegationScope preserves the exact resource ceiling of a WorkScope.
// Role matchers are a separate contract; a delegation names IDs, not patterns.
type DelegationScope struct {
	Kind        string   `yaml:"kind"`
	Actions     []string `yaml:"actions"`
	ResourceIDs []string `yaml:"resource_ids,omitempty"`
}

// UnmarshalYAML refuses role-matcher syntax instead of silently decoding a
// restricted grant as an unrestricted one.
func (s *DelegationScope) UnmarshalYAML(node *yaml.Node) error {
	type plain DelegationScope
	var decoded struct {
		plain     `yaml:",inline"`
		Resources yaml.Node `yaml:"resources"`
	}
	if err := node.Decode(&decoded); err != nil {
		return err
	}
	if decoded.Resources.Kind != 0 {
		return errors.New("delegation scopes use resource_ids, not role resources matchers")
	}
	*s = DelegationScope(decoded.plain)
	return nil
}

// fixtureDelegation is a delegation a fixture person has already granted.
type fixtureDelegation struct {
	ID           string            `yaml:"id"`
	Organization string            `yaml:"organization"`
	Grantor      string            `yaml:"grantor"`
	Module       string            `yaml:"module"`
	Purpose      string            `yaml:"purpose"`
	Scopes       []DelegationScope `yaml:"scopes"`
}

// Session is an open sign-in.
type Session struct {
	PersonDisplayName       string
	OrganizationDisplayName string
	ID                      string
	Person                  string
	Organization            string
	Roles                   []string
	Teams                   []string
	// RoleView is the roles this session acts as, per installation, when it
	// was opened as a role view; the authority core holds the record.
	RoleView map[string][]string
	// CastTeam is the team this session was cast onto, when it is a cast: it
	// acts as that team and nothing else; the authority core holds the record.
	CastTeam string
	// Parent is the session this one was opened from, when it is a role view
	// or a cast: ending that one ends this one.
	Parent string
	// ExpiresAt is when the session ends on its own; a role view or a cast
	// carries its parent's.
	ExpiresAt time.Time
	Ended     bool
}

type fixtureFile struct {
	Organizations []struct {
		ID   string `yaml:"id"`
		Name string `yaml:"name"`
	} `yaml:"organizations"`
	Teams []struct {
		ID           string `yaml:"id"`
		Organization string `yaml:"organization"`
	} `yaml:"teams"`
	Roles         []Role                `yaml:"roles"`
	People        []Person              `yaml:"people"`
	Installations []FixtureInstallation `yaml:"installations"`
	// Modules are modules a local run supervises itself rather than composing
	// them through Codefly, declared so they can be an audience. A delivered
	// manifest of the same module supersedes it.
	Modules     []FixtureModule     `yaml:"modules"`
	Delegations []fixtureDelegation `yaml:"delegations"`
	// SyntheticIdentities are the unattended test identities; AgentTools what
	// each agent's tools declare; AgentBounds "observe" records what the
	// tools' cap would refuse instead of enforcing it (unattended.go).
	SyntheticIdentities []FixtureSyntheticIdentity `yaml:"synthetic_identities"`
	AgentTools          []FixtureAgentTools        `yaml:"agent_tools"`
	AgentBounds         string                     `yaml:"agent_bounds"`
	// Groups are identity-provider groups that feed teams (groups.go).
	Groups []FixtureGroup `yaml:"groups"`
}

// FixtureModule is one module the fixture composes: its name, which is its
// principal, and the kinds and actions it serves.
type FixtureModule = fixturecomposition.Module

// FixtureInstallation is one installation the fixture performs through the
// real install path, once its target is composed: Role is the installation's
// own (its agent's), Owner installed it and is granted the admin role,
// and each of Teams is granted Role.
type FixtureInstallation = fixturecomposition.Installation

// State is the host; every method is safe for concurrent use.
type State struct {
	// profiles is the enforcement profile the composition states for each
	// module (fixture-composition, enforcement), under its own lock: the core
	// asks PermitsInProcess while a delivery holds mu.
	profilesMu sync.RWMutex
	profiles   map[string]string
	// unpermitted are the modules this host refuses to serve, by name and
	// by principal, each to its name (durable.go refuseUnpermitted).
	unpermitted map[string]string
	// unread are the modules the core held when this process opened the
	// store, by name, that this process has not read since (unread.go): each
	// is refused until the core re-reads or replaces it here. Guarded by
	// profilesMu.
	unread map[string]string

	mu         sync.RWMutex
	store      *memstore.Store
	svc        *authority.Service
	access     *access.Service
	accessLag  *memstore.Lagged
	attester   *native.Attester
	audience   string
	orgs       map[string]string // id → display name
	people     map[string]Person
	order      []string // people's ids, in the fixture's order
	byToken    map[string]string
	roles      map[string]Role // org/name: the organisation roles the fixture defines
	sessions   map[string]Session
	deliveries map[string]*appliedDelivery // binding → verified record, including withdrawals
	// trustDomain is the run's: the one trust domain the launcher's anchor
	// declares its workloads under when the host starts, or empty when it
	// declares none or several.
	trustDomain string
	// pendingInstalls are fixture installations whose target was not composed
	// when the fixture loaded; each is performed when its target applies.
	pendingInstalls []FixtureInstallation
	// every are the fixture rows standing for every role-gated target, named
	// the rows naming one (org/target), and members what those seat (teams.go).
	every       []FixtureInstallation
	named       map[string]bool
	members     map[string]map[string][]string
	installStep InstallStep
	// groups are the identity-provider groups the fixture states, each
	// feeding a team (groups.go).
	groups groups
	// groupVersions counts, per person, the changes the fixture's provider
	// made to their groups; applied is the version last applied to each, in
	// the directory's own record (groups.go). appliedMu is a leaf lock: it is
	// taken inside the store's transaction, where mu never is.
	groupVersions map[string]uint64
	appliedMu     sync.Mutex
	applied       map[string]authority.AppliedGroups // by appliedKey
	// baselines are each organisation's baseline in the directory's record,
	// under appliedMu; providerBaselines the fixture provider's own, under mu.
	baselines         map[string]uint64
	providerBaselines map[string]uint64
	// groupMu makes one change of the fixture's provider at a time, from the
	// change to the transaction that applies it (SetGroupMember).
	groupMu sync.Mutex
	// keptGroups is the provider's membership as an earlier process left it
	// (durable.go), which a fixture loaded over a seeded store adopts.
	keptGroups map[string]map[string][]string // organisation → group → members
	// keepMu makes one write of the unattended record at a time, and
	// purging are the synthetic identities removed whose grants are still to
	// be removed (durable.go). keepMu is never taken inside a transaction.
	keepMu  sync.Mutex
	purging map[string]bool
	// fixtures are the digests of the fixture documents the store was seeded
	// from; drift those this start loaded that are not among them; started
	// says Start returned (durable.go).
	fixtures, drift []string
	started         bool
	// seeded says the store this process opened was seeded by an earlier
	// one: a fixture loaded over it writes nothing to it (durable.go).
	seeded bool
	// ended are the sessions ended by this process and the ones before it,
	// each by a digest of its id (endedKey) and until no capability issued
	// under it can still be alive.
	ended          map[string]time.Time
	endedRetention time.Duration
	// Approvals are the artifacts people have consented to: in memory until a
	// run that composes the store swaps in its Postgres (work.go storeFor).
	Approvals Approvals
	// unattended is the host's synthetic identities, agent tool declarations
	// and the decisions it was told (unattended.go).
	unattended *unattended
	// membershipGap runs between the two steps of a removal from a team
	// (WidenMembershipChange); nil outside a test.
	membershipGap func()
	// services is what modules filed through the optional host interfaces,
	// audit and notification (hostservices.go): never read by a decision.
	services *hostServices
}

type keySet workcontext.VerificationKeys

func (k keySet) VerificationKeys(context.Context) (workcontext.VerificationKeys, error) {
	return workcontext.VerificationKeys(k), nil
}

// New returns an empty host that attests workloads against one launcher
// anchor, issuing through the core with cfg's issuer, key id, signer and
// clock. audience is the name the launcher issues credentials to.
func New(anchor native.Anchor, audience string, cfg authority.Config) (*State, error) {
	return NewOn(memstore.New(), anchor, audience, cfg)
}

// NewOn is New over a store the caller opened: the in-memory one, or one
// opened on a journal (memstore.Open) so that what the authority wrote
// before a restart is what it holds after it. The fixture and the
// composition are loaded onto either the same way; over a journaled store
// they find their modules and installations standing and change nothing.
func NewOn(store *memstore.Store, anchor native.Anchor, audience string, cfg authority.Config) (*State, error) {
	if store == nil {
		return nil, errors.New("state: a store is required")
	}
	attester, err := native.NewAttester(anchor)
	if err != nil {
		return nil, fmt.Errorf("launcher anchor: %w", err)
	}
	if cfg.Keys == nil && cfg.VerificationKeys == nil && cfg.Signer != nil {
		public := cfg.Signer.Public()
		if _, _, err := workcontext.MarshalVerificationKey(public); err != nil {
			return nil, fmt.Errorf("local authority signing key: %w", err)
		}
		cfg.VerificationKeys = keySet{cfg.KeyID: public}
	}
	var state *State
	cfg.CheckSession = func(ctx context.Context, id string) error {
		state.mu.RLock()
		defer state.mu.RUnlock()
		if session, known := state.sessions[id]; known && (session.Ended || !state.svc.Now().Before(session.ExpiresAt)) {
			return fmt.Errorf("%w: session ended or expired", ErrUnauthenticated)
		}
		// A session an earlier process ended is no session of this one, and
		// what it was issued stays refused all the same.
		if _, ended := state.ended[endedKey(id)]; ended {
			return fmt.Errorf("%w: session ended or expired", ErrUnauthenticated)
		}
		return nil
	}
	// The in-process profile is composed only for a module the composition
	// states so (StateEnforcement): the name on a delivery is never enough.
	cfg.PermitsInProcess = func(module string) bool { return state.statedProfile(module) == domain.EnforcementInProcess }
	// A module held from an earlier start is not served until this process
	// has read it again (unread.go). The core applies that wherever a
	// module is reached or what it obtained is presented.
	cfg.Unserved = func(module string) string { return state.unreadWhy(module) }
	// An uninstall forgets the installation's access grants in its own
	// transaction: the store carries both, and a reinstall revives none.
	// The grants it ends are journaled through the access core's own hook,
	// the one the access service is given below (recordAccessChange).
	cfg.Journal = forgetSeating(access.JournalRecording(recordAccessChange, cfg.Journal))
	// The local authority serves the kill switches. It keeps no journal of a
	// change of authority (the hook above forgets access grants and records
	// nothing): its record of a suspension is the suspension history itself,
	// which is never deleted (README, "Kill switches"). Changes of the access
	// grants are journaled through the access core's own hook, as this
	// host's record in the store: kept across a restart where the store is
	// (accessjournal.go).
	cfg.Suspensions = true
	// Work nobody is present for: the fixture's synthetic identities and
	// agent tool declarations, and every decision kept (unattended.go).
	extras := newUnattended()
	extras.installation = func(principal string) (string, string, bool, error) {
		var inst domain.Installation
		err := store.Read(context.Background(), func(tx authority.Tx) (err error) {
			inst, err = tx.InstallationByPrincipal(principal)
			return err
		})
		if errors.Is(err, domain.ErrNotFound) {
			return "", "", false, nil
		}
		// Any other failure is the store's, and no answer: read as "no
		// declaration" it would leave the agent unbounded.
		return inst.Organization, inst.Target, err == nil, err
	}
	cfg.SyntheticIdentities, cfg.AgentTools = extras, extras
	told := cfg.Decisions
	cfg.Decisions = func(ctx context.Context, d authority.Decision) error {
		if told != nil {
			if err := told(ctx, d); err != nil {
				return err
			}
		}
		extras.record(d)
		return nil
	}
	svc, err := authority.New(store, cfg)
	if err != nil {
		return nil, err
	}
	// The access service reads through a reader that only a test ever holds
	// behind the store (FreezeAccessReads); the store is the newest state,
	// which serves every revision minimum the reader has not reached.
	lag := memstore.Lagging(store)
	grants, err := access.New(svc, lag, access.Config{Clock: svc.Now, MinRevisions: true, Primary: store, Journal: recordAccessChange})
	if err != nil {
		return nil, err
	}
	state = &State{store: store, svc: svc, access: grants, accessLag: lag, attester: attester, audience: audience, trustDomain: runTrustDomain(anchor),
		orgs: map[string]string{}, people: map[string]Person{}, byToken: map[string]string{}, roles: map[string]Role{},
		sessions: map[string]Session{}, deliveries: map[string]*appliedDelivery{}, Approvals: &MemoryApprovals{},
		unattended: extras, services: newHostServices(),
		groupVersions: map[string]uint64{}, applied: map[string]authority.AppliedGroups{}, baselines: map[string]uint64{}, providerBaselines: map[string]uint64{}, ended: map[string]time.Time{}}
	extras.unbound = state.unboundAgentTools
	state.endedRetention = cmp.Or(cfg.MaxTTL, authority.DefaultMaxTTL) + endedAllowance
	// Everything the core holds from an earlier start is unread until this
	// process reads it again (unread.go): decided before anything is
	// composed, from the core alone.
	if err := state.holdUnread(); err != nil {
		return nil, err
	}
	if err := state.readKept(); err != nil {
		return nil, err
	}
	return state, nil
}

// Service is the core this host issues and decides through.
func (s *State) Service() *authority.Service { return s.svc }

// Store is the store the core writes to: the process's own, or one opened on
// a journal (NewOn). It is the host's to seed and to inspect; every decision
// goes through Service.
func (s *State) Store() *memstore.Store { return s.store }

// Access is the access service (codefly.dev/access) over the same core and
// the same in-memory store: grants on a collection, a document or a version.
func (s *State) Access() *access.Service { return s.access }

// FreezeAccessReads holds the access service's reader at the grants as they
// stand now, as a replica that stopped replaying would, until the function it
// answers is called. It exists for the conformance cases that prove a
// decision asked with a revision minimum is never read from an earlier state;
// nothing in a running authority calls it.
func (s *State) FreezeAccessReads() (catchUp func()) {
	s.accessLag.Freeze()
	return s.accessLag.CatchUp
}

// OnInstall sets the install step the host runs for a solution installation.
func (s *State) OnInstall(step InstallStep) { s.installStep = step }

// RunInstallStep runs the host's install step for inst, if one is set.
func (s *State) RunInstallStep(ctx context.Context, inst Installation) error {
	if s.installStep == nil {
		return nil
	}
	return s.installStep(ctx, inst)
}

func (s *State) read(fn func(authority.Tx) error) error {
	return s.store.Read(context.Background(), fn)
}

func (s *State) write(fn func(authority.Tx) error) error {
	return s.store.Write(context.Background(), fn)
}

// LoadFixture seeds organisations, roles, people and delegations, and
// performs the fixture's installations through the install path.
func (s *State) LoadFixture(ctx context.Context, data []byte) error {
	var f fixtureFile
	if err := yaml.Unmarshal(data, &f); err != nil {
		return fmt.Errorf("fixture: %w", err)
	}
	s.noteFixture(data)
	if s.seeded {
		// The store holds what an earlier process seeded and everything
		// done since: the fixture is read for what only it says and writes
		// nothing an administrator may have removed (durable.go).
		if err := s.adoptFixture(f); err != nil {
			return err
		}
		return s.installFixture(ctx, f)
	}
	s.mu.Lock()
	for _, o := range f.Organizations {
		s.orgs[o.ID] = o.Name
		s.store.PutOrganization(domain.Organization{ID: o.ID, Name: o.Name})
	}
	for _, team := range f.Teams {
		if _, ok := s.orgs[team.Organization]; !ok || team.ID == "" {
			s.mu.Unlock()
			return fmt.Errorf("fixture: team %q names no id or an unknown organization %q", team.ID, team.Organization)
		}
		s.store.PutTeam(team.Organization, team.ID)
	}
	for _, r := range f.Roles {
		if r.Generated || len(r.Scopes.Content) > 0 {
			s.mu.Unlock()
			return fmt.Errorf("fixture: role %s/%s states what it grants (scopes, or generated): an organisation role decides administration only and grants nothing at a module; a person reaches a module through a role on an installation (installations: members)", r.Organization, r.Name)
		}
		s.roles[r.Organization+"/"+r.Name] = Role{Organization: r.Organization, Name: r.Name}
	}
	for _, p := range f.People {
		if _, ok := s.orgs[p.Organization]; !ok {
			s.mu.Unlock()
			return fmt.Errorf("fixture: person %q names unknown organization %q", p.ID, p.Organization)
		}
		for _, role := range p.Roles {
			if _, ok := s.roles[p.Organization+"/"+role]; !ok {
				s.mu.Unlock()
				return fmt.Errorf("fixture: person %q holds unknown role %q", p.ID, role)
			}
		}
		if authority.IsSyntheticID(p.ID) {
			s.mu.Unlock()
			return fmt.Errorf("fixture: person %q: ids opening with %q are reserved for synthetic identities, and a synthetic identity is never a real member", p.ID, authority.SyntheticPrefix)
		}
		if _, seen := s.people[p.ID]; !seen {
			s.order = append(s.order, p.ID)
		}
		s.people[p.ID] = p
		s.byToken[p.FixtureToken] = p.ID
		s.store.PutPerson(domain.Person{ID: p.ID, Organization: p.Organization, Roles: slices.Clone(p.Roles), Teams: slices.Clone(p.Teams)})
		// The fixture is this host's team directory: a team it seats a person
		// in exists, and teams: lists the ones nobody belongs to yet.
		for _, team := range p.Teams {
			s.store.PutTeam(p.Organization, team)
		}
	}
	if err := s.loadGroupsLocked(f.Groups); err != nil {
		s.mu.Unlock()
		return err
	}
	// A team a group feeds holds exactly the group's people, from the start.
	s.seatGroupsLocked()
	s.mu.Unlock()
	if err := s.loadUnattended(f); err != nil {
		return err
	}
	for _, d := range f.Delegations {
		if d.ID == "" || d.Grantor == "" || d.Module == "" || d.Organization == "" {
			return fmt.Errorf("delegation %q names no id, grantor, module or organization", d.ID)
		}
		// A delegation is a person's: its grantor is a fixture person of its
		// organization, and neither id is in the namespace of synthetic
		// identities, whose capability only an allowlisted workload mints.
		if authority.IsSyntheticID(d.ID) || authority.IsSyntheticID(d.Grantor) {
			return fmt.Errorf("fixture: delegation %q by %q: ids opening with %q are reserved for synthetic identities, which delegate nothing", d.ID, d.Grantor, authority.SyntheticPrefix)
		}
		s.mu.RLock()
		grantor, known := s.people[d.Grantor]
		s.mu.RUnlock()
		if !known || grantor.Organization != d.Organization {
			return fmt.Errorf("fixture: delegation %q names grantor %q, who is no person of %s in this fixture", d.ID, d.Grantor, d.Organization)
		}
		var scopes []*basev1.WorkScopeV1
		for _, sc := range d.Scopes {
			scopes = append(scopes, &basev1.WorkScopeV1{ResourceKind: sc.Kind, Actions: slices.Clone(sc.Actions), ResourceIds: slices.Clone(sc.ResourceIDs)})
		}
		stored := domain.Delegation{ID: d.ID, Organization: d.Organization, Grantor: d.Grantor, Module: d.Module, Purpose: d.Purpose, Scopes: Normalize(scopes)}
		if err := s.write(func(tx authority.Tx) error { return tx.PutDelegation(stored) }); err != nil {
			return err
		}
	}
	return s.installFixture(ctx, f)
}

// installFixture performs the fixture's installations and seats its people,
// each once for the store's whole life (durable.go).
func (s *State) installFixture(ctx context.Context, f fixtureFile) error {
	// A module composed before its organisations arrived gets its
	// installation at each of them now: delivery order never decides use.
	if err := s.ensureModuleInstallations(); err != nil {
		return err
	}
	for _, i := range f.Installations {
		s.mu.Lock()
		owner, standing := s.people[i.Owner]
		if s.seeded && (!standing || owner.Organization != i.Organization) {
			// The row's owner left since the store was seeded: it installs
			// and seats nothing in their name.
			s.mu.Unlock()
			continue
		}
		err := s.keepStandingLocked(i)
		s.mu.Unlock()
		if err != nil {
			return err
		}
		if i.Target == EveryTarget {
			continue // installs and seats through SeatRoleTeams, below
		}
		if _, composed := s.Module(i.Target); !composed {
			s.mu.Lock()
			s.pendingInstalls = append(s.pendingInstalls, i)
			s.mu.Unlock()
			continue
		}
		if err := s.performInstall(ctx, i, nil); err != nil {
			return err
		}
	}
	for _, fm := range f.Modules {
		m := Manifest{Name: fm.Module, Principal: fm.Module, Kind: domain.KindModule, Generation: 1, Bindings: map[string]Binding{}, StandIn: true}
		for _, k := range fm.Kinds {
			m.ResourceKinds = append(m.ResourceKinds, &basev1.WorkScopeV1{ResourceKind: k.Kind, Actions: slices.Clone(k.Actions)})
		}
		if held, composed := s.Module(fm.Module); composed {
			// Composed already: by a delivery, which a sketch never
			// replaces, or by the start that seeded this store, which is
			// the only one that applies a stand-in. A later start reads
			// the stand-in again here, from the document, or nothing of
			// a plain restart would and it would be refused for ever
			// (unread.go).
			if err := s.readStandIn(held, s.enforced(m)); err != nil {
				return fmt.Errorf("fixture module %s: %w", m.Name, err)
			}
			continue
		}
		if _, err := s.ApplyManifest(m); err != nil {
			return fmt.Errorf("fixture module %s: %w", m.Name, err)
		}
	}
	_, err := s.SeatRoleTeams(ctx)
	return err
}

// ensureModuleInstallations holds every composed module installed at every
// organisation, through the core.
func (s *State) ensureModuleInstallations() error {
	return s.svc.ReconcileOrganizations(context.Background())
}

// performInstall installs what the fixture names through the core, then
// records its grants: the admin role to its owner, its role to its teams.
// A delivery's intent remembers the revision its first attempt took: a replay
// resumes that attempt, and refuses when the installation was revoked or
// reinstalled since, so a replay never undoes an administrator's act.
func (s *State) performInstall(ctx context.Context, i FixtureInstallation, intent *pendingInstallation) error {
	id := InstallationID(i.Organization, i.Target)
	existing, found := s.Installation(id)
	// A row is performed once for the store's whole life: an installation
	// it made and an administrator uninstalled, or a role it granted and an
	// administrator revoked, is not made again by the process that starts
	// next. Over a store an earlier process seeded, a row never performed
	// installs only what was never installed at all.
	if intent == nil && (s.store.Marked(installedMark(i)) || (s.seeded && found)) {
		return nil
	}
	s.mu.RLock()
	attempted := uint64(0)
	if intent != nil {
		attempted = intent.revision
	}
	s.mu.RUnlock()
	if attempted != 0 && (!found || existing.Status == domain.Revoked || existing.Revision != attempted) {
		return fmt.Errorf("%w: fixture installation attempt %s was revoked or changed", ErrStale, id)
	}
	if !found || existing.Status != domain.Active {
		inst, err := s.svc.InstallAsHost(ctx, i.Organization, i.Target, "", i.Owner, s.installStep)
		if intent != nil && inst.Revision != 0 {
			// The revision the attempt took is kept with the delivery: a
			// replay by the process that starts next resumes this attempt
			// and no other, as one by this process does.
			s.mu.Lock()
			intent.revision = inst.Revision
			kept := s.keepDeliveriesLocked()
			s.mu.Unlock()
			if err == nil {
				err = kept
			}
		}
		if err != nil {
			return fmt.Errorf("fixture installation of %s at %s: %w", i.Target, i.Organization, classify(err))
		}
	}
	// Each grant goes through the core's decision, as an administrator's
	// would: nothing the fixture names is written past it.
	grants := []domain.RoleGrant{{InstallationID: id, Role: AdminRole, PersonID: i.Owner}}
	for _, team := range i.Teams {
		grants = append(grants, domain.RoleGrant{InstallationID: id, Role: i.Role, TeamID: team})
	}
	for _, g := range grants {
		if err := s.grantAsHost(ctx, g); err != nil {
			return fmt.Errorf("fixture installation of %s at %s: %w", i.Target, i.Organization, err)
		}
	}
	if intent != nil {
		return nil
	}
	return s.store.Mark(ctx, installedMark(i))
}

// SignIn opens a session for the person holding a fixture token.
func (s *State) SignIn(token string) (Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.byToken[token]
	if !ok {
		return Session{}, fmt.Errorf("%w: fixture token", ErrUnknown)
	}
	p := s.people[id]
	// A suspended person, or one of a suspended organization, is given no
	// session (the core's check; it reads the store, never this state).
	if err := s.svc.SignInRefused(context.Background(), p.Organization, p.ID); err != nil {
		return Session{}, err
	}
	name := p.Name
	if name == "" {
		name = p.Email
	}
	sess := Session{PersonDisplayName: name, OrganizationDisplayName: s.orgs[p.Organization], ID: uuid.NewString(), Person: p.ID,
		Organization: p.Organization, Roles: slices.Clone(p.Roles), Teams: slices.Clone(p.Teams), ExpiresAt: s.svc.Now().Add(SessionLifetime)}
	s.sessions[sess.ID] = sess
	return sess, nil
}

// OpenRoleView opens a session that acts as roles of installationID which the
// session parent acts as: the core decides and records it, and this host only
// keeps the session it names, listed as the person's own.
func (s *State) OpenRoleView(ctx context.Context, parent, installationID string, roles []string) (Session, error) {
	caller, err := s.Caller(parent)
	if err != nil {
		return Session{}, err
	}
	sess, _ := s.Session(parent)
	id := uuid.NewString()
	view, err := s.svc.OpenRoleView(ctx, caller, authority.RoleViewRequest{Organization: caller.Organization, InstallationID: installationID, SessionID: id, Roles: roles})
	if err != nil {
		return Session{}, err
	}
	sess.ID, sess.RoleView = id, view.Roles
	s.mu.Lock()
	defer s.mu.Unlock()
	// A parent that ended while the core decided opens no session of its own.
	return s.keepChildLocked(parent, sess)
}

// OpenTeamCast opens a session that acts as a member of team and of nothing
// else. The core decides (a person acts as a team whose roles they could
// grant) and records it; this host only keeps the session it names, which
// holds no role of the person's and no other team of theirs.
func (s *State) OpenTeamCast(ctx context.Context, parent, team string) (Session, error) {
	caller, err := s.Caller(parent)
	if err != nil {
		return Session{}, err
	}
	sess, _ := s.Session(parent)
	id := uuid.NewString()
	cast, err := s.svc.OpenTeamCast(ctx, caller, authority.TeamCastRequest{Organization: caller.Organization, Team: team, SessionID: id})
	if err != nil {
		return Session{}, err
	}
	sess.ID, sess.RoleView, sess.CastTeam, sess.Roles, sess.Teams = id, cast.Roles, cast.Team, nil, []string{cast.Team}
	s.mu.Lock()
	defer s.mu.Unlock()
	// A parent that ended while the core decided opens no session of its own.
	return s.keepChildLocked(parent, sess)
}

// CastableTeams is the teams the session may act as now, with what each
// holds: the core lists them by OpenTeamCast's own rule.
func (s *State) CastableTeams(ctx context.Context, session string) ([]authority.CastableTeam, error) {
	caller, err := s.Caller(session)
	if err != nil {
		return nil, err
	}
	return s.svc.CastableTeams(ctx, caller, caller.Organization)
}

// FixturePeople is every fixture person, in the fixture's order.
func (s *State) FixturePeople() []Person {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Person, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, s.people[id])
	}
	return out
}

// OrganizationDisplayName is an organisation's name as the fixture spells it,
// or empty for an organisation the fixture does not define.
func (s *State) OrganizationDisplayName(organization string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.orgs[organization]
}

// Session resolves an open session: one that neither ended nor expired.
func (s *State) Session(id string) (Session, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok := s.openLocked(id)
	if !ok {
		return Session{}, fmt.Errorf("%w: an open session is required", ErrUnauthenticated)
	}
	return sess, nil
}

// LeaveTeam removes person from team: every capability they hold through a
// grant to that team ends at once (the core moves their person epoch).
func (s *State) LeaveTeam(ctx context.Context, person, team string) error {
	s.mu.Lock()
	p, ok := s.people[person]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf("%w: person %q", ErrUnknown, person)
	}
	if s.groupFedLocked(p.Organization, team) {
		s.mu.Unlock()
		return fmt.Errorf("%w: team %q is fed by an identity-provider group; its members change in the provider", ErrForbidden, team)
	}
	s.mu.Unlock()
	return s.changeTeams(ctx, p.Organization, person, func(teams []string) []string {
		return slices.DeleteFunc(teams, func(t string) bool { return t == team })
	})
}

// changeTeams writes what change makes of a member's teams, as the store
// holds them now, and ends what the person was issued, in one transaction:
// both stand or neither does, whatever fails and wherever the process dies.
// This host's own copy of the person follows once it committed.
func (s *State) changeTeams(ctx context.Context, organization, person string, change func(teams []string) []string) error {
	err := s.svc.PeopleChangedWith(ctx, func(tx authority.Tx) ([]string, error) {
		directory, ok := tx.(memstore.MemberWriter)
		if !ok {
			return nil, errors.New("state: the directory is the authority's store, and this transaction cannot write a member")
		}
		member, err := tx.Member(organization, person)
		if err != nil {
			return nil, fmt.Errorf("%w: person %q of %s", ErrUnknown, person, organization)
		}
		member.Teams = change(slices.Clone(member.Teams))
		directory.PutMember(member)
		return []string{person}, nil
	})
	if err != nil {
		return classify(err)
	}
	// Two steps are left of a change: the store's, which committed, and this
	// host's own copy of the person, which a sign-in reads. A test holds the
	// change between them (WidenMembershipChange).
	s.mu.RLock()
	between := s.membershipGap
	s.mu.RUnlock()
	if between != nil {
		between()
	}
	s.followStoredTeams(organization, person)
	return nil
}

// followStoredTeams brings this host's copy of a person's teams to what the
// store holds for them now, after a change committed. It is read from the
// store here, under the lock the copy is written under, and not taken from
// what the change's own transaction computed: two changes of one person
// finish in either order, and the one that committed first, writing last,
// would leave the copy at teams the store no longer holds.
func (s *State) followStoredTeams(organization, person string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.people[person]
	if !ok || p.Organization != organization {
		return
	}
	if teams, ok := s.storedTeams(organization, person); ok {
		p.Teams = teams
		s.people[person] = p
	}
}

// storedTeams is the teams the store holds person in, at organization.
func (s *State) storedTeams(organization, person string) ([]string, bool) {
	var teams []string
	err := s.read(func(tx authority.Tx) error {
		member, err := tx.Member(organization, person)
		teams = slices.Clone(member.Teams)
		return err
	})
	return teams, err == nil
}

// WidenMembershipChange makes every change of a person's teams, this host's
// own (LeaveTeam, JoinTeam) and the identity provider's (SetGroupMember),
// wait in pause between its two steps until restore is called: what a test, and the
// conformance suite's race case
// (SolutionPrincipalCase.WidenMembershipChange), use to hold the window open
// that an issuance must not slip through. The steps are the store's
// transaction, which writes the membership and moves the person's epoch
// together, and this host's own copy of the person, which a sign-in reads:
// held between them, the store says the person left and the copy says they
// have not, and nothing issued in that window may stand.
func (s *State) WidenMembershipChange(pause func()) (restore func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.membershipGap = pause
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.membershipGap = nil
	}
}

// JoinTeam puts person in team, a team of their organisation's directory:
// they hold what the team is granted from the next decision (the core moves
// their person epoch). A person already in it is left as they are.
func (s *State) JoinTeam(ctx context.Context, person, team string) error {
	s.mu.RLock()
	p, ok := s.people[person]
	s.mu.RUnlock()
	if !ok {
		return fmt.Errorf("%w: person %q", ErrUnknown, person)
	}
	var exists bool
	if err := s.read(func(tx authority.Tx) (err error) { exists, err = tx.TeamExists(p.Organization, team); return err }); err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("%w: team %q", ErrUnknown, team)
	}
	if s.groupFed(p.Organization, team) {
		return fmt.Errorf("%w: team %q is fed by an identity-provider group; its members change in the provider", ErrForbidden, team)
	}
	// Already a member, as the store holds them (never as this host's copy
	// does, which follows the store and may be a change behind): left as
	// they are, and nothing they were issued ends.
	if teams, ok := s.storedTeams(p.Organization, person); ok && slices.Contains(teams, team) {
		return nil
	}
	return s.changeTeams(ctx, p.Organization, person, func(teams []string) []string {
		if slices.Contains(teams, team) {
			return teams
		}
		return append(teams, team)
	})
}

// ChangeFixtureTeam is the session interface's membership change, for a run
// on its fixture: the person the open session administrator authenticates
// puts person in team (join) or takes them out, in the organisation they are
// signed into. The session is the person's own, never a cast or a role view,
// and they administer the organisation; the person named is a person of it.
func (s *State) ChangeFixtureTeam(ctx context.Context, administrator, team, person string, join bool) error {
	sess, err := s.Session(administrator)
	if err != nil {
		return err
	}
	if sess.Parent != "" || sess.CastTeam != "" || len(sess.RoleView) > 0 {
		return fmt.Errorf("%w: a team's members are changed on a person's own session, never a cast or a role view", ErrForbidden)
	}
	s.mu.RLock()
	caller, signedIn := s.people[sess.Person]
	p, known := s.people[person]
	s.mu.RUnlock()
	// The person's roles now, not the session's snapshot of them.
	if !signedIn || caller.Organization != sess.Organization || !slices.Contains(caller.Roles, AdminRole) {
		return fmt.Errorf("%w: %s does not administer %s", ErrForbidden, sess.Person, sess.Organization)
	}
	if team == "" || person == "" {
		return fmt.Errorf("%w: the call names a team and a person", ErrUnknown)
	}
	// Another organisation's person is as unknown here as one who does not exist.
	if !known || p.Organization != sess.Organization {
		return fmt.Errorf("%w: person %q of %s", ErrUnknown, person, sess.Organization)
	}
	if join {
		return s.JoinTeam(ctx, person, team)
	}
	return s.LeaveTeam(ctx, person, team)
}

// DeleteTeam removes team from organization's directory and from every
// member: what its grants gave ends at once (the core moves each member's
// person epoch), and it is granted nothing more. Its grants stay listed and
// revocable.
func (s *State) DeleteTeam(ctx context.Context, organization, team string) error {
	// A team a group feeds is the provider's: deleted here, every group that
	// feeds it would dangle, and its members are the provider's to change.
	if s.groupFed(organization, team) {
		return fmt.Errorf("%w: team %q is fed by an identity-provider group; it is removed by removing the group that feeds it", ErrForbidden, team)
	}
	s.mu.RLock()
	var candidates []string
	for _, id := range s.order {
		if s.people[id].Organization == organization {
			candidates = append(candidates, id)
		}
	}
	s.mu.RUnlock()
	// The team, every member's membership of it and what each was issued
	// end in one transaction.
	var members []string
	err := s.svc.PeopleChangedWith(ctx, func(tx authority.Tx) ([]string, error) {
		directory, ok := tx.(memstore.MemberWriter)
		if !ok {
			return nil, errors.New("state: the directory is the authority's store, and this transaction cannot write a member")
		}
		members = nil
		for _, id := range candidates {
			member, err := tx.Member(organization, id)
			if err != nil || !slices.Contains(member.Teams, team) {
				continue
			}
			member.Teams = slices.DeleteFunc(slices.Clone(member.Teams), func(t string) bool { return t == team })
			directory.PutMember(member)
			members = append(members, id)
		}
		directory.DeleteTeam(organization, team)
		return members, nil
	})
	if err != nil {
		return classify(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range members {
		p := s.people[id]
		p.Teams = slices.DeleteFunc(slices.Clone(p.Teams), func(t string) bool { return t == team })
		s.people[id] = p
	}
	return nil
}

// LeaveOrganization removes person: they sign in no more, and every
// capability they hold ends at once.
func (s *State) LeaveOrganization(ctx context.Context, person string) error {
	s.mu.RLock()
	_, ok := s.people[person]
	s.mu.RUnlock()
	if !ok {
		return fmt.Errorf("%w: person %q", ErrUnknown, person)
	}
	// The person leaves the directory and what they were issued ends in one
	// transaction.
	if err := s.svc.PeopleChangedWith(ctx, func(tx authority.Tx) ([]string, error) {
		directory, ok := tx.(memstore.MemberWriter)
		if !ok {
			return nil, errors.New("state: the directory is the authority's store, and this transaction cannot write a member")
		}
		directory.DeletePerson(person)
		return []string{person}, nil
	}); err != nil {
		return classify(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.people[person]
	if !ok {
		return nil
	}
	delete(s.people, person)
	delete(s.byToken, p.FixtureToken)
	s.order = slices.DeleteFunc(s.order, func(id string) bool { return id == person })
	for id, sess := range s.sessions {
		if sess.Person == person {
			delete(s.sessions, id)
		}
	}
	return nil
}

// Caller is the person an open session authenticates, as the core takes it.
func (s *State) Caller(sessionID string) (authority.Person, error) {
	sess, err := s.Session(sessionID)
	if err != nil {
		return authority.Person{}, err
	}
	return authority.Person{ID: sess.Person, Organization: sess.Organization, SessionID: sess.ID, ExpiresAt: sess.ExpiresAt, Teams: slices.Clone(sess.Teams)}, nil
}

// ApplyManifest is trusted host fixture setup, never a public request path.
// It records one module instance through the core at a newer generation.
// A module owned by a signed delivery is never replaced by a fixture.
func (s *State) ApplyManifest(m Manifest) ([]string, error) {
	s.mu.Lock()
	for _, record := range s.deliveries {
		held, _ := record.carrier.Manifest()
		if held.Alias == m.Name {
			s.mu.Unlock()
			if held.Removed {
				// The module was delivered and then withdrawn, and a
				// document of this start still states a sketch of it. A
				// withdrawal is terminal: the sketch does not bring the
				// module back, and the start says what does.
				return nil, fmt.Errorf("%w: %s was delivered through signed binding %s and then withdrawn at generation %d, which is terminal, and a sketch of it is still stated: remove %s from the fixture and the composition document (the store keeps the withdrawal), or start on a new store to have the sketch again; a sketch cannot replace what a delivery owned", ErrForbidden, m.Name, held.Binding, held.Generation, m.Name)
			}
			return nil, fmt.Errorf("%w: %s is owned by signed binding %s; a sketch cannot replace it: remove %s from the fixture and the composition document, or withdraw the delivery first", ErrForbidden, m.Name, held.Binding, m.Name)
		}
	}
	ids, pending, err := s.applyManifestLocked(m)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	for _, i := range pending {
		if err := s.performInstall(context.Background(), i, nil); err != nil {
			return nil, err
		}
	}
	if _, err := s.SeatRoleTeams(context.Background()); err != nil {
		return nil, err
	}
	return ids, nil
}

// applyManifestLocked applies m through the core, which refuses an owner
// anywhere in it and joins what its methods require to what it serves.
// Caller holds mu.
func (s *State) applyManifestLocked(m Manifest) ([]string, []FixtureInstallation, error) {
	ids, err := s.svc.ApplyModule(context.Background(), s.enforced(m))
	if err != nil {
		return nil, nil, classify(err)
	}
	// The core holds this process's reading of the module now.
	s.readHere(m.Name)
	return ids, s.takePendingInstalls(m.Name), nil
}

// takePendingInstalls removes and returns the fixture installations waiting
// for target. Caller holds mu.
func (s *State) takePendingInstalls(target string) []FixtureInstallation {
	var mine, keep []FixtureInstallation
	for _, i := range s.pendingInstalls {
		if i.Target == target {
			mine = append(mine, i)
		} else {
			keep = append(keep, i)
		}
	}
	s.pendingInstalls = keep
	return mine
}

// Module returns a composed module by name.
func (s *State) Module(name string) (Manifest, bool) {
	var m Manifest
	err := s.read(func(tx authority.Tx) error {
		var err error
		m, err = tx.ModuleNamed(name)
		return err
	})
	return m, err == nil
}

// ModuleByPrincipal returns the module a principal names.
func (s *State) ModuleByPrincipal(principal string) (Manifest, error) {
	var m Manifest
	err := s.read(func(tx authority.Tx) error {
		var err error
		m, err = tx.Module(principal)
		return err
	})
	if errors.Is(err, domain.ErrNotFound) {
		return m, fmt.Errorf("%w: audience %q is not composed", ErrUnknown, principal)
	}
	return m, err
}

// Installation returns one installation.
func (s *State) Installation(id string) (Installation, bool) {
	var inst Installation
	err := s.read(func(tx authority.Tx) error {
		var err error
		inst, err = tx.Installation(id)
		return err
	})
	return inst, err == nil
}

// InstallAsHost installs a solution as trusted host setup: the
// fixture's path, and a test's.
func (s *State) InstallAsHost(ctx context.Context, org, target, role, owner string) (Installation, error) {
	inst, err := s.svc.InstallAsHost(ctx, org, target, role, owner, s.installStep)
	return inst, classify(err)
}

// classify keeps the core's refusal (its code still answers domain.CodeOf)
// and names its family as this host's callers test it.
func classify(err error) error {
	code, ok := domain.CodeOf(err)
	switch {
	case !ok:
		return err
	case code == domain.Denied:
		return fmt.Errorf("%w: %w", ErrForbidden, err)
	case code == domain.NotFound:
		return fmt.Errorf("%w: %w", ErrUnknown, err)
	case code == domain.Precondition:
		return fmt.Errorf("%w: %w", ErrStale, err)
	}
	return err
}

// UninstallAsHost disables an installation and its principal for trusted host
// teardown: a test's, and the conformance driver's.
func (s *State) UninstallAsHost(id string) error {
	inst, ok := s.Installation(id)
	if !ok {
		return fmt.Errorf("%w: installation %q", ErrUnknown, id)
	}
	return s.svc.UninstallAsHost(context.Background(), inst.Organization, id)
}

// GrantRole grants a role as the host's own setup (no caller): a test's. It
// is decided as every grant is (grantAsHost).
func (s *State) GrantRole(g domain.RoleGrant) error {
	return s.grantAsHost(context.Background(), g)
}

// grantAsHost grants a role with no caller, through the core's one grant
// decision (authority.GrantRoleAsHost), the organization's administrator
// standing as the caller: the installation is installed, the role is one its
// target declares, and the subject is one person or one team of its
// organization. The host writes no grant the decision did not admit, and the
// core journals it as it does an administrator's.
func (s *State) grantAsHost(ctx context.Context, g domain.RoleGrant) error {
	inst, ok := s.Installation(g.InstallationID)
	if !ok {
		return fmt.Errorf("%w: installation %q", ErrUnknown, g.InstallationID)
	}
	_, err := s.svc.GrantRoleAsHost(ctx, authority.RoleRequest{Organization: inst.Organization, InstallationID: g.InstallationID, Role: g.Role, PersonID: g.PersonID, TeamID: g.TeamID})
	return classify(err)
}

// runTrustDomain is the one trust domain every workload anchor declares is
// in: a run's launcher vouches under its environment's host trust domain, so
// it is the host's. Empty when the anchor declares none or more than one.
func runTrustDomain(anchor native.Anchor) string {
	domain := ""
	for _, subject := range anchor.Subjects {
		switch {
		case subject.TrustDomain == "":
			return ""
		case domain == "":
			domain = subject.TrustDomain
		case subject.TrustDomain != domain:
			return ""
		}
	}
	return domain
}

// TrustDomain is the host's trust domain, as the run's anchor declared it
// when the host started; empty when it named no single one.
func (s *State) TrustDomain() string { return s.trustDomain }

// Audience is what this host attests workload credentials for.
func (s *State) Audience() string { return s.audience }

// AttestWorkload attests a native launcher credential with core's attester
// and answers the workload it names, composed module or not: for a caller the
// host knows by workload alone, as the hop registering its admission key.
func (s *State) AttestWorkload(ctx context.Context, credential string) (workloadidentity.Workload, error) {
	attestation, err := s.attester.Attest(ctx, credential, s.audience)
	if err != nil {
		return workloadidentity.Workload{}, fmt.Errorf("%w: workload credential: %v", ErrForbidden, err)
	}
	return attestation.Workload, nil
}

// AttestCredential is AttestWorkload with what the launcher said of the
// credential itself: its lifetime and the key it bound it to, if any.
func (s *State) AttestCredential(ctx context.Context, credential string) (*workloadidentity.Attestation, error) {
	attestation, err := s.attester.Attest(ctx, credential, s.audience)
	if err != nil {
		return nil, fmt.Errorf("%w: workload credential: %v", ErrForbidden, err)
	}
	return attestation, nil
}

// VerifyWorkload attests a native launcher credential with core's attester
// and resolves the module it names to a composed module; for a signed
// delivery the service must be one of its current declared workloads.
func (s *State) VerifyWorkload(ctx context.Context, credential string) (Manifest, error) {
	attestation, err := s.attester.Attest(ctx, credential, s.audience)
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: workload credential: %v", ErrForbidden, err)
	}
	m, ok := s.Module(attestation.Workload.Module)
	if !ok {
		return Manifest{}, fmt.Errorf("%w: module %q is not composed", ErrUnknown, attestation.Workload.Module)
	}
	// A module this host does not serve is answered nothing on its workload
	// credential: the core's own question (authority.Service.ServedModule),
	// asked now, so a module unlisted or held while this process runs is
	// refused here as it is at every gate of the core, and this host's
	// services that admit a workload on its credential alone (the audit
	// trail, notifications) decide nothing themselves. RefusedModule says
	// the same of what this start refused, in this host's own words.
	if err := s.svc.ServedModule(ctx, m.Name); err != nil {
		return Manifest{}, classify(err)
	}
	if err := s.RefusedModule(m.Name); err != nil {
		return Manifest{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	named := false
	for _, record := range s.deliveries {
		manifest, err := record.carrier.Manifest()
		if err != nil {
			return Manifest{}, err
		}
		if manifest.Alias != m.Name {
			continue
		}
		named = true
		// The workloads are those of the generation the core holds. A
		// record still to apply does not say which that is (the core may
		// hold it, or an admission before it), so the generation composed
		// decides. A withdrawal admitted ends every workload at once,
		// applied or not; and where no admission this process holds
		// composes what the core holds, nothing lists its workloads and
		// none is verified.
		//
		// The admissions before it are read as this process holds them,
		// every one (replaced, and what that replaced): the store keeps one
		// behind the newest, so a process that saw two admissions in a row
		// cut before the core took them still holds the one the core
		// composed, and goes on verifying the workloads of a module it
		// serves. The next start reads one level, finds none, and its
		// module is unread, which is refused above.
		if record.unapplied && !manifest.Removed && manifest.Generation != m.Generation {
			manifest = nil
			for before := record.replaced; before != nil && manifest == nil; before = before.replaced {
				held, err := before.carrier.Manifest()
				if err != nil {
					return Manifest{}, err
				}
				if held.Generation == m.Generation && !held.Removed {
					manifest = held
				}
			}
			if manifest == nil {
				return Manifest{}, fmt.Errorf("%w: no delivery kept for %s composes the generation %d the core holds, so none lists its workloads", ErrForbidden, m.Name, m.Generation)
			}
		}
		if _, listed := manifest.WorkloadNamed(attestation.Workload.Service); !listed || manifest.Removed {
			return Manifest{}, fmt.Errorf("%w: service %q is not a live workload of %s", ErrForbidden, attestation.Workload.Service, m.Name)
		}
	}
	// A module a delivery composed (the core kept its source) is held to
	// the workloads a delivery lists. Where no record names it at all (the
	// records were dropped by refused replays, or lost), nothing lists its
	// workloads and none is verified: without this, every service that
	// names the module was. Such a module is unread at a start, which is
	// refused above; this holds it of itself, whatever read the module in
	// this process. A stand-in and a module of the run's own composition
	// list no workloads, and any service of theirs is verified, as before.
	if !named && m.Source != "" {
		return Manifest{}, fmt.Errorf("%w: no delivery is kept for %s, which a delivery composed, so none lists its workloads", ErrForbidden, m.Name)
	}
	return m, nil
}

// AdmitMethod applies what the module at audience declares for method to the
// scopes a checked call holds: the core's decide.AdmitMethod.
func (s *State) AdmitMethod(audience, method string, held []*basev1.WorkScopeV1) error {
	m, err := s.ModuleByPrincipal(audience)
	if err != nil {
		return err
	}
	return classify(decide.AdmitMethod(m, method, held))
}

// StateEnforcement records the enforcement profile a composition states for
// module: the hop its composition puts in front of it, or the in-process
// check of its own SDK. A module stated before is stated again: the last
// composition read is the one that stands.
func (s *State) StateEnforcement(module, profile string) {
	s.profilesMu.Lock()
	defer s.profilesMu.Unlock()
	if s.profiles == nil {
		s.profiles = map[string]string{}
	}
	s.profiles[module] = profile
}

func (s *State) statedProfile(module string) string {
	s.profilesMu.RLock()
	defer s.profilesMu.RUnlock()
	return s.profiles[module]
}

// enforced is m with the enforcement profile it is composed under: the one
// its delivery names, or, for a delivery that names none, the one the
// composition states for the module. A delivery cannot be read as protected
// by what nobody stated: with neither, the profile stays empty and the core
// refuses a module that serves methods (authority.Config.RequireEnforcement).
func (s *State) enforced(m Manifest) Manifest {
	if m.Enforcement == "" {
		m.Enforcement = s.statedProfile(m.Name)
	}
	return m
}
