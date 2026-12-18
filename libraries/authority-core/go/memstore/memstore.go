// Package memstore is an in-memory authority.Store: one lock, and a deep copy
// of every record handed in or out, so a transaction's snapshot never changes
// under a reader. It backs the core's tests and the local authority.
package memstore

import (
	"context"
	"fmt"
	"github.com/google/uuid"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"google.golang.org/protobuf/proto"
)

// Store is the in-memory store.
type Store struct {
	mu            sync.RWMutex
	orgs          map[string]domain.Organization
	people        map[string]map[string]domain.Person // id → organization → membership
	teams         map[string]map[string]bool          // organization → team id
	modules       map[string]domain.Module            // name
	installations map[string]domain.Installation
	apps          map[string]domain.AppPolicy
	grants        map[string][]domain.RoleGrant
	revisions     map[string]uint64
	personEpochs  map[string]uint64
	grantEpochs   map[string]uint64
	ownerAware    map[string]uint64
	delegations   map[string]domain.Delegation
	tombstones    map[string]domain.Tombstone
	clients       map[string]domain.Client
	approved      map[string]domain.Module // name\x00generation\x00offer digest
	views         map[string]domain.RoleView
	suspensions   map[string]domain.Suspension
	// suspensionOrder is the suspensions' ids in the order they were placed.
	suspensionOrder []string
	// access are the access grants by natural key, and accessRevisions each
	// organization's count of the changes made to them (access.go).
	access          map[domain.AccessKey]domain.AccessGrant
	accessRevisions map[string]uint64
	// sequence counts every committed transaction and every identity change,
	// in commit order; epoch names this store's history of it, lost with the
	// process (access.Sequence).
	sequence uint64
	epoch    [16]byte
	// writer, when the store was opened on a journal (Open), takes every
	// commit before it stands; restored says that journal already held state.
	writer   *Writer
	restored bool
	// marks are the host's journaled flags (Mark); undo is what a failed
	// transaction puts back beyond the snapshot (PutMember).
	marks map[string]bool
	undo  []func()
	// records are the host's journaled records (RecordWriter).
	records map[string][]byte
	// seeding holds every commit back until Seed journals them as one.
	seeding bool
}

// New is an empty store.
func New() *Store {
	return &Store{
		epoch: uuid.New(), apps: map[string]domain.AppPolicy{},
		orgs: map[string]domain.Organization{}, people: map[string]map[string]domain.Person{},
		modules: map[string]domain.Module{}, installations: map[string]domain.Installation{}, grants: map[string][]domain.RoleGrant{},
		revisions: map[string]uint64{}, personEpochs: map[string]uint64{}, grantEpochs: map[string]uint64{},
		ownerAware: map[string]uint64{}, delegations: map[string]domain.Delegation{}, tombstones: map[string]domain.Tombstone{},
		clients: map[string]domain.Client{}, teams: map[string]map[string]bool{}, approved: map[string]domain.Module{},
		views: map[string]domain.RoleView{}, suspensions: map[string]domain.Suspension{}, marks: map[string]bool{}, records: map[string][]byte{},
		access: map[domain.AccessKey]domain.AccessGrant{}, accessRevisions: map[string]uint64{},
	}
}

var _ authority.Store = (*Store)(nil)

// Read runs fn under the read lock. A journaled store that stopped serving
// answers why, and reads nothing.
func (s *Store) Read(_ context.Context, fn func(authority.Tx) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.stopped(); err != nil {
		return err
	}
	return fn(tx{s: s})
}

// Write runs fn under the write lock, as one transaction: when fn fails or
// panics, or the journal does not take the commit, every write it made is
// undone.
//
// A caller that has already walked away starts nothing: its work is shed
// here, before a transaction is opened, and not in the middle of a commit
// (which runs to its end whatever the caller does). A write does not wait
// on the journal's lease, as a read does: it is fenced by the commit itself,
// which goes through the session that holds the journal and over the
// sequence before it, so a writer that lost its hold commits nothing, and a
// revocation queued behind a slow commit commits when its turn comes
// instead of being refused because a heartbeat was late.
func (s *Store) Write(ctx context.Context, fn func(authority.Tx) error) (err error) {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("memstore: the caller left before the transaction began, so nothing was written: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writer != nil {
		if err := s.writer.Stopped(); err != nil {
			return err
		}
	}
	before, committed := s.snapshot(), false
	s.undo = nil
	defer func() {
		if !committed {
			s.restore(before)
			for n := len(s.undo) - 1; n >= 0; n-- {
				s.undo[n]()
			}
		}
		s.undo = nil
	}()
	if err = fn(tx{s: s, write: true}); err != nil {
		return err
	}
	if err = s.persist(ctx); err != nil {
		return err
	}
	committed = true
	s.sequence++
	return nil
}

// state is every map the authority writes; identity (organizations, people,
// roles) is the host's and changes only through the seeding methods.
type state struct {
	modules         map[string]domain.Module
	installations   map[string]domain.Installation
	apps            map[string]domain.AppPolicy
	grants          map[string][]domain.RoleGrant
	revisions       map[string]uint64
	personEpochs    map[string]uint64
	grantEpochs     map[string]uint64
	ownerAware      map[string]uint64
	delegations     map[string]domain.Delegation
	tombstones      map[string]domain.Tombstone
	clients         map[string]domain.Client
	approved        map[string]domain.Module
	views           map[string]domain.RoleView
	suspensions     map[string]domain.Suspension
	suspensionOrder []string
	access          map[domain.AccessKey]domain.AccessGrant
	accessRevisions map[string]uint64
	marks           map[string]bool
	records         map[string][]byte
}

func (s *Store) snapshot() state {
	grants := make(map[string][]domain.RoleGrant, len(s.grants))
	for id, g := range s.grants {
		grants[id] = slices.Clone(g)
	}
	return state{apps: maps.Clone(s.apps), modules: maps.Clone(s.modules), installations: maps.Clone(s.installations), grants: grants,
		revisions: maps.Clone(s.revisions), personEpochs: maps.Clone(s.personEpochs), grantEpochs: maps.Clone(s.grantEpochs),
		ownerAware: maps.Clone(s.ownerAware), delegations: maps.Clone(s.delegations), tombstones: maps.Clone(s.tombstones), clients: maps.Clone(s.clients),
		approved: maps.Clone(s.approved), views: maps.Clone(s.views), suspensions: maps.Clone(s.suspensions), suspensionOrder: s.suspensionOrder,
		access: maps.Clone(s.access), accessRevisions: maps.Clone(s.accessRevisions), marks: maps.Clone(s.marks), records: maps.Clone(s.records)}
}

func (s *Store) restore(b state) {
	s.apps = b.apps
	s.modules, s.installations, s.grants, s.revisions = b.modules, b.installations, b.grants, b.revisions
	s.personEpochs, s.grantEpochs, s.ownerAware, s.delegations = b.personEpochs, b.grantEpochs, b.ownerAware, b.delegations
	s.tombstones = b.tombstones
	s.clients = b.clients
	s.approved = b.approved
	s.views = b.views
	s.suspensions, s.suspensionOrder = b.suspensions, b.suspensionOrder
	s.access, s.accessRevisions = b.access, b.accessRevisions
	s.marks = b.marks
	s.records = b.records
}

// PutOrganization, PutPerson and DeletePerson seed and change
// identity, the host's own data.
func (s *Store) PutOrganization(o domain.Organization) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sequence++
	s.orgs[o.ID] = o
}

// PutTeam records an existing team, whether or not it has members.
func (s *Store) PutTeam(organization, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sequence++
	if s.teams[organization] == nil {
		s.teams[organization] = map[string]bool{}
	}
	s.teams[organization][id] = true
}

// DeleteTeam removes a directory entry. The host owns membership cleanup and
// the corresponding PersonChanged notifications; this creates no memberships.
func (s *Store) DeleteTeam(organization, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sequence++
	s.dropAppTeam(organization, id)
	delete(s.teams[organization], id)
}

// PutPerson records a person's membership of p.Organization; a person may
// be a member of several organizations, each recorded by its own call.
func (s *Store) PutPerson(p domain.Person) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sequence++
	if s.people[p.ID] == nil {
		s.people[p.ID] = map[string]domain.Person{}
	}
	s.people[p.ID][p.Organization] = clonePerson(p)
}

// DeletePerson removes a person from every organization.
func (s *Store) DeletePerson(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sequence++
	delete(s.people, id)
}

// DeleteMember removes a person from one organization.
func (s *Store) DeleteMember(organization, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sequence++
	delete(s.people[id], organization)
	if len(s.people[id]) == 0 {
		delete(s.people, id)
	}
}

type tx struct {
	s     *Store
	write bool
}

func missing(what, id string) error { return fmt.Errorf("%s %q: %w", what, id, domain.ErrNotFound) }

func (t tx) mustWrite() {
	if !t.write {
		panic("memstore: a write inside Read")
	}
}

func (t tx) Organizations() ([]domain.Organization, error) {
	var out []domain.Organization
	for _, o := range t.s.orgs {
		out = append(out, o)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].ID < out[b].ID })
	return out, nil
}

func (t tx) Organization(id string) (domain.Organization, error) {
	o, ok := t.s.orgs[id]
	if !ok {
		return o, missing("organization", id)
	}
	return o, nil
}

// Person answers a person by id: their membership of the first of their
// organizations, by id. The authority reads only that the person exists.
func (t tx) Person(id string) (domain.Person, error) {
	memberships := t.s.people[id]
	if len(memberships) == 0 {
		return domain.Person{}, missing("person", id)
	}
	orgs := slices.Sorted(maps.Keys(memberships))
	return clonePerson(memberships[orgs[0]]), nil
}

func (t tx) Member(org, id string) (domain.Person, error) {
	p, ok := t.s.people[id][org]
	if !ok {
		return p, missing("member of "+org, id)
	}
	return clonePerson(p), nil
}

func (t tx) People(org string) ([]domain.Person, error) {
	var out []domain.Person
	for _, memberships := range t.s.people {
		if p, ok := memberships[org]; ok {
			out = append(out, clonePerson(p))
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].ID < out[b].ID })
	return out, nil
}

func (t tx) TeamExists(organization, id string) (bool, error) {
	return t.s.teams[organization][id], nil
}

func (t tx) Module(principal string) (domain.Module, error) {
	for _, m := range t.s.modules {
		if m.Principal == principal {
			return cloneModule(m), nil
		}
	}
	return domain.Module{}, missing("audience", principal)
}

func (t tx) ModuleNamed(name string) (domain.Module, error) {
	m, ok := t.s.modules[name]
	if !ok {
		return m, missing("module", name)
	}
	return cloneModule(m), nil
}

func (t tx) Modules() ([]domain.Module, error) {
	var out []domain.Module
	for _, m := range t.s.modules {
		out = append(out, cloneModule(m))
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Name < out[b].Name })
	return out, nil
}

func (t tx) PutModule(m domain.Module) error {
	t.mustWrite()
	t.s.modules[m.Name] = cloneModule(m)
	return nil
}

func (t tx) DeleteModule(name string) error {
	t.mustWrite()
	delete(t.s.modules, name)
	return nil
}

func (t tx) Tombstone(name string) (domain.Tombstone, error) {
	tomb, ok := t.s.tombstones[name]
	if !ok {
		return tomb, missing("tombstone", name)
	}
	return tomb, nil
}

func (t tx) TombstoneByPrincipal(principal string) (domain.Tombstone, error) {
	for _, tomb := range t.s.tombstones {
		if tomb.Principal == principal {
			return tomb, nil
		}
	}
	return domain.Tombstone{}, missing("tombstone of principal", principal)
}

func (t tx) PutTombstone(tomb domain.Tombstone) error {
	t.mustWrite()
	t.s.tombstones[tomb.Name] = tomb
	return nil
}

func approvedKey(name string, generation uint64, digest string) string {
	return fmt.Sprintf("%s\x00%d\x00%s", name, generation, digest)
}

func (t tx) ApprovedModule(name string, generation uint64, digest string) (domain.Module, error) {
	if digest == "" {
		prefix := approvedKey(name, generation, "")
		for _, key := range slices.Sorted(maps.Keys(t.s.approved)) {
			if strings.HasPrefix(key, prefix) {
				return cloneModule(t.s.approved[key]), nil
			}
		}
		return domain.Module{}, missing("approved generation", prefix)
	}
	m, ok := t.s.approved[approvedKey(name, generation, digest)]
	if !ok {
		return m, missing("approved generation", approvedKey(name, generation, digest))
	}
	return cloneModule(m), nil
}

func (t tx) PutApprovedModule(m domain.Module) error {
	t.mustWrite()
	digest, err := authority.OfferDigest(cloneModule(m))
	if err != nil {
		return err
	}
	if key := approvedKey(m.Name, m.Generation, digest); t.s.approved[key].Name == "" {
		t.s.approved[key] = cloneModule(m)
	}
	return nil
}

func (t tx) Installation(id string) (domain.Installation, error) {
	i, ok := t.s.installations[id]
	if !ok {
		return i, missing("installation", id)
	}
	return cloneInstallation(i), nil
}

func (t tx) InstallationByPrincipal(principal string) (domain.Installation, error) {
	for _, i := range t.s.installations {
		if principal != "" && i.PrincipalID == principal {
			return cloneInstallation(i), nil
		}
	}
	return domain.Installation{}, missing("principal", principal)
}

func (t tx) Installations(org string) ([]domain.Installation, error) {
	var out []domain.Installation
	for _, i := range t.s.installations {
		if org == "" || i.Organization == org {
			out = append(out, cloneInstallation(i))
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].ID < out[b].ID })
	return out, nil
}

func (t tx) PutInstallation(i domain.Installation) error {
	t.mustWrite()
	if p, protected := t.s.apps[i.ID]; protected {
		if p.Organization != i.Organization || p.Target != i.Target || i.Revision < p.Revision {
			return authority.ErrConflict
		}
		if i.Status == domain.Revoked {
			delete(t.s.apps, i.ID)
		}
	}
	t.s.installations[i.ID] = cloneInstallation(i)
	return nil
}

func (t tx) RoleGrants(id string) ([]domain.RoleGrant, error) {
	return slices.Clone(t.s.grants[id]), nil
}

func (t tx) PutRoleGrant(g domain.RoleGrant) error {
	t.mustWrite()
	if !slices.Contains(t.s.grants[g.InstallationID], g) {
		t.s.grants[g.InstallationID] = append(slices.Clone(t.s.grants[g.InstallationID]), g)
	}
	return nil
}

func (t tx) DeleteRoleGrant(g domain.RoleGrant) error {
	t.mustWrite()
	t.s.grants[g.InstallationID] = slices.DeleteFunc(slices.Clone(t.s.grants[g.InstallationID]), func(h domain.RoleGrant) bool { return h == g })
	return nil
}

func (t tx) DeleteRoleGrants(id string) error {
	t.mustWrite()
	delete(t.s.grants, id)
	return nil
}

func (t tx) AuthorizationRevision(org string) (uint64, error) {
	if _, ok := t.s.orgs[org]; !ok {
		return 0, missing("organization", org)
	}
	return t.s.revisions[org] + 1, nil
}

func (t tx) BumpAuthorizationRevision(org string) error {
	t.mustWrite()
	t.s.revisions[org]++
	return nil
}

func (t tx) PersonEpoch(p string) (uint64, error) { return t.s.personEpochs[p] + 1, nil }
func (t tx) BumpPersonEpoch(p string) error {
	t.mustWrite()
	t.s.personEpochs[p]++
	return nil
}

func (t tx) GrantEpoch(p, inst string) (uint64, error) { return t.s.grantEpochs[p+"\x00"+inst], nil }
func (t tx) BumpGrantEpoch(p, inst string) error {
	t.mustWrite()
	t.s.grantEpochs[p+"\x00"+inst]++
	return nil
}

func (t tx) OwnerAwareRevision(audience string) (uint64, error) { return t.s.ownerAware[audience], nil }
func (t tx) BumpOwnerAwareRevision(audience string) error {
	t.mustWrite()
	t.s.ownerAware[audience]++
	return nil
}

func (t tx) Delegation(id string) (domain.Delegation, error) {
	d, ok := t.s.delegations[id]
	if !ok {
		return d, missing("delegation", id)
	}
	d.Scopes = cloneScopes(d.Scopes)
	return d, nil
}

func (t tx) Delegations() ([]domain.Delegation, error) {
	var out []domain.Delegation
	for _, d := range t.s.delegations {
		d.Scopes = cloneScopes(d.Scopes)
		out = append(out, d)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].ID < out[b].ID })
	return out, nil
}

func (t tx) PutDelegation(d domain.Delegation) error {
	t.mustWrite()
	d.Scopes = cloneScopes(d.Scopes)
	t.s.delegations[d.ID] = d
	return nil
}

func (t tx) Client(id string) (domain.Client, error) {
	c, ok := t.s.clients[id]
	if !ok {
		return c, missing("client", id)
	}
	c.RedirectURIs = slices.Clone(c.RedirectURIs)
	return c, nil
}

func (t tx) PutClient(c domain.Client) error {
	t.mustWrite()
	c.RedirectURIs = slices.Clone(c.RedirectURIs)
	t.s.clients[c.ID] = c
	return nil
}

func (t tx) RoleView(session string) (domain.RoleView, error) {
	v, ok := t.s.views[session]
	if !ok {
		return v, missing("role view of session", session)
	}
	return cloneView(v), nil
}

func (t tx) PutRoleView(v domain.RoleView) error {
	t.mustWrite()
	t.s.views[v.SessionID] = cloneView(v)
	return nil
}

func cloneView(v domain.RoleView) domain.RoleView {
	roles := make(map[string][]string, len(v.Roles))
	for inst, r := range v.Roles {
		roles[inst] = slices.Clone(r)
	}
	v.Roles = roles
	return v
}

func clonePerson(p domain.Person) domain.Person {
	p.Roles, p.Teams = slices.Clone(p.Roles), slices.Clone(p.Teams)
	return p
}

func cloneScopes(in []*basev1.WorkScopeV1) []*basev1.WorkScopeV1 {
	if in == nil {
		return nil
	}
	out := make([]*basev1.WorkScopeV1, len(in))
	for i, s := range in {
		out[i] = proto.CloneOf(s)
	}
	return out
}

func cloneModule(m domain.Module) domain.Module {
	m.EdgeDependencies = slices.Clone(m.EdgeDependencies)
	m.ResourceKinds = cloneScopes(m.ResourceKinds)
	m.SourceGovernance = cloneScopes(m.SourceGovernance)
	if m.Dependencies != nil {
		dependencies := make([]domain.ServiceDependency, len(m.Dependencies))
		for i, d := range m.Dependencies {
			dependencies[i] = domain.ServiceDependency{Method: d.Method, Binding: d.Binding, Scopes: cloneScopes(d.Scopes)}
		}
		m.Dependencies = dependencies
	}
	bindings := make(map[string]domain.Binding, len(m.Bindings))
	for id, b := range m.Bindings {
		b.InvokeScopes, b.HeadlessScopes, b.LookupScopes = cloneScopes(b.InvokeScopes), cloneScopes(b.HeadlessScopes), cloneScopes(b.LookupScopes)
		bindings[id] = b
	}
	m.Bindings = bindings
	if m.Roles != nil {
		roles := make(map[string][]*basev1.WorkScopeV1, len(m.Roles))
		for name, scopes := range m.Roles {
			roles[name] = cloneScopes(scopes)
		}
		m.Roles = roles
	}
	if m.AudienceRoles != nil {
		addressed := make(map[string]map[string][]*basev1.WorkScopeV1, len(m.AudienceRoles))
		for role, audiences := range m.AudienceRoles {
			addressed[role] = make(map[string][]*basev1.WorkScopeV1, len(audiences))
			for audience, grants := range audiences {
				addressed[role][audience] = cloneScopes(grants)
			}
		}
		m.AudienceRoles = addressed
	}
	owned := make(map[string][]*basev1.WorkScopeV1, len(m.OwnedRoles))
	for role, scopes := range m.OwnedRoles {
		owned[role] = cloneScopes(scopes)
	}
	m.OwnedRoles = owned
	return m
}

func cloneInstallation(i domain.Installation) domain.Installation {
	owned := make(map[string][]string, len(i.Owned))
	for kind, ids := range i.Owned {
		owned[kind] = slices.Clone(ids)
	}
	i.Owned = owned
	return i
}
