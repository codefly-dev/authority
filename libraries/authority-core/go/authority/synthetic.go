package authority

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// SyntheticPrefix is the one namespace of synthetic identities. Every
// synthetic identity's id opens with it, and so does the root session id of
// every capability minted for one (IssueForSynthetic). No person, session or
// delegation carries it: the core never reads a store's person under such an
// id (syntheticTx), refuses a session or a delegation named so, and refuses a
// synthetic identity named otherwise. The two kinds of id are therefore
// disjoint for good: a person can never arrive under an id that is, or once
// was, a synthetic identity, and nothing granted to one passes to the other.
const SyntheticPrefix = "synthetic:"

// SyntheticSessionPrefix is SyntheticPrefix, as the root session of a minted
// capability carries it. It marks a capability synthetic to the authority
// with no claim of its own, so the Work Context format is unchanged; only a
// root carries it as its session_id, and a hop keeps it as its first actor's
// delegation id (rootSession). A module does not parse either: it reads the
// synthetic answer of Check (IsSynthetic).
//
// After the prefix the root session names the mint, the release of the
// workload that asked for it and that workload's module
// ("synthetic:<mint>@<generation>@<minter>", syntheticSession): the minter
// acts on nothing in the chain, and is the one workload that holds what it
// minted, so its suspension has to find the capability (suspendedIn), a
// suspension of the one release that minted included.
const SyntheticSessionPrefix = SyntheticPrefix

// syntheticMinterSeparator parts the mint's id, the minter's generation and
// the minter's name in a minted capability's root session. The name follows
// the second one.
const syntheticMinterSeparator = "@"

// syntheticSession is the root session of a capability minted for a
// synthetic identity by minter, the module whose workload asked, delivered
// at generation then.
func syntheticSession(mint, minter string, generation uint64) (string, error) {
	if mint == "" || strings.Contains(mint, syntheticMinterSeparator) {
		return "", fmt.Errorf("authority: the host's NewID answered %q, which cannot name a synthetic mint: an id is not empty and holds no %q", mint, syntheticMinterSeparator)
	}
	return SyntheticSessionPrefix + mint + syntheticMinterSeparator + strconv.FormatUint(generation, 10) + syntheticMinterSeparator + minter, nil
}

// syntheticMinter is the module whose workload minted the capability wc
// descends from, and the generation it was delivered at then: no module for
// a capability that is not synthetic, or whose root session does not name
// both.
func syntheticMinter(wc *basev1.WorkContextV1) (minter string, generation uint64) {
	if !syntheticRoot(wc) {
		return "", 0
	}
	_, rest, _ := strings.Cut(strings.TrimPrefix(rootSession(wc), SyntheticSessionPrefix), syntheticMinterSeparator)
	release, minter, named := strings.Cut(rest, syntheticMinterSeparator)
	generation, err := strconv.ParseUint(release, 10, 64)
	if !named || err != nil {
		return "", 0
	}
	return minter, generation
}

// IsSyntheticID is whether id is in the namespace of synthetic identities.
func IsSyntheticID(id string) bool { return strings.HasPrefix(id, SyntheticPrefix) }

// IsSynthetic is whether a capability descends from a synthetic identity's
// mint: what a host answers beside a check and an issue, so a module never
// infers it from a claim.
func IsSynthetic(wc *basev1.WorkContextV1) bool { return syntheticRoot(wc) }

// SyntheticSource answers the synthetic identities a host configured. It is
// configuration, read live: an identity removed from it is refused at the
// next issue and the next check.
type SyntheticSource interface {
	// SyntheticIdentity answers the identity configured under id, and an
	// error wrapping domain.ErrNotFound when none is.
	SyntheticIdentity(ctx context.Context, id string) (domain.SyntheticIdentity, error)
}

// syntheticStore is a host's store with the namespace of synthetic
// identities laid over its people. Person and Member answer an id in that
// namespace from the host's configuration alone (src; none configured,
// nothing), marked Synthetic, at its one organization and holding no
// organisation role and no team; they answer every other id from the store
// alone. A record the store holds under a reserved id is therefore never
// read as a person, and a configured identity is never a member record,
// never listed among an organization's people, and never written.
type syntheticStore struct {
	Store
	src SyntheticSource
}

func (s syntheticStore) Read(ctx context.Context, fn func(Tx) error) error {
	return s.Store.Read(ctx, func(tx Tx) error { return fn(overlaid(tx, ctx, s.src)) })
}

func (s syntheticStore) Write(ctx context.Context, fn func(Tx) error) error {
	return s.Store.Write(ctx, func(tx Tx) error { return fn(overlaid(tx, ctx, s.src)) })
}

type syntheticTx struct {
	Tx
	ctx context.Context
	src SyntheticSource
}

// syntheticSuspensionTx is the overlay over a transaction that keeps
// suspensions: it keeps them too. The overlay answers people, never
// suspensions, and one that hid the store's record would read "nothing is
// suspended" at a host that serves the kill switches (suspendedIn,
// personSuspended), for a synthetic identity and for everyone else.
type syntheticSuspensionTx struct {
	syntheticTx
	SuspensionTx
}

// overlaid lays the namespace of synthetic identities over tx, keeping the
// suspension record of a transaction that has one.
func overlaid(tx Tx, ctx context.Context, src SyntheticSource) Tx {
	over := syntheticTx{tx, ctx, src}
	if st, ok := tx.(SuspensionTx); ok {
		return syntheticSuspensionTx{over, st}
	}
	return over
}

// underOverlay is the transaction the host's store opened, under the
// synthetic overlay when tx is one.
func underOverlay(tx Tx) Tx {
	switch over := tx.(type) {
	case syntheticTx:
		return over.Tx
	case syntheticSuspensionTx:
		return over.syntheticTx.Tx
	}
	return tx
}

func (t syntheticTx) Person(id string) (domain.Person, error) {
	if !IsSyntheticID(id) {
		return t.Tx.Person(id)
	}
	if t.src == nil {
		return domain.Person{}, fmt.Errorf("synthetic identity %q: this host configures none: %w", id, domain.ErrNotFound)
	}
	identity, err := t.src.SyntheticIdentity(t.ctx, id)
	if err != nil {
		return domain.Person{}, err
	}
	if identity.ID != id || identity.Organization == "" {
		return domain.Person{}, fmt.Errorf("synthetic identity %q: its configuration names %q at %q", id, identity.ID, identity.Organization)
	}
	return domain.Person{ID: identity.ID, Organization: identity.Organization, Synthetic: true}, nil
}

// IssueForSynthetic mints a capability for a synthetic identity: an
// unattended test identity with no person behind it. The identity is one
// the host configured (Config.SyntheticIdentities); the workload asking is
// one of its allowlisted minters; the work is in the identity's one
// organization; and the id names no person in any organization. What the
// capability holds is decided as a person's is, from the roles granted to
// the identity on the audience's installation: an administrator grants them
// as to anyone, and the identity holds no organisation role, so it
// administers nothing. It has no session: no sign-in opens one, and a
// session presenting its id is refused (personAs). The decision, and every
// later decision on a capability descending from it, is told to the host
// marked Synthetic.
func (s *Service) IssueForSynthetic(ctx context.Context, w Workload, identity string, r IssueRequest) (Issued, error) {
	d := Decision{Kind: DecisionIssueSynthetic, Synthetic: true, Minter: w.Module, Organization: cmp.Or(w.Organization, r.Organization),
		Owner: identity, Actor: identity, Audience: r.Audience, Binding: r.Binding, Operation: r.Operation}
	out, err := s.issueForSynthetic(ctx, w, identity, r, &d)
	return s.issued(ctx, &d, out, err)
}

func (s *Service) issueForSynthetic(ctx context.Context, w Workload, id string, r IssueRequest, seen *Decision) (Issued, error) {
	if s.cfg.SyntheticIdentities == nil {
		return Issued{}, domain.Refuse("this host configures no synthetic identities, so %s is none", id)
	}
	if id == "" {
		return Issued{}, domain.Malformed("a synthetic issue names the identity it is for")
	}
	if !IsSyntheticID(id) {
		// Every other id is a person's, a module's or an installation's, or
		// may become one: nothing is minted outside the reserved namespace,
		// so nothing is ever minted for a real member.
		return Issued{}, domain.Refuse("%s is no synthetic identity: a synthetic identity's id opens with %q, and no real member's does", id, SyntheticPrefix)
	}
	identity, err := s.cfg.SyntheticIdentities.SyntheticIdentity(ctx, id)
	if errors.Is(err, domain.ErrNotFound) {
		return Issued{}, domain.Refuse("%s is not a configured synthetic identity", id)
	}
	if err != nil {
		return Issued{}, err
	}
	if identity.ID != id {
		return Issued{}, domain.Refuse("the configuration answered %q for synthetic identity %s", identity.ID, id)
	}
	seen.resolved(identity.Organization, "", "")
	if w.Module == "" || !slices.Contains(identity.Minters, w.Module) {
		return Issued{}, domain.Refuse("%s is not allowlisted to mint synthetic identity %s", cmp.Or(w.Module, "the caller"), id)
	}
	// The minter is something a kill switch can name: a delivered module
	// installed at the identity's organization. An allowlist entry that is
	// neither would mint what no suspension could stop.
	var minter domain.Module
	if err := s.store.Read(ctx, func(tx Tx) (err error) {
		minter, err = minterStands(tx, identity.Organization, w.Module)
		return err
	}); err != nil {
		return Issued{}, err
	}
	// The host's own store, under no overlay: the id is nobody else's. A
	// person, a module, an installation's principal or a client holding it is
	// a host that broke the namespace, and nothing is minted over it.
	err = s.members.Read(ctx, func(tx Tx) error {
		for kind, read := range map[string]func() error{
			"a real member":               func() error { _, err := tx.Person(id); return err },
			"a module's principal":        func() error { _, err := tx.Module(id); return err },
			"a module's name":             func() error { _, err := tx.ModuleNamed(id); return err },
			"an installation's principal": func() error { _, err := tx.InstallationByPrincipal(id); return err },
			"a client":                    func() error { _, err := tx.Client(id); return err },
		} {
			err := read()
			if err == nil {
				return domain.Refuse("%s is %s: a synthetic identity is never minted for an id another principal holds", id, kind)
			}
			if !errors.Is(err, domain.ErrNotFound) {
				return err
			}
		}
		if _, err := tx.Organization(identity.Organization); err != nil {
			return domain.Refuse("synthetic identity %s is tied to organization %s, which this host does not hold", id, identity.Organization)
		}
		return nil
	})
	if err != nil {
		return Issued{}, err
	}
	for _, asked := range []string{w.Organization, r.Organization} {
		if asked != "" && asked != identity.Organization {
			return Issued{}, domain.Refuse("synthetic identity %s is tied to organization %s and is minted nowhere else: not at %s", id, identity.Organization, asked)
		}
	}
	session, err := syntheticSession(s.cfg.NewID(), w.Module, minter.Generation)
	if err != nil {
		return Issued{}, err
	}
	who := Person{ID: identity.ID, Organization: identity.Organization, SessionID: session, synthetic: true}
	return s.issueForPerson(ctx, who, r)
}

// syntheticRoot is whether a capability descends from a synthetic identity's
// mint: a person-shaped owner whose root session carries the reserved prefix.
func syntheticRoot(wc *basev1.WorkContextV1) bool {
	return wc.GetOwnerPrincipalKind() == "human" && strings.HasPrefix(rootSession(wc), SyntheticSessionPrefix)
}

// minterStands refuses a minter no kill switch could name at org: a module
// that is not delivered (never, or withdrawn since), or that org does not
// hold an active installation of. It is what Suspend requires of an agent
// (suspensionSubject), read at the mint and at every presentation of what
// was minted, so a synthetic capability never outlives the reach of its
// minter's suspension.
func minterStands(tx Tx, org, minter string) (domain.Module, error) {
	m, err := tx.ModuleNamed(minter)
	if errors.Is(err, domain.ErrNotFound) {
		return domain.Module{}, domain.Refuse("%s mints no synthetic identity at %s: it is no delivered module, so nothing could suspend it", minter, org)
	}
	if err != nil {
		return domain.Module{}, err
	}
	inst, err := installationOf(tx, org, m.Name)
	if errors.Is(err, domain.ErrNotFound) || (err == nil && inst.Status != domain.Active) {
		return domain.Module{}, domain.Refuse("%s mints no synthetic identity at %s: it is not installed there, so nothing could suspend it there", minter, org)
	}
	return m, err
}

// syntheticOfClaims holds a presented capability to what its owner is now.
// One minted for a synthetic identity is refused once the identity is no
// longer configured at its organization; one whose owner is in the reserved
// namespace without descending from such a mint is refused, since no session
// and no delegation of a person carries one; one marked as minted whose
// owner is outside the namespace is refused, since no mint makes one; and
// one that names no minter is refused, since every mint names its own; and
// one whose minter is no longer a delivered module installed at the
// organization is refused (minterStands).
func syntheticOfClaims(tx Tx, wc *basev1.WorkContextV1) error {
	if wc.GetOwnerPrincipalKind() != "human" {
		return nil
	}
	owner := wc.GetOwnerPrincipalId()
	switch minted, reserved := syntheticRoot(wc), IsSyntheticID(owner); {
	case !minted && !reserved:
		return nil
	case minted != reserved:
		return domain.Refuse("%s: only a capability minted for a synthetic identity names one as its owner, and it names nobody else", owner)
	}
	minter, _ := syntheticMinter(wc)
	if minter == "" {
		// Every mint names its minter: one that names none is no mint of
		// this authority's, and nothing could stop it with its minter.
		return domain.Refuse("the capability for synthetic identity %s names no workload that minted it", owner)
	}
	// What a minter minted ends with the minter: withdrawn, or uninstalled
	// at the organization, it can no longer be suspended there, so nothing
	// it minted is honoured for the rest of its window.
	if _, err := minterStands(tx, wc.GetTenantId(), minter); err != nil {
		return err
	}
	p, err := memberRecord(tx, wc.GetTenantId(), owner)
	if errors.Is(err, domain.ErrNotFound) {
		return domain.Refuse("synthetic identity %s is no longer configured at %s", owner, wc.GetTenantId())
	}
	if err != nil {
		return err
	}
	if !p.Synthetic {
		return domain.Refuse("synthetic identity %s is no longer configured at %s", owner, wc.GetTenantId())
	}
	return nil
}

// ForgetSyntheticIdentity removes everything the authority holds for a
// synthetic identity a host withdrew from its configuration: each role grant
// made to it, on every installation, journaled as a revoke. A host calls it
// when it removes the identity. The id stays reserved whether or not it is
// called (IsSyntheticID), so no person inherits what is left; this keeps
// the grants from standing for an identity configured again under the id.
// It answers how many grants were removed.
func (s *Service) ForgetSyntheticIdentity(ctx context.Context, id string) (int, error) {
	if !IsSyntheticID(id) {
		return 0, domain.Refuse("%s is no synthetic identity: only an id opening with %q is forgotten as one", id, SyntheticPrefix)
	}
	removed := 0
	err := s.store.Write(ctx, func(tx Tx) error {
		removed = 0
		installations, err := tx.Installations("")
		if err != nil {
			return err
		}
		for _, inst := range installations {
			grants, err := tx.RoleGrants(inst.ID)
			if err != nil {
				return err
			}
			for _, g := range grants {
				if g.PersonID != id {
					continue
				}
				if err := tx.DeleteRoleGrant(g); err != nil {
					return err
				}
				if err := tx.BumpGrantEpoch(id, inst.ID); err != nil {
					return err
				}
				removed++
				if err := s.journal(ctx, tx, domain.Event{Kind: domain.RoleRevoked, Organization: inst.Organization, Subject: inst.ID,
					Detail: map[string]string{"role": g.Role, "person": id, "team": "", "reason": "synthetic identity removed"}}); err != nil {
					return err
				}
			}
		}
		if removed > 0 {
			return tx.BumpPersonEpoch(id)
		}
		return nil
	})
	return removed, err
}

// SourceModules names every composed module a capability says it came
// through, by the name or the principal its claims carry: what the core
// reads to refuse what a module this host stopped serving obtained, at any
// audience, and not only what is addressed to it (unserved.go).
//
// A capability names a module in four ways, and this answers each:
//
//   - a module's own capability (IssueForWorkload): its owner is the
//     module's principal, of kind "service";
//   - an installation's (IssueForInstallation): its owner is the
//     installation's principal, of kind "agent", and its agent id is the
//     solution installed;
//   - a hop (IssueChild, IssueForDelegation): each module that acted is an
//     entry of the actor chain, of kind "service";
//   - a synthetic identity's (IssueForSynthetic): its root session names the
//     module whose workload minted it.
//
// One shape names none: a capability a signed-in person was issued for an
// audience (IssueForPerson, IssueForPage), with no hop made on it. No module
// obtained it; it is refused where its audience is, and is otherwise its
// person's until it expires.
func SourceModules(wc *basev1.WorkContextV1) []string {
	var out []string
	add := func(module string) {
		if module != "" && !slices.Contains(out, module) {
			out = append(out, module)
		}
	}
	switch wc.GetOwnerPrincipalKind() {
	case "service":
		add(wc.GetOwnerPrincipalId())
	case "agent":
		add(wc.GetOwnerAgentId())
		add(wc.GetOwnerPrincipalId())
	}
	for _, actor := range wc.GetActorChain() {
		if actor.GetPrincipalKind() != "human" {
			add(actor.GetPrincipalId())
		}
	}
	if minter, _ := syntheticMinter(wc); minter != "" {
		add(minter)
	}
	return out
}
