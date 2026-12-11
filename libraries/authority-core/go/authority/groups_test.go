package authority_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
)

// provider is an identity provider's verified groups: each change of a
// person's groups is a new version of them.
type provider struct {
	mu       sync.Mutex
	groups   map[string][]string // person → groups
	versions map[string]uint64
	down     error
}

func (p *provider) set(person string, groups ...string) authority.VerifiedGroups {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.groups[person] = groups
	p.versions[person]++
	return authority.VerifiedGroups{Groups: slices.Clone(groups), Version: p.versions[person]}
}

func (p *provider) VerifiedGroups(_ context.Context, _, person string) (authority.VerifiedGroups, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// A person the provider never changed is at its first version.
	return authority.VerifiedGroups{Groups: slices.Clone(p.groups[person]), Version: max(1, p.versions[person])}, p.down
}

// answer is a source that gives one fixed answer: an assertion as it was
// verified, however late it is applied.
type answer authority.VerifiedGroups

func (a answer) VerifiedGroups(context.Context, string, string) (authority.VerifiedGroups, error) {
	return authority.VerifiedGroups(a), nil
}

// directory is a host's directory kept in the authority's store: it writes
// the member in the transaction it is handed, and its own record of the
// version applied is undone with that transaction.
type directory struct {
	mu        sync.Mutex
	versions  map[string]uint64
	applied   map[string]authority.AppliedGroups
	baselines map[string]uint64
	fail      error
	sets      int
}

func (d *directory) Applied(_ context.Context, _ authority.Tx, _, person string) (authority.AppliedGroups, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.applied[person], nil
}

func (d *directory) SetTeams(_ context.Context, tx authority.Tx, organization, person string, teams []string, applied authority.AppliedGroups) error {
	if d.fail != nil {
		return d.fail
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	before, version := d.applied[person], d.versions[person]
	w := tx.(memstore.MemberWriter)
	w.OnRollback(func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.applied[person], d.versions[person] = before, version
		d.sets--
	})
	if d.applied == nil {
		d.applied = map[string]authority.AppliedGroups{}
	}
	d.applied[person], d.versions[person] = applied, applied.Version
	d.sets++
	w.PutMember(domain.Person{ID: person, Organization: organization, Teams: teams})
	return nil
}

func (d *directory) Baseline(_ context.Context, _ authority.Tx, organization string) (uint64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.baselines[organization], nil
}

func (d *directory) Rebaseline(_ context.Context, tx authority.Tx, organization string, baseline uint64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	was, applied, versions := d.baselines[organization], d.applied, d.versions
	tx.(memstore.MemberWriter).OnRollback(func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.baselines[organization], d.applied, d.versions = was, applied, versions
	})
	if d.baselines == nil {
		d.baselines = map[string]uint64{}
	}
	// One organization's people in this fixture: every answer applied is forgotten.
	d.baselines[organization], d.applied, d.versions = baseline, map[string]authority.AppliedGroups{}, map[string]uint64{}
	return nil
}

// fed is the fixture with the team holding user on a fed by the provider's
// group "idp-readers", which tam and tal belong to.
func fed(t *testing.T) (*harness, *provider, *directory, authority.GroupSync) {
	t.Helper()
	h := newHarness(t)
	h.grantTeam("a", "user", "team")
	p := &provider{groups: map[string][]string{"tam": {"idp-readers", "idp-unmapped"}, "tal": {"idp-readers"}}, versions: map[string]uint64{"tam": 1, "tal": 1}}
	d := &directory{versions: map[string]uint64{}}
	return h, p, d, authority.GroupSync{Source: p, Directory: d, Teams: func(org string) authority.GroupTeams {
		if org != acme {
			return nil
		}
		return authority.GroupTeams{"idp-readers": "team"}
	}}
}

func (h *harness) teamsOf(person string) string {
	var teams []string
	_ = h.store.Read(h.ctx, func(tx authority.Tx) error {
		p, err := tx.Member(acme, person)
		teams = p.Teams
		return err
	})
	return strings.Join(slices.Sorted(slices.Values(teams)), ",")
}

func TestTeamsFromGroupsHoldsExactlyWhatAVerifiedGroupFeeds(t *testing.T) {
	t.Parallel()
	feeds := authority.GroupTeams{"g-readers": "readers", "g-auditors": "readers", "g-writers": "writers"}
	for name, c := range map[string]struct {
		current, verified   []string
		teams, joined, left string
	}{
		"a group feeds its team":                       {nil, []string{"g-readers"}, "readers", "readers", ""},
		"two groups feeding one team give it once":     {nil, []string{"g-readers", "g-auditors"}, "readers", "readers", ""},
		"a group removed takes its team":               {[]string{"readers", "writers"}, []string{"g-writers"}, "writers", "", "readers"},
		"a team no group feeds is the directory's own": {[]string{"book-club", "readers"}, nil, "book-club", "", "readers"},
		"a group feeding nothing is ignored":           {[]string{"book-club"}, []string{"g-unmapped"}, "book-club", "", ""},
		"one of two feeding groups is enough to stay":  {[]string{"readers"}, []string{"g-auditors"}, "readers", "", ""},
	} {
		got := authority.TeamsFromGroups(c.current, feeds, c.verified)
		if strings.Join(got.Teams, ",") != c.teams || strings.Join(got.Joined, ",") != c.joined || strings.Join(got.Left, ",") != c.left {
			t.Errorf("%s: teams %v joined %v left %v", name, got.Teams, got.Joined, got.Left)
		}
	}
}

// The production profile's case: a person removed from a group loses the
// team's roles on the next check, and holds them again only once the
// provider puts them back.
func TestAPersonRemovedFromAGroupLosesTheTeamsRolesOnTheNextCheck(t *testing.T) {
	t.Parallel()
	h, p, d, sync := fed(t)
	var journal []domain.Event
	cfg := h.cfg
	cfg.Journal = func(_ context.Context, _ authority.Tx, e domain.Event) error {
		journal = append(journal, e)
		return nil
	}
	svc, err := authority.New(h.store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.svc = svc

	// Converged already: the version is recorded and nothing ends.
	held := h.must(h.through("tam", "a", "store"))
	change, err := h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "tam")
	if err != nil || change.Changed() {
		t.Fatalf("a member whose teams match their groups: %+v %v", change, err)
	}
	if err := h.check(held); err != nil {
		t.Fatalf("an unchanged membership ended a capability: %v", err)
	}
	// Applied again at the same version: nothing at all is written.
	sets := d.sets
	if _, err := h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "tam"); err != nil || d.sets != sets {
		t.Fatalf("the same answer applied twice wrote the directory again: %v (%d writes)", err, d.sets-sets)
	}

	// The provider drops tam from the group.
	p.set("tam", "idp-unmapped")
	change, err = h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "tam")
	if err != nil || change.Version != 2 || strings.Join(change.Left, ",") != "team" || len(change.Joined) != 0 {
		t.Fatalf("removed from the group: %+v %v", change, err)
	}
	if err := h.check(held); err == nil {
		t.Fatal("the capability issued through the team's role is still admitted")
	}
	if _, err := h.root("tam", "a"); err == nil || !strings.Contains(err.Error(), "holds no role") {
		t.Fatalf("a fresh ask through the team's role: %v", err)
	}
	// Another member of the group is untouched.
	if _, err := h.through("tal", "a", "store"); err != nil {
		t.Fatalf("another member of the group: %v", err)
	}
	if len(journal) == 0 || journal[len(journal)-1].Kind != authority.GroupTeamsApplied || journal[len(journal)-1].Subject != "tam" || journal[len(journal)-1].Detail["left"] != "team" {
		t.Fatalf("the change was not journaled: %+v", journal)
	}

	// Put back by the provider, they are issued through the team again, and
	// nothing issued before is revived.
	p.set("tam", "idp-readers")
	if change, err = h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "tam"); err != nil || strings.Join(change.Joined, ",") != "team" {
		t.Fatalf("put back in the group: %+v %v", change, err)
	}
	if err := h.check(h.must(h.through("tam", "a", "store"))); err != nil {
		t.Fatal(err)
	}
	if err := h.check(held); err == nil {
		t.Fatal("a capability issued before the removal was revived")
	}
}

// The per-person revocation rule, where the provider changes the team: a
// group change applied for one person ends that person's capabilities and
// nobody else's. The other member of the group, who holds the same role
// through the same team, and a person holding the role directly, each keep
// the capability they were issued before the change, through the removal
// and through the put-back, and are hopped on. A core that ended the
// organisation's capabilities on one person's group change, or every team
// member's, fails here.
func TestAGroupChangeForOnePersonEndsThatPersonsCapabilitiesAndNobodyElses(t *testing.T) {
	t.Parallel()
	h, p, _, sync := fed(t)
	h.grant("a", "user", "maya")
	others := map[string]authority.Issued{
		"tal, the other member of the group": h.must(h.through("tal", "a", "store")),
		"maya, who holds the role directly":  h.must(h.through("maya", "a", "store")),
	}
	untouched := func(change string) {
		t.Helper()
		for who, held := range others {
			if err := h.check(held); err != nil {
				t.Fatalf("%s ended the capability of %s: %v: a group change ends the capabilities of the person it changed, and nobody else's", change, who, err)
			}
			if _, err := h.hop(held, "self"); err != nil {
				t.Fatalf("%s refused the hop on the capability of %s: %v", change, who, err)
			}
		}
	}
	held := h.must(h.through("tam", "a", "store"))
	untouched("nothing")

	p.set("tam", "idp-unmapped")
	if change, err := h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "tam"); err != nil || strings.Join(change.Left, ",") != "team" {
		t.Fatalf("removed from the group: %+v %v", change, err)
	}
	if err := h.check(held); err == nil {
		t.Fatal("the capability of the person the provider removed is still admitted")
	}
	untouched("a group change that removed tam")

	p.set("tam", "idp-readers")
	if change, err := h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "tam"); err != nil || strings.Join(change.Joined, ",") != "team" {
		t.Fatalf("put back in the group: %+v %v", change, err)
	}
	untouched("a group change that put tam back")
}

// What the port never does: change anything on an unknown or unversioned
// answer, touch a team no group feeds, feed a team the directory does not
// hold, or act for a person who is no member.
func TestApplyingVerifiedGroupsFailsClosedAndLeavesTheDirectorysOwnTeamsAlone(t *testing.T) {
	t.Parallel()
	h, p, d, sync := fed(t)
	held := h.must(h.through("tam", "a", "store"))

	p.down = errors.New("the provider is unreachable")
	if _, err := h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "tam"); err == nil || !strings.Contains(err.Error(), "stay as they are") {
		t.Fatalf("an unknown answer: %v", err)
	}
	p.down = nil
	unversioned := sync
	unversioned.Source = answer{}
	if _, err := h.svc.ApplyVerifiedGroups(h.ctx, unversioned, acme, "tam"); err == nil || !strings.Contains(err.Error(), "carry no version") {
		t.Fatalf("an answer with no version: %v", err)
	}
	if d.sets != 0 || h.check(held) != nil || h.teamsOf("tam") != "team" {
		t.Fatal("an unknown or unversioned answer changed a membership or ended a capability")
	}

	// A directory team no group feeds survives every pass.
	h.store.PutTeam(acme, "book-club")
	h.store.PutPerson(domain.Person{ID: "tam", Organization: acme, Teams: []string{"book-club", "team"}})
	p.set("tam")
	change, err := h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "tam")
	if err != nil || strings.Join(change.Teams, ",") != "book-club" || h.teamsOf("tam") != "book-club" {
		t.Fatalf("leaving the group: %+v %v", change, err)
	}

	// A group that feeds a team the directory does not hold feeds nothing,
	// is named, and stops nothing else: the member still leaves the team the
	// other group took, where refusing the whole pass would have kept them
	// in it for as long as the stale mapping stood.
	dangling := sync
	dangling.Teams = func(string) authority.GroupTeams {
		return authority.GroupTeams{"idp-readers": "team", "idp-unmapped": "no-such-team"}
	}
	talHeld := h.must(h.through("tal", "a", "store"))
	p.set("tal", "idp-unmapped")
	change, err = h.svc.ApplyVerifiedGroups(h.ctx, dangling, acme, "tal")
	if err != nil {
		t.Fatalf("one dangling mapping blocked the whole pass: %v", err)
	}
	if len(change.Dangling) != 1 || !strings.Contains(change.Dangling[0], "no-such-team") || strings.Join(change.Left, ",") != "team" || h.teamsOf("tal") != "" {
		t.Fatalf("with a dangling mapping beside a removal: %+v, teams %q", change, h.teamsOf("tal"))
	}
	if h.check(talHeld) == nil {
		t.Fatal("the member removed from the group keeps the team's capability because another mapping dangles")
	}

	_, err = h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "zoe")
	code(t, err, domain.NotFound)
}

// The membership and the revocation are one transaction. Whatever fails in
// it (the directory, the journal, the commit), the person is in the teams
// they were in and holds what they held, and the next pass still sees the
// difference and does both: there is no state in which the membership moved
// and a capability issued under the old one is still admitted, which is what
// a write to the directory followed by a separate epoch bump left behind
// when the process died between the two.
func TestAGroupChangeMovesTheMembershipAndEndsTheCapabilitiesTogetherOrNotAtAll(t *testing.T) {
	t.Parallel()
	for name, breakIt := range map[string]func(d *directory, journal *error){
		"the directory refuses the write": func(d *directory, _ *error) { d.fail = errors.New("directory unavailable") },
		"the journal refuses the event":   func(_ *directory, journal *error) { *journal = errors.New("journal unavailable") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, p, d, sync := fed(t)
			var journalFails error
			cfg := h.cfg
			cfg.Journal = func(_ context.Context, _ authority.Tx, e domain.Event) error {
				if e.Kind == authority.GroupTeamsApplied {
					return journalFails
				}
				return nil
			}
			svc, err := authority.New(h.store, cfg)
			if err != nil {
				t.Fatal(err)
			}
			h.svc = svc
			held := h.must(h.through("tam", "a", "store"))
			p.set("tam")

			breakIt(d, &journalFails)
			if _, err := h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "tam"); err == nil {
				t.Fatal("the change was reported made")
			}
			if got := h.teamsOf("tam"); got != "team" {
				t.Fatalf("the transaction failed and the member is in %q: the membership moved without the revocation", got)
			}
			if err := h.check(held); err != nil {
				t.Fatalf("nothing changed, yet the capability is refused: %v", err)
			}
			if v, _ := d.Applied(h.ctx, nil, acme, "tam"); v.Version != 0 {
				t.Fatalf("the directory records version %d of a change that did not happen", v.Version)
			}

			d.fail, journalFails = nil, nil
			change, err := h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "tam")
			if err != nil || strings.Join(change.Left, ",") != "team" {
				t.Fatalf("the next pass: %+v %v", change, err)
			}
			if h.teamsOf("tam") != "" || h.check(held) == nil {
				t.Fatal("the next pass did not do both: the member left the team and the capability is still admitted, or the reverse")
			}
		})
	}
}

// An answer of the provider that arrives late does not undo a newer one: it
// is refused by its version, so a team a newer answer took is not given
// back. Applied in either order, and raced, the newest answer is what stands.
func TestAnOlderAnswerOfTheProviderNeverUndoesANewerOne(t *testing.T) {
	t.Parallel()
	h, _, _, wiring := fed(t)
	in := answer(authority.VerifiedGroups{Groups: []string{"idp-readers"}, Version: 2})
	out := answer(authority.VerifiedGroups{Version: 3})
	apply := func(a answer) error {
		g := wiring
		g.Source = a
		_, err := h.svc.ApplyVerifiedGroups(h.ctx, g, acme, "tam")
		return err
	}
	if err := apply(out); err != nil {
		t.Fatal(err)
	}
	held := h.teamsOf("tam")
	err := apply(in)
	if !errors.Is(err, authority.ErrStaleGroups) {
		t.Fatalf("an older answer applied after a newer one: %v", err)
	}
	code(t, err, domain.Precondition)
	if got := h.teamsOf("tam"); got != held || got != "" {
		t.Fatalf("an older answer put the member back in %q", got)
	}
	if _, err := h.root("tam", "a"); err == nil {
		t.Fatal("the role the newer answer took is issued again")
	}

	// Raced, many times, from the team held again: whichever pass the store
	// runs first, the newest answer stands.
	for round := range 50 {
		base := uint64(10 + 10*round)
		joined := answer(authority.VerifiedGroups{Groups: []string{"idp-readers"}, Version: base})
		older := answer(authority.VerifiedGroups{Groups: []string{"idp-readers"}, Version: base + 1})
		newest := answer(authority.VerifiedGroups{Version: base + 2})
		if err := apply(joined); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for _, a := range []answer{older, newest} {
			wg.Go(func() { _ = apply(a) })
		}
		wg.Wait()
		if got := h.teamsOf("tam"); got != "" {
			t.Fatalf("round %d: after a race between an older and the newest answer the member is in %q", round, got)
		}
	}
}

// One version names one answer. The same answer at the version applied is a
// no-op; another answer at that version is refused and changes nothing, where
// it used to be applied and put a removed member back.
func TestAnAnswerAtTheVersionAppliedThatSaysSomethingElseIsRefused(t *testing.T) {
	t.Parallel()
	h, _, d, wiring := fed(t)
	apply := func(a answer) (authority.GroupChange, error) {
		g := wiring
		g.Source = a
		return h.svc.ApplyVerifiedGroups(h.ctx, g, acme, "tam")
	}
	out := answer(authority.VerifiedGroups{Version: 5})
	in := answer(authority.VerifiedGroups{Groups: []string{"idp-readers"}, Version: 5})
	if _, err := apply(out); err != nil {
		t.Fatal(err)
	}
	sets := d.sets
	if _, err := apply(out); err != nil || d.sets != sets {
		t.Fatalf("the same answer at the version applied: %v, written %d times more", err, d.sets-sets)
	}
	_, err := apply(in)
	if !errors.Is(err, authority.ErrConflictingGroups) {
		t.Fatalf("another answer at the version applied: %v", err)
	}
	code(t, err, domain.Precondition)
	if got := h.teamsOf("tam"); got != "" {
		t.Fatalf("an answer at the version applied put the member back in %q", got)
	}
	if _, err := h.root("tam", "a"); err == nil {
		t.Fatal("the role the applied answer took is issued again")
	}
	// The order of the groups is not the answer's content.
	both := answer(authority.VerifiedGroups{Groups: []string{"idp-readers", "idp-unmapped"}, Version: 6})
	swapped := answer(authority.VerifiedGroups{Groups: []string{"idp-unmapped", "idp-readers"}, Version: 6})
	if _, err := apply(both); err != nil {
		t.Fatal(err)
	}
	if _, err := apply(swapped); err != nil {
		t.Fatalf("the same groups in another order at the version applied: %v", err)
	}
}

// A provider whose counter started again answers with versions below the
// ones applied, so every later removal would be refused as stale for ever.
// The host is told by a re-baseline: an administrator's act, journaled, that
// moves the organization to the provider's new run. From then on answers
// under the new baseline apply from their first version, and one under the
// old baseline, however high its version, changes nothing.
func TestAProviderResetIsARebaselineAnAdministratorMakesAndTheJournalRecords(t *testing.T) {
	t.Parallel()
	h, _, d, wiring := fed(t)
	var journaled []domain.Event
	h.cfg.Journal = func(_ context.Context, _ authority.Tx, e domain.Event) error {
		journaled = append(journaled, e)
		return nil
	}
	svc, err := authority.New(h.store, h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.svc = svc
	apply := func(v authority.VerifiedGroups) error {
		g := wiring
		g.Source = answer(v)
		_, err := h.svc.ApplyVerifiedGroups(h.ctx, g, acme, "tam")
		return err
	}
	if err := apply(authority.VerifiedGroups{Groups: []string{"idp-readers"}, Version: 40}); err != nil {
		t.Fatal(err)
	}
	// The provider was rebuilt: its counter is at 1 again, and it removes tam.
	removal := authority.VerifiedGroups{Version: 1}
	if err := apply(removal); !errors.Is(err, authority.ErrStaleGroups) {
		t.Fatalf("an answer of a reset counter, before the host was told: %v", err)
	}
	removal.Baseline = 1
	if err := apply(removal); !errors.Is(err, authority.ErrOtherBaseline) {
		t.Fatalf("an answer under a baseline the host was not told of: %v", err)
	}
	if h.teamsOf("tam") != "team" {
		t.Fatal("an answer under an unknown baseline changed a membership")
	}

	// Only an administrator of the organization re-baselines it, forward,
	// stating why; a host that keeps no journal is refused.
	for name, refusal := range map[string]error{
		"a member who administers nothing":     h.svc.RebaselineGroups(h.ctx, h.person("maya"), wiring, acme, 1, "the directory was rebuilt"),
		"another organization's administrator": h.svc.RebaselineGroups(h.ctx, h.person("zoe"), wiring, acme, 1, "the directory was rebuilt"),
		"no reason":                            h.svc.RebaselineGroups(h.ctx, h.person("alex"), wiring, acme, 1, ""),
		"a baseline that does not move":        h.svc.RebaselineGroups(h.ctx, h.person("alex"), wiring, acme, 0, "the directory was rebuilt"),
		"an operator who names nobody":         h.svc.RebaselineGroupsAsHost(h.ctx, "", wiring, acme, 1, "the directory was rebuilt"),
	} {
		if refusal == nil {
			t.Fatalf("%s re-baselined the organization", name)
		}
	}
	unjournaled := h.cfg
	unjournaled.Journal = nil
	silent, err := authority.New(h.store, unjournaled)
	if err != nil {
		t.Fatal(err)
	}
	if err := silent.RebaselineGroups(h.ctx, h.person("alex"), wiring, acme, 1, "the directory was rebuilt"); err == nil {
		t.Fatal("a host that journals nothing re-baselined an organization")
	}
	if len(journaled) != 0 && slices.ContainsFunc(journaled, func(e domain.Event) bool { return e.Kind == authority.GroupsRebaselined }) {
		t.Fatal("a refused re-baseline was journaled")
	}
	if b, _ := d.Baseline(h.ctx, nil, acme); b != 0 {
		t.Fatalf("a refused re-baseline moved the baseline to %d", b)
	}

	if err := h.svc.RebaselineGroups(h.ctx, h.person("alex"), wiring, acme, 1, "the directory was rebuilt"); err != nil {
		t.Fatal(err)
	}
	var recorded *domain.Event
	for n := range journaled {
		if journaled[n].Kind == authority.GroupsRebaselined {
			recorded = &journaled[n]
		}
	}
	if recorded == nil || recorded.Organization != acme || recorded.Detail["from"] != "0" || recorded.Detail["to"] != "1" || recorded.Detail["by"] != "alex" || recorded.Detail["reason"] != "the directory was rebuilt" {
		t.Fatalf("the re-baseline as journaled: %+v", recorded)
	}
	// It moved no membership by itself.
	if h.teamsOf("tam") != "team" {
		t.Fatal("the re-baseline moved a membership")
	}
	// The reset counter's answers apply now, from their first version.
	if err := apply(removal); err != nil {
		t.Fatalf("the first answer under the new baseline: %v", err)
	}
	if h.teamsOf("tam") != "" {
		t.Fatal("the removal the reset provider made was not applied")
	}
	// An answer from before the reset, however high its version, is void.
	late := authority.VerifiedGroups{Groups: []string{"idp-readers"}, Version: 99}
	if err := apply(late); !errors.Is(err, authority.ErrOtherBaseline) {
		t.Fatalf("an answer of the old baseline after the re-baseline: %v", err)
	}
	if h.teamsOf("tam") != "" {
		t.Fatal("an answer of the old baseline put the member back")
	}
}

// A dangling mapping hides no removal. A member record still names a team
// the directory no longer holds, which a group feeds; the provider takes the
// person out of the group. The pass names the mapping as dangling and still
// takes the team from the member and ends what they were issued, where
// leaving the mapping out of the decision made the team nobody's to remove
// and the person kept it.
func TestADanglingMappingHidesNoRemoval(t *testing.T) {
	t.Parallel()
	h, p, _, sync := fed(t)
	held := h.must(h.through("tam", "a", "store"))
	// The directory loses the team; the member record and the role's grant
	// to it are left behind, as a host that deletes a team half-way leaves them.
	h.store.DeleteTeam(acme, "team")
	if h.teamsOf("tam") != "team" {
		t.Fatal("the member record lost the team with the directory: the case would prove nothing")
	}
	p.set("tam")
	change, err := h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "tam")
	if err != nil {
		t.Fatalf("the provider's removal beside a dangling mapping: %v", err)
	}
	if len(change.Dangling) != 1 || strings.Join(change.Left, ",") != "team" {
		t.Fatalf("the pass names dangling %v and left %v, want the mapping named and the team left", change.Dangling, change.Left)
	}
	if got := h.teamsOf("tam"); got != "" {
		t.Fatalf("the person the provider removed keeps %q", got)
	}
	if h.check(held) == nil {
		t.Fatal("what the removed person was issued through the team is still admitted")
	}
	// A dangling group seats nobody: put back by the provider, they are not
	// in a team the directory does not hold.
	p.set("tam", "idp-readers")
	if change, err := h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "tam"); err != nil || len(change.Joined) != 0 || h.teamsOf("tam") != "" {
		t.Fatalf("a group feeding a team the directory does not hold seated someone: %+v %v", change, err)
	}
}
