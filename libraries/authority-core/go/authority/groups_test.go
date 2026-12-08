package authority_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// provider is an identity provider's verified groups, and directory the
// harness's store written as a host's directory is.
type provider struct {
	groups map[string][]string // person → groups
	down   error
}

func (p *provider) VerifiedGroups(_ context.Context, _, person string) ([]string, error) {
	return slices.Clone(p.groups[person]), p.down
}

type directory struct {
	h    *harness
	fail error
	sets int
}

func (d *directory) SetTeams(_ context.Context, organization, person string, teams []string) error {
	if d.fail != nil {
		return d.fail
	}
	d.sets++
	d.h.store.PutPerson(domain.Person{ID: person, Organization: organization, Teams: teams})
	return nil
}

// fed is the fixture with the team holding user on a fed by the provider's
// group "idp-readers", which tam and tal belong to.
func fed(t *testing.T) (*harness, *provider, *directory, authority.GroupSync) {
	t.Helper()
	h := newHarness(t)
	h.grantTeam("a", "user", "team")
	p := &provider{groups: map[string][]string{"tam": {"idp-readers", "idp-unmapped"}, "tal": {"idp-readers"}}}
	d := &directory{h: h}
	return h, p, d, authority.GroupSync{Source: p, Directory: d, Teams: func(org string) authority.GroupTeams {
		if org != acme {
			return nil
		}
		return authority.GroupTeams{"idp-readers": "team"}
	}}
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

	// Converged already: nothing is written and nothing ends.
	held := h.must(h.through("tam", "a", "store"))
	change, err := h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "tam")
	if err != nil || change.Changed() || d.sets != 0 {
		t.Fatalf("a member whose teams match their groups: %+v %v (%d writes)", change, err, d.sets)
	}
	if err := h.check(held); err != nil {
		t.Fatalf("an unchanged membership ended a capability: %v", err)
	}

	// The provider drops tam from the group.
	p.groups["tam"] = []string{"idp-unmapped"}
	change, err = h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "tam")
	if err != nil || !change.Recorded || strings.Join(change.Left, ",") != "team" || len(change.Joined) != 0 {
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
	p.groups["tam"] = []string{"idp-readers"}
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

// What the port never does: change anything on an unknown answer, touch a
// team no group feeds, feed a team the directory does not hold, or act for a
// person who is no member.
func TestApplyingVerifiedGroupsFailsClosedAndLeavesTheDirectorysOwnTeamsAlone(t *testing.T) {
	t.Parallel()
	h, p, d, sync := fed(t)
	held := h.must(h.through("tam", "a", "store"))

	p.down = errors.New("the provider is unreachable")
	if _, err := h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "tam"); err == nil || !strings.Contains(err.Error(), "stay as they are") {
		t.Fatalf("an unknown answer: %v", err)
	}
	if d.sets != 0 || h.check(held) != nil {
		t.Fatal("an unknown answer changed a membership or ended a capability")
	}
	p.down = nil

	// A directory team no group feeds survives every pass.
	h.store.PutTeam(acme, "book-club")
	h.store.PutPerson(domain.Person{ID: "tam", Organization: acme, Teams: []string{"book-club", "team"}})
	p.groups["tam"] = nil
	change, err := h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "tam")
	if err != nil || strings.Join(change.Teams, ",") != "book-club" {
		t.Fatalf("leaving the group: %+v %v", change, err)
	}

	missing := sync
	missing.Teams = func(string) authority.GroupTeams { return authority.GroupTeams{"idp-readers": "no-such-team"} }
	_, err = h.svc.ApplyVerifiedGroups(h.ctx, missing, acme, "tal")
	code(t, err, domain.NotFound)
	refused(t, err, `feeds team "no-such-team"`)

	_, err = h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "zoe")
	code(t, err, domain.NotFound)

	// A directory that refuses the write leaves everything as it was.
	d.fail = errors.New("directory unavailable")
	p.groups["tal"] = nil
	before := h.must(h.through("tal", "a", "store"))
	if change, err := h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "tal"); err == nil || change.Recorded {
		t.Fatalf("a directory that refused: %+v %v", change, err)
	}
	if err := h.check(before); err != nil {
		t.Fatalf("a refused directory write ended a capability: %v", err)
	}
}

// The membership and the revocation move together: when the authority
// cannot be told, the directory is put back, so the next pass does both.
func TestAMembershipTheAuthorityCouldNotBeToldOfIsPutBack(t *testing.T) {
	t.Parallel()
	h, p, d, sync := fed(t)
	fail := errors.New("journal unavailable")
	cfg := h.cfg
	cfg.Journal = func(_ context.Context, _ authority.Tx, e domain.Event) error {
		if e.Kind == authority.GroupTeamsApplied {
			return fail
		}
		return nil
	}
	svc, err := authority.New(h.store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.svc = svc
	held := h.must(h.through("tam", "a", "store"))
	p.groups["tam"] = nil
	change, err := h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "tam")
	if !errors.Is(err, fail) || change.Recorded || d.sets != 2 {
		t.Fatalf("an unjournaled change: %+v %v (%d directory writes)", change, err, d.sets)
	}
	if err := h.check(held); err != nil {
		t.Fatalf("nothing changed, yet the capability is refused: %v", err)
	}
	fail = nil
	if change, err = h.svc.ApplyVerifiedGroups(h.ctx, sync, acme, "tam"); err != nil || strings.Join(change.Left, ",") != "team" {
		t.Fatalf("the next pass: %+v %v", change, err)
	}
	if err := h.check(held); err == nil {
		t.Fatal("the capability outlived the team")
	}
}
