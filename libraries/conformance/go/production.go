package conformance

import (
	"context"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// The production profile (Production, profiles.go) is what a host that
// serves real people must add to the interfaces every host serves. Its cases
// are in this file alone, behind one entry point (SuiteProduction), and share
// no fixture with Run, RunAccess or RunSolutionPrincipalTarget.

const (
	productionModule = "conformance-production"
	productionKind   = "conformance.production"
	// Two more pages of the suite's, for what is removed before a restart:
	// one whose role is revoked, one that is uninstalled.
	productionRevoked     = "conformance-production-revoked"
	productionUninstalled = "conformance-production-uninstalled"
	// Three modules of the suite's for what is delivered and withdrawn
	// around a restart: one withdrawn before it, one whose later generation
	// drops a service (productionProbe), one withdrawn after it.
	productionWithdrawn = "conformance-production-withdrawn"
	productionNarrowed  = "conformance-production-narrowed"
	productionLate      = "conformance-production-late"
	productionProbe     = "probe"
)

// ProductionCase is the fixture of the production host profile. The three
// things it proves happen behind the interfaces, not through them: a key
// service rotates, a process restarts, an identity provider changes a group.
// So each is a hook the host's harness implements against the real thing (its
// key service, its process, its provider's test tenant); the suite makes the
// change through the hook and holds the host to the result over the wire. A
// hook left nil fails its case by name: an unproven line is not a pass.
//
// Host carries the fields of Fixture the suite delivers and signs in with:
// Organization, AdminToken, ViewerToken (a member holding no role the suite
// did not grant), HostCoordinate, HostDomain, SignManifest, SignAuthority,
// DeliveryCredential, PagePayload and InstallModule. The suite delivers one
// module page of its own (conformance-production) and grants on it.
type ProductionCase struct {
	// Connect answers a connection to the host as it serves now. It is asked
	// again after Restart: a restarted host is another process.
	Connect     func(t *testing.T) grpc.ClientConnInterface
	Descriptors []byte
	Host        Fixture

	Keys    *KeyRotationCase
	Restart *RestartCase
	Groups  *GroupTeamsCase
}

// KeyRotationCase drives the host's Work Context signing keys through one
// rotation, as its key service does.
type KeyRotationCase struct {
	// PublishNext creates the next key version and publishes it through
	// Keys, signing nothing with it; it answers the key's id.
	PublishNext func(ctx context.Context) (keyID string, err error)
	// Promote makes the published next key the one that signs. With no next
	// key published it must fail: a key signs only after it was published.
	Promote func(ctx context.Context) error
	// Withdraw stops publishing a previous key at once.
	Withdraw func(ctx context.Context, keyID string) error
}

// RestartCase restarts the host over its durable state.
type RestartCase struct {
	// Uninstall uninstalls an installation by the host's own path, as an
	// operator does: the installation interface has no call for it.
	Uninstall func(ctx context.Context, installationID string) error
	// Seeded is a role the host's own start gave: SeededToken signs in a
	// person its seed (a fixture, a bootstrap file, a migration that grants)
	// grants SeededRole on the installation of SeededTarget at
	// Host.Organization, a target of the host's, not the suite's. The suite
	// revokes it and restarts: a host that seeds itself again at every start
	// grants it back.
	SeededToken, SeededTarget, SeededRole string
	// WorkloadCredential is the workload credential of one service of a
	// module the suite delivered, as the host's launcher issues it: the
	// suite's productionNarrowed module runs a second service, "probe".
	WorkloadCredential func(module, service string) string
	// SecondProcess starts a second process of the host over the same
	// durable state while the first one serves, and answers why it did not
	// start. A host that lets it start has two processes deciding from one
	// store, each blind to what the other revoked.
	SecondProcess func(t *testing.T) error
	// Restart stops the host's process and starts it again over the same
	// store, key service and replay store, with nothing else carried over.
	// The suite then asks Connect for the new process's connection.
	Restart func(t *testing.T)
	// SingleUse mints a single-use capability (replay policy "single-use")
	// for the person ViewerToken signs in, addressed to audience, with the
	// host's own signing key: the interfaces issue none, a host's approval
	// grants are, and the host's replay store is what refuses the second
	// presentation.
	SingleUse func(ctx context.Context, audience string) (token string, err error)
}

// GroupTeamsCase is a team fed by an identity-provider group. MemberToken and
// OtherMemberToken sign in two people the provider holds in Group, which
// feeds Team, a team of Host.Organization; neither holds a role on the
// suite's page otherwise.
type GroupTeamsCase struct {
	Group, Team                   string
	MemberToken, OtherMemberToken string
	// RemoveFromGroup and AddToGroup are the provider changing the group,
	// delivered to the host as the provider delivers it (a provisioning
	// event, or the next verified assertion): on return the host has
	// learned of it.
	RemoveFromGroup func(ctx context.Context, personID, group string) error
	AddToGroup      func(ctx context.Context, personID, group string) error
}

// RunProduction proves a host meets the production profile: its cases,
// each a named subtest on the one host Connect answers. The
// cases run in order and not in parallel: a rotation and a restart are the
// whole host's.
func RunProduction(t *testing.T, f ProductionCase) {
	t.Helper()
	enter(t, SuiteProduction)
	if f.Connect == nil || len(f.Descriptors) == 0 {
		t.Fatal("required production fixture missing: Connect and the published descriptors")
	}
	for name, value := range map[string]string{"Organization": f.Host.Organization, "AdminToken": f.Host.AdminToken, "ViewerToken": f.Host.ViewerToken} {
		if value == "" {
			t.Fatalf("required production fixture missing: Host.%s", name)
		}
	}
	p := &production{f: f, ctx: context.Background()}
	p.connect(t)
	p.c.deliverPageWithMethods(t, p.ctx, f.Host, productionModule, 1, []string{productionKind},
		[]any{map[string]any{"method": "/conformance.Production/Read", "requires": []any{scopeAsk(productionKind, []string{"read"}, nil)}}}, f.Host.ViewerToken, "read")
	// Every case runs or fails. One that skips itself would leave a claim of
	// the profile standing on fewer cases than it names, and a passing run
	// does not print which ran: a skip is a failure here, by the case's name.
	var skipped []string
	ran := func(each func(*testing.T)) func(*testing.T) { return noting(&skipped, each) }
	defer func() {
		for _, name := range skipped {
			t.Errorf("the case %q was skipped: a case of the production profile runs or fails", name)
		}
	}()
	t.Run("a key rotation overlaps: the next key is published before it signs, the previous one verifies while published, a withdrawn one verifies nothing", ran(p.rotation))
	t.Run("a restart keeps installations, the roles granted on them and the single-use capabilities already spent", ran(p.restart))
	t.Run("a restart brings back nothing that was removed: a revoked role stays revoked and an uninstalled installation stays uninstalled", ran(p.restartRemoved))
	t.Run("a restart keeps what was delivered and withdrawn: a withdrawal stays terminal, a service a generation dropped stays refused, and a withdrawal is admitted after it", ran(p.restartDeliveries))
	t.Run("a session ended before a restart stays ended after it", ran(p.restartEndedSession))
	t.Run("a suspension placed before a restart stands after it, and one lifted before it stays lifted", ran(p.restartSuspension))
	t.Run("a delegation revoked before a restart stays revoked after it, and another stands", ran(p.restartDelegation))
	t.Run("a second process over the host's durable state is refused while the first serves", ran(p.secondProcess))
	t.Run("a person removed from an identity-provider group loses the team's roles on the next check", ran(p.groups))
	t.Run("a team holds what the identity provider last said across a restart", ran(p.restartGroups))
}

// noting is each as a subtest that adds its name to skipped when it skips
// itself.
func noting(skipped *[]string, each func(*testing.T)) func(*testing.T) {
	return func(t *testing.T) {
		defer func() {
			if t.Skipped() {
				*skipped = append(*skipped, t.Name())
			}
		}()
		each(t)
	}
}

type production struct {
	f   ProductionCase
	ctx context.Context
	c   *client
}

// connect takes the host's connection as it serves now.
func (p *production) connect(t *testing.T) {
	t.Helper()
	c, err := newClient(p.f.Connect(t), p.f.Descriptors)
	if err != nil {
		t.Fatalf("conformance: %v", err)
	}
	p.c = c
}

func (p *production) signIn(t *testing.T, token string) protoreflect.Message {
	t.Helper()
	return p.c.must(t, p.ctx, sessionService, "SignIn", map[string]any{"fixture_token": token})
}

// issue asks for the person's capability at the suite's page.
func (p *production) issue(t *testing.T, token string) (protoreflect.Message, error) {
	t.Helper()
	return p.c.call(as(p.ctx, p.signIn(t, token)), "host.authority.v1.AuthorityService", "Issue",
		map[string]any{"person": map[string]any{}, "audience": productionModule, "scopes": []any{scopeAsk(productionKind, []string{"read"}, nil)}})
}

func (p *production) mustIssue(t *testing.T, token string) protoreflect.Message {
	t.Helper()
	out, err := p.issue(t, token)
	if err != nil {
		t.Fatalf("Issue at %s for %s: %v", productionModule, token, err)
	}
	return out
}

// issueAt asks for the person's capability at one of the suite's pages.
func (p *production) issueAt(t *testing.T, token, module string) (protoreflect.Message, error) {
	t.Helper()
	return p.c.call(as(p.ctx, p.signIn(t, token)), authorityService, "Issue", map[string]any{"person": map[string]any{}, "audience": module})
}

// restarted restarts the host and takes the new process's connection. Every
// session opened before it is the last process's: the cases sign in again.
func (p *production) restarted(t *testing.T) {
	t.Helper()
	r := p.f.Restart
	if r == nil || r.Restart == nil {
		t.Fatal("required production fixture missing: Restart (Restart); a host that is not restarted over its store proves nothing of what it keeps")
	}
	r.Restart(t)
	p.connect(t)
}

// installed is the organisation's installation of target as its
// administrator lists it: its id and its status.
func (p *production) installed(t *testing.T, target string) (id, status string) {
	t.Helper()
	admin := p.signIn(t, p.f.Host.AdminToken)
	for _, inst := range listMsgs(p.c.must(t, as(p.ctx, admin), "host.installation.v1.InstallationService", "List", map[string]any{"organization_id": p.f.Host.Organization}), "installations") {
		if str(inst, "target") == target {
			return str(inst, "id"), enumName(inst, "status")
		}
	}
	return "", ""
}

func (p *production) check(token string) error {
	_, err := p.c.call(p.ctx, "host.authority.v1.AuthorityService", "Check", map[string]any{"token": token, "audience": productionModule})
	return err
}

// published is the ids of the Work Context keys Keys publishes now.
func (p *production) published(t *testing.T) []string {
	t.Helper()
	var ids []string
	for _, key := range listMsgs(p.c.must(t, p.ctx, "host.authority.v1.AuthorityService", "Keys", nil), "keys") {
		if purpose := str(key, "purpose"); purpose != "" && purpose != "work-context" {
			t.Fatalf("Keys lists key %s of purpose %q among the Work Context keys", str(key, "key_id"), purpose)
		}
		ids = append(ids, str(key, "key_id"))
	}
	return ids
}

func signedBy(capability protoreflect.Message) string {
	return str(msg(capability, "context"), "key_id")
}

// rotation is one rotation of the host's signing key, seen from a verifier
// that reads Keys:
//   - the key that signs is always one Keys already published: before the
//     rotation, and after the promotion the key that signs was in the Keys
//     answer read before it signed anything;
//   - a key the host never published is never promoted;
//   - published as next, a key signs nothing;
//   - promoted away, a key stays published and what it signed is admitted by
//     Check, beside what the new key signs;
//   - withdrawn, a key is published no more and what it signed is refused,
//     Unauthenticated, by the host's next Check; the current key's is
//     untouched. (A verifier that caches Keys refuses it once it reads them
//     again: the case holds the host, not a consumer's cache.)
func (p *production) rotation(t *testing.T) {
	k := p.f.Keys
	if k == nil || k.PublishNext == nil || k.Promote == nil || k.Withdraw == nil {
		t.Fatal("required production fixture missing: Keys (PublishNext, Promote, Withdraw); a host that cannot rotate its signing key does not meet the profile")
	}
	viewer := p.f.Host.ViewerToken
	before := p.mustIssue(t, viewer)
	first := signedBy(before)
	if !slices.Contains(p.published(t), first) {
		t.Fatalf("the capability is signed by %q, which Keys does not publish", first)
	}
	if err := k.Promote(p.ctx); err == nil {
		t.Fatal("the host promoted a signing key with none published as next: a key must be published before it signs")
	}
	if got := signedBy(p.mustIssue(t, viewer)); got != first {
		t.Fatalf("a refused promotion changed the signing key from %q to %q", first, got)
	}

	next, err := k.PublishNext(p.ctx)
	if err != nil {
		t.Fatalf("PublishNext: %v", err)
	}
	if next == "" || next == first {
		t.Fatalf("PublishNext answered key id %q while %q signs", next, first)
	}
	readBeforeUse := p.published(t)
	if !slices.Contains(readBeforeUse, next) || !slices.Contains(readBeforeUse, first) {
		t.Fatalf("with %q published as next and %q signing, Keys publishes %v", next, first, readBeforeUse)
	}
	if got := signedBy(p.mustIssue(t, viewer)); got != first {
		t.Fatalf("a key published as next signed a capability (%q)", got)
	}

	if err := k.Promote(p.ctx); err != nil {
		t.Fatalf("Promote: %v", err)
	}
	after := p.mustIssue(t, viewer)
	if got := signedBy(after); got != next {
		t.Fatalf("after the promotion the capability is signed by %q, want %q", got, next)
	}
	if !slices.Contains(readBeforeUse, signedBy(after)) {
		t.Fatalf("the key that signs now (%q) was not in the Keys answer read before it signed", signedBy(after))
	}
	if now := p.published(t); !slices.Contains(now, first) || !slices.Contains(now, next) {
		t.Fatalf("during the overlap Keys publishes %v, want the previous key %q and the current %q", now, first, next)
	}
	if err := p.check(str(before, "token")); err != nil {
		t.Fatalf("a capability signed by the previous key, still published, is refused: %v", err)
	}
	if err := p.check(str(after, "token")); err != nil {
		t.Fatalf("a capability signed by the current key is refused: %v", err)
	}

	if err := k.Withdraw(p.ctx, first); err != nil {
		t.Fatalf("Withdraw(%s): %v", first, err)
	}
	if now := p.published(t); slices.Contains(now, first) {
		t.Fatalf("the withdrawn key %q is still published: %v", first, now)
	}
	refused(t, p.check(str(before, "token")), codes.Unauthenticated, "verification key")
	if err := p.check(str(after, "token")); err != nil {
		t.Fatalf("withdrawing the previous key refused a capability the current key signed: %v", err)
	}
}

// installationsOf is the organisation's installations as its administrator
// lists them, each as id, target, status, principal and revision.
func (p *production) installationsOf(t *testing.T) map[string]string {
	t.Helper()
	admin := p.signIn(t, p.f.Host.AdminToken)
	out := map[string]string{}
	for _, inst := range listMsgs(p.c.must(t, as(p.ctx, admin), "host.installation.v1.InstallationService", "List", map[string]any{"organization_id": p.f.Host.Organization}), "installations") {
		out[str(inst, "id")] = str(inst, "target") + " " + enumName(inst, "status") + " " + installationPrincipal(inst)
	}
	return out
}

// restart is the host's process ending and starting again over its durable
// state, with nothing redelivered and nothing granted again:
//   - every installation the organisation held is still listed, by the same
//     id, in the same state, as the same principal;
//   - a role granted before the restart still issues after it;
//   - a capability issued before the restart is still admitted (the signing
//     key is the key service's, not the process's);
//   - a single-use capability spent before the restart is refused after it.
func (p *production) restart(t *testing.T) {
	r := p.f.Restart
	if r == nil || r.Restart == nil || r.SingleUse == nil {
		t.Fatal("required production fixture missing: Restart (Restart, SingleUse); a host that is not restarted over its store proves nothing of what it keeps")
	}
	viewer := p.f.Host.ViewerToken
	held := p.mustIssue(t, viewer)
	installed := p.installationsOf(t)
	if len(installed) == 0 {
		t.Fatalf("%s holds no installation before the restart", p.f.Host.Organization)
	}
	spent, err := r.SingleUse(p.ctx, productionModule)
	if err != nil {
		t.Fatalf("SingleUse: %v", err)
	}
	if err := p.check(spent); err != nil {
		t.Fatalf("a single-use capability, presented once: %v", err)
	}
	refused(t, p.check(spent), codes.Unauthenticated, "already consumed")

	r.Restart(t)
	p.connect(t)

	after := p.installationsOf(t)
	for id, was := range installed {
		if after[id] != was {
			t.Errorf("installation %s was %q before the restart and is %q after it", id, was, after[id])
		}
	}
	if len(after) != len(installed) {
		t.Errorf("%d installations before the restart, %d after it", len(installed), len(after))
	}
	if _, err := p.issue(t, viewer); err != nil {
		t.Errorf("the role granted before the restart issues nothing after it: %v", err)
	}
	if err := p.check(str(held, "token")); err != nil {
		t.Errorf("a capability issued before the restart is refused after it: %v", err)
	}
	if err := p.check(spent); err == nil {
		t.Fatal("a single-use capability spent before the restart was admitted after it")
	}
	refused(t, p.check(spent), codes.Unauthenticated, "already consumed")
}

// groups is a team fed by an identity-provider group, holding the user role
// of the suite's page:
//   - a member of the group is issued through the team's role;
//   - removed from the group by the provider, what they were issued is
//     refused by the next Check, naming the revocation, and a fresh ask holds
//     no role;
//   - another member of the group is untouched, by the removal and by the
//     put-back: the capability they were issued before either still checks
//     (a group change ends the capabilities of the person it changed, and
//     nobody else's);
//   - put back by the provider, they are issued again, and nothing issued
//     before the removal is revived.
func (p *production) groups(t *testing.T) {
	g := p.f.Groups
	if g == nil || g.RemoveFromGroup == nil || g.AddToGroup == nil || g.Group == "" || g.Team == "" || g.MemberToken == "" || g.OtherMemberToken == "" {
		t.Fatal("required production fixture missing: Groups (Group, Team, MemberToken, OtherMemberToken, RemoveFromGroup, AddToGroup)")
	}
	admin := p.signIn(t, p.f.Host.AdminToken)
	var page string
	for _, inst := range listMsgs(p.c.must(t, as(p.ctx, admin), "host.installation.v1.InstallationService", "List", map[string]any{"organization_id": p.f.Host.Organization}), "installations") {
		if str(inst, "target") == productionModule && enumName(inst, "status") == "STATUS_ACTIVE" {
			page = str(inst, "id")
		}
	}
	if page == "" {
		t.Fatalf("%s is not installed active at %s", productionModule, p.f.Host.Organization)
	}
	if _, err := p.issue(t, g.MemberToken); err == nil {
		t.Fatalf("the member holds a role on %s before the team is granted one: the case would prove nothing of the team", productionModule)
	}
	p.c.must(t, as(p.ctx, admin), "host.installation.v1.InstallationService", "GrantRole", map[string]any{
		"organization_id": p.f.Host.Organization, "installation_id": page, "role": "user", "team_id": g.Team})

	held := p.mustIssue(t, g.MemberToken)
	other := p.mustIssue(t, g.OtherMemberToken)
	for name, capability := range map[string]protoreflect.Message{"the member's": held, "the other member's": other} {
		if err := p.check(str(capability, "token")); err != nil {
			t.Fatalf("%s capability through the team's role is refused while they are in the group: %v", name, err)
		}
	}
	member := str(p.signIn(t, g.MemberToken), "person_id")

	if err := g.RemoveFromGroup(p.ctx, member, g.Group); err != nil {
		t.Fatalf("RemoveFromGroup: %v", err)
	}
	refused(t, p.check(str(held, "token")), codes.PermissionDenied, "revoked")
	_, err := p.issue(t, g.MemberToken)
	refused(t, err, codes.PermissionDenied, p.c.noRole())
	if err := p.check(str(other, "token")); err != nil {
		t.Fatalf("another member of the group lost theirs: %v", err)
	}
	if _, err := p.issue(t, g.OtherMemberToken); err != nil {
		t.Fatalf("another member of the group is issued nothing: %v", err)
	}

	if err := g.AddToGroup(p.ctx, member, g.Group); err != nil {
		t.Fatalf("AddToGroup: %v", err)
	}
	again := p.mustIssue(t, g.MemberToken)
	if err := p.check(str(again, "token")); err != nil {
		t.Fatalf("the capability issued once the provider put them back is refused: %v", err)
	}
	if err := p.check(str(other, "token")); err != nil {
		t.Fatalf("putting one member back in the group ended a capability another member already held: %v", err)
	}
	refused(t, p.check(str(held, "token")), codes.PermissionDenied, "revoked")
}

// restartRemoved is what an administrator and an operator removed before a
// restart, and a host that seeds itself at every start (from a fixture, a
// bootstrap file, a migration that grants) would put back:
//   - a role revoked from a person issues nothing after the restart, the
//     suite's own grant and one the host's seed made (RestartCase.Seeded*);
//   - an installation uninstalled is still listed as uninstalled, and
//     issues nothing;
//   - what nobody removed still issues.
func (p *production) restartRemoved(t *testing.T) {
	r := p.f.Restart
	if r == nil || r.Uninstall == nil || r.SeededToken == "" || r.SeededTarget == "" || r.SeededRole == "" {
		t.Fatal("required production fixture missing: Restart (Uninstall, SeededToken, SeededTarget, SeededRole); a host whose uninstall and whose own seed are not held across a restart proves nothing of what it brings back")
	}
	if _, err := p.issueAt(t, r.SeededToken, r.SeededTarget); err != nil {
		t.Fatalf("the person the host's seed grants %s on %s holds nothing there: %v", r.SeededRole, r.SeededTarget, err)
	}
	viewer := p.f.Host.ViewerToken
	for _, page := range []string{productionRevoked, productionUninstalled} {
		kind := strings.ReplaceAll(page, "conformance-", "conformance.")
		p.c.deliverPageWithMethods(t, p.ctx, p.f.Host, page, 1, []string{kind},
			[]any{map[string]any{"method": "/conformance.Production/Read", "requires": []any{scopeAsk(kind, []string{"read"}, nil)}}}, viewer, "read")
		if _, err := p.issueAt(t, viewer, page); err != nil {
			t.Fatalf("the viewer holds nothing at %s before anything was removed: %v", page, err)
		}
	}
	admin := p.signIn(t, p.f.Host.AdminToken)
	revoked, _ := p.installed(t, productionRevoked)
	p.c.must(t, as(p.ctx, admin), "host.installation.v1.InstallationService", "RevokeRole", map[string]any{
		"organization_id": p.f.Host.Organization, "installation_id": revoked, "role": "user", "person_id": str(p.signIn(t, viewer), "person_id")})
	seeded, _ := p.installed(t, r.SeededTarget)
	p.c.must(t, as(p.ctx, admin), "host.installation.v1.InstallationService", "RevokeRole", map[string]any{
		"organization_id": p.f.Host.Organization, "installation_id": seeded, "role": r.SeededRole, "person_id": str(p.signIn(t, r.SeededToken), "person_id")})
	uninstalled, _ := p.installed(t, productionUninstalled)
	if err := r.Uninstall(p.ctx, uninstalled); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	_, status := p.installed(t, productionUninstalled)
	if status == "STATUS_ACTIVE" {
		t.Fatalf("the uninstalled installation is listed %s", status)
	}
	removed := func(when string) {
		t.Helper()
		_, err := p.issueAt(t, viewer, productionRevoked)
		if code := grpcCode(err); code != codes.PermissionDenied {
			t.Fatalf("%s the viewer, whose role was revoked, is answered %v at %s", when, err, productionRevoked)
		}
		if _, err := p.issueAt(t, r.SeededToken, r.SeededTarget); grpcCode(err) != codes.PermissionDenied {
			t.Fatalf("%s the person whose seeded role was revoked is answered %v at %s", when, err, r.SeededTarget)
		}
		if _, err := p.issueAt(t, viewer, productionUninstalled); err == nil {
			t.Fatalf("%s the viewer is issued at the uninstalled %s", when, productionUninstalled)
		}
		if _, now := p.installed(t, productionUninstalled); now != status {
			t.Fatalf("%s the uninstalled installation is listed %s, and was %s", when, now, status)
		}
		if _, now := p.installed(t, productionRevoked); now != "STATUS_ACTIVE" {
			t.Fatalf("%s the installation whose role was revoked is listed %s", when, now)
		}
		if _, err := p.issue(t, viewer); err != nil {
			t.Fatalf("%s the role nobody revoked issues nothing: %v", when, err)
		}
	}
	removed("before the restart")
	p.restarted(t)
	removed("after the restart")
}

// restartEndedSession is a sign-out held across a restart: a capability
// issued to a session is refused from the moment the session ends, and the
// process that starts next, which holds none of the last one's sessions,
// refuses it too. A host that keeps its ended sessions in memory admits it
// again until it expires.
func (p *production) restartEndedSession(t *testing.T) {
	session := p.signIn(t, p.f.Host.ViewerToken)
	held, err := p.c.call(as(p.ctx, session), authorityService, "Issue", map[string]any{"person": map[string]any{}, "audience": productionModule})
	if err != nil {
		t.Fatalf("Issue to the session: %v", err)
	}
	open := p.mustIssue(t, p.f.Host.ViewerToken)
	if err := p.check(str(held, "token")); err != nil {
		t.Fatalf("a capability of an open session: %v", err)
	}
	p.c.must(t, as(p.ctx, session), sessionService, "End", map[string]any{})
	if code := grpcCode(p.check(str(held, "token"))); code != codes.Unauthenticated {
		t.Fatalf("a capability of an ended session is answered %s before the restart", code)
	}
	p.restarted(t)
	if err := p.check(str(held, "token")); grpcCode(err) != codes.Unauthenticated {
		t.Fatalf("a capability issued to a session ended before the restart is answered %v after it", err)
	}
	if err := p.check(str(open, "token")); err != nil {
		t.Fatalf("a capability of a session nobody ended is refused after the restart: %v", err)
	}
}

// restartSuspension is the kill switches held across a restart:
//   - a person suspended before it is refused after it, at Check of what
//     they held and at Issue, by a suspension's own reason;
//   - a person suspended and resumed before it is not stopped after it;
//   - the standing suspension is lifted after it, and its subject is served.
func (p *production) restartSuspension(t *testing.T) {
	g := p.f.Groups
	if g == nil || g.OtherMemberToken == "" {
		t.Fatal("required production fixture missing: Groups.OtherMemberToken, the second person the suspension case stops and starts")
	}
	viewer := p.f.Host.ViewerToken
	held := p.mustIssue(t, viewer)
	subject := func(token string) map[string]any {
		return map[string]any{"kind": "SUSPENSION_SUBJECT_KIND_PERSON", "id": str(p.signIn(t, token), "person_id")}
	}
	stopped, lifted := subject(viewer), subject(g.OtherMemberToken)
	admin := func() context.Context { return as(p.ctx, p.signIn(t, p.f.Host.AdminToken)) }
	// However the case ends, the viewer is served again: the cases after it
	// sign them in.
	t.Cleanup(func() {
		_, _ = p.c.call(admin(), authorityService, "Resume", map[string]any{"subject": stopped, "reason": "conformance: lifted"})
	})
	p.c.must(t, admin(), authorityService, "Suspend", map[string]any{"subject": lifted, "reason": suspensionWhy})
	p.c.must(t, admin(), authorityService, "Resume", map[string]any{"subject": lifted, "reason": "conformance: lifted"})
	p.c.must(t, admin(), authorityService, "Suspend", map[string]any{"subject": stopped, "reason": suspensionWhy})
	suspendedRefusal(t, "before the restart, Check of what the suspended person held", p.check(str(held, "token")))

	p.restarted(t)

	suspendedRefusal(t, "after the restart, Check of what the suspended person held", p.check(str(held, "token")))
	if _, err := p.c.call(p.ctx, sessionService, "SignIn", map[string]any{"fixture_token": viewer}); err == nil {
		t.Fatal("a person suspended before the restart signs in after it")
	}
	if _, err := p.c.call(p.ctx, sessionService, "SignIn", map[string]any{"fixture_token": g.OtherMemberToken}); err != nil {
		t.Fatalf("a person whose suspension was lifted before the restart is stopped after it: %v", err)
	}
	p.c.must(t, admin(), authorityService, "Resume", map[string]any{"subject": stopped, "reason": "conformance: lifted"})
	if _, err := p.issue(t, viewer); err != nil {
		t.Fatalf("a suspension placed before the restart and lifted after it still stops its subject: %v", err)
	}
}

// restartDelegation is one delegation's revocation held across a restart:
// of two delegations a person made, the one revoked before the restart is
// read as not standing after it, by its grantor, and the other as standing.
func (p *production) restartDelegation(t *testing.T) {
	viewer := p.f.Host.ViewerToken
	grantor := func() context.Context { return as(p.ctx, p.signIn(t, viewer)) }
	delegate := func(purpose string) string {
		t.Helper()
		d := p.c.must(t, grantor(), authorityService, "Delegate", map[string]any{"module": productionModule, "purpose": purpose,
			"scopes": []any{scopeAsk(productionKind, []string{"read"}, nil)}})
		return str(d, "delegation_id")
	}
	standing := func(id string) bool {
		t.Helper()
		return bool_(p.c.must(t, grantor(), authorityService, "GetDelegation", map[string]any{"delegation_id": id}), "active")
	}
	revoked, kept := delegate("conformance: stopped before the restart"), delegate("conformance: kept across the restart")
	t.Cleanup(func() {
		_, _ = p.c.call(grantor(), authorityService, "RevokeDelegation", map[string]any{"delegation_id": kept})
	})
	p.c.must(t, grantor(), authorityService, "RevokeDelegation", map[string]any{"delegation_id": revoked})
	if standing(revoked) || !standing(kept) {
		t.Fatalf("before the restart the revoked delegation stands: %t; the other: %t", standing(revoked), standing(kept))
	}
	p.restarted(t)
	if standing(revoked) {
		t.Fatal("a delegation revoked before the restart stands after it")
	}
	if !standing(kept) {
		t.Fatal("revoking one delegation before the restart ended another after it")
	}
}

// secondProcess is the host's one writer: a second process started over the
// same durable state while the first serves does not start, and the first
// goes on serving. Two processes deciding from one store split: one revokes
// and the other, which never heard, goes on issuing.
func (p *production) secondProcess(t *testing.T) {
	r := p.f.Restart
	if r == nil || r.SecondProcess == nil {
		t.Fatal("required production fixture missing: Restart.SecondProcess; a host that never tried to start twice over its store proves nothing of who writes it")
	}
	err := r.SecondProcess(t)
	if err == nil {
		t.Fatal("a second process started over the durable state of a host that is serving")
	}
	t.Logf("refusal: %v", err)
	held := p.mustIssue(t, p.f.Host.ViewerToken)
	if err := p.check(str(held, "token")); err != nil {
		t.Fatalf("the refused second process disturbed the first: %v", err)
	}
}

// restartGroups is a team fed by an identity-provider group, across a
// restart: a person the provider removed before it is in the team after it
// neither by the host's memory nor by whatever the host seeds itself from,
// another member is untouched, and the provider puts the person back after
// it as it does at any time.
func (p *production) restartGroups(t *testing.T) {
	g := p.f.Groups
	if g == nil || g.RemoveFromGroup == nil || g.AddToGroup == nil {
		t.Fatal("required production fixture missing: Groups (RemoveFromGroup, AddToGroup)")
	}
	held := p.mustIssue(t, g.MemberToken)
	member := str(p.signIn(t, g.MemberToken), "person_id")
	if err := g.RemoveFromGroup(p.ctx, member, g.Group); err != nil {
		t.Fatalf("RemoveFromGroup: %v", err)
	}
	out := func(when string) {
		t.Helper()
		if err := p.check(str(held, "token")); grpcCode(err) != codes.PermissionDenied {
			t.Fatalf("%s what the removed member held is answered %v", when, err)
		}
		_, err := p.issue(t, g.MemberToken)
		refused(t, err, codes.PermissionDenied, p.c.noRole())
		if _, err := p.issue(t, g.OtherMemberToken); err != nil {
			t.Fatalf("%s another member of the group is issued nothing: %v", when, err)
		}
	}
	out("before the restart")
	p.restarted(t)
	out("after the restart")
	if err := g.AddToGroup(p.ctx, member, g.Group); err != nil {
		t.Fatalf("AddToGroup after the restart: %v", err)
	}
	if _, err := p.issue(t, g.MemberToken); err != nil {
		t.Fatalf("put back by the provider after the restart, the member is issued nothing: %v", err)
	}
	if err := p.check(str(held, "token")); err == nil {
		t.Fatal("a capability issued before the removal was revived")
	}
}

// manifest delivers one generation of one of the suite's modules as the CLI
// does: core's manifest, signed by the fixture's release key and carried by
// the module's delivery credential. services are the workloads it lists;
// removed delivers a withdrawal, which lists none.
func (p *production) manifest(alias string, generation uint64, removed bool, services ...string) error {
	f := p.f.Host
	m := &solutionhost.ModuleManifest{
		Schema: solutionhost.SchemaModuleManifestV1, Binding: alias, Alias: alias, Kind: solutionhost.Kind("module"), Generation: generation, Removed: removed,
		Host:    solutionhost.HostTarget{Coordinate: f.HostCoordinate, Domain: f.HostDomain},
		Release: solutionhost.Release{Publisher: "conformance", Name: alias, Version: "0.1.0"},
	}
	if !removed {
		for _, service := range services {
			m.Workloads = append(m.Workloads, solutionhost.Workload{Service: service, Container: "app"})
		}
		m.Authority = &solutionhost.Authority{Principal: alias, ResourceKinds: []string{strings.ReplaceAll(alias, "conformance-", "conformance.")}}
	}
	carrier, err := solutionhost.SignedPayload(m)
	if err != nil {
		return err
	}
	envelope, err := f.SignManifest(carrier)
	if err != nil {
		return err
	}
	_, err = p.c.call(p.ctx, "host.composition.v1.CompositionService", "ApplyManifest", map[string]any{
		"carrier": map[string]any{"document": carrier, "envelope": envelope}, "credential": f.DeliveryCredential(alias)})
	return err
}

// restartDeliveries is what the host admitted of its modules, held across a
// restart. A host that keeps its admissions in memory decides the first
// delivery after a restart as if nothing had been delivered, which is more
// permissive than before it:
//   - a binding withdrawn before the restart is withdrawn after it: a later
//     generation is refused, as a withdrawal is terminal, and its
//     installation is not active;
//   - a service a later generation dropped is no workload of the module
//     after the restart either: its credential is refused, PermissionDenied,
//     and the service the generation kept is not;
//   - an earlier generation than the one applied is refused after it, as
//     before it: a deploy rolled back to an older release is refused, never
//     applied over a newer one;
//   - a withdrawal that arrives first after the restart is admitted, and
//     the module it withdraws is no longer installed.
func (p *production) restartDeliveries(t *testing.T) {
	r := p.f.Restart
	if r == nil || r.WorkloadCredential == nil || p.f.Host.SignManifest == nil || p.f.Host.DeliveryCredential == nil {
		t.Fatal("required production fixture missing: Restart.WorkloadCredential, Host.SignManifest and Host.DeliveryCredential; a host that is not delivered to around a restart proves nothing of what it keeps of a delivery")
	}
	workload := func(module, service string) codes.Code {
		_, err := p.c.call(p.ctx, "host.installation.v1.InstallationService", "Current", map[string]any{"actor_credential": r.WorkloadCredential(module, service)})
		return grpcCode(err)
	}
	must := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	must("deliver "+productionWithdrawn, p.manifest(productionWithdrawn, 1, false, productionWithdrawn))
	must("withdraw "+productionWithdrawn, p.manifest(productionWithdrawn, 2, true))
	revived := grpcCode(p.manifest(productionWithdrawn, 3, false, productionWithdrawn))
	if revived == codes.OK {
		t.Fatalf("a generation after a withdrawal is admitted before the restart: the case would prove nothing of it")
	}
	must("deliver "+productionNarrowed, p.manifest(productionNarrowed, 1, false, productionNarrowed, productionProbe))
	if code := workload(productionNarrowed, productionProbe); code == codes.PermissionDenied {
		t.Fatalf("the probe service generation 1 lists is refused %s: the case would prove nothing of dropping it", code)
	}
	must("deliver generation 2 of "+productionNarrowed, p.manifest(productionNarrowed, 2, false, productionNarrowed))
	if code := workload(productionNarrowed, productionProbe); code != codes.PermissionDenied {
		t.Fatalf("the service generation 2 dropped is answered %s before the restart", code)
	}
	kept := workload(productionNarrowed, productionNarrowed)
	rolledBack := grpcCode(p.manifest(productionNarrowed, 1, false, productionNarrowed, productionProbe))
	if rolledBack == codes.OK {
		t.Fatal("an earlier generation than the one applied is admitted before the restart")
	}
	must("deliver "+productionLate, p.manifest(productionLate, 1, false, productionLate))

	p.restarted(t)

	if code := grpcCode(p.manifest(productionWithdrawn, 3, false, productionWithdrawn)); code != revived {
		t.Errorf("a generation after a withdrawal was answered %s before the restart and %s after it: a withdrawal is terminal", revived, code)
	}
	if _, status := p.installed(t, productionWithdrawn); status == "STATUS_ACTIVE" {
		t.Errorf("the module withdrawn before the restart is installed %s after it", status)
	}
	if code := workload(productionNarrowed, productionProbe); code != codes.PermissionDenied {
		t.Errorf("the service a generation dropped before the restart is answered %s after it", code)
	}
	if code := workload(productionNarrowed, productionNarrowed); code != kept || code == codes.PermissionDenied {
		t.Errorf("the service the generation kept was answered %s before the restart and %s after it", kept, code)
	}
	if code := grpcCode(p.manifest(productionNarrowed, 1, false, productionNarrowed, productionProbe)); code != rolledBack {
		t.Errorf("an earlier generation than the one applied was answered %s before the restart and %s after it", rolledBack, code)
	}
	if code := workload(productionNarrowed, productionProbe); code != codes.PermissionDenied {
		t.Errorf("after a refused roll-back the dropped service is answered %s", code)
	}
	if err := p.manifest(productionLate, 2, true); err != nil {
		t.Errorf("the withdrawal of %s, arriving first after the restart: %v", productionLate, err)
	}
	if _, status := p.installed(t, productionLate); status == "STATUS_ACTIVE" {
		t.Errorf("the module withdrawn after the restart is installed %s", status)
	}
	if code := grpcCode(p.manifest(productionLate, 3, false, productionLate)); code == codes.OK {
		t.Error("a generation after the withdrawal admitted after the restart is admitted")
	}
}

func grpcCode(err error) codes.Code { return status.Code(err) }
