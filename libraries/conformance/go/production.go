package conformance

import (
	"context"
	"slices"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// ProductionProfile names the profile these cases belong to: what a host
// that serves real people must add to the interfaces every host serves. A
// profile registry lists it beside the others by registering RunProduction
// under this name; the cases are in this file alone and share no fixture
// with Run, RunAccess or RunSolutionPrincipalTarget.
const ProductionProfile = "production"

// ProductionCases are the names of the profile's cases, in the order
// RunProduction runs them, each a subtest of that name.
var ProductionCases = []string{productionRotation, productionRestart, productionGroups}

const (
	productionRotation = "a key rotation overlaps: the next key is published before it signs, the previous one verifies while published, a withdrawn one verifies nothing"
	productionRestart  = "a restart keeps installations, the roles granted on them and the single-use capabilities already spent"
	productionGroups   = "a person removed from an identity-provider group loses the team's roles on the next check"

	productionModule = "conformance-production"
	productionKind   = "conformance.production"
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

// RunProduction proves a host meets the production profile: the three
// ProductionCases, each a named subtest on the one host Connect answers. The
// cases run in order and not in parallel: a rotation and a restart are the
// whole host's.
func RunProduction(t *testing.T, f ProductionCase) {
	t.Helper()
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
	t.Run(productionRotation, p.rotation)
	t.Run(productionRestart, p.restart)
	t.Run(productionGroups, p.groups)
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
//     Unauthenticated, from the next Check; the current key's is untouched.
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
//   - another member of the group is untouched;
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
	refused(t, p.check(str(held, "token")), codes.PermissionDenied, "revoked")
}
