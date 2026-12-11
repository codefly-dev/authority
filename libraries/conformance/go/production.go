package conformance

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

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
	// Two more pages of the suite's for a host served by replicas: one whose
	// role is revoked through one process, one uninstalled through it.
	productionReplicaRevoked     = "conformance-production-replica-revoked"
	productionReplicaUninstalled = "conformance-production-replica-uninstalled"
	// And one delivered through the first process after the second started,
	// then withdrawn through it.
	productionReplicaLate = "conformance-production-replica-late"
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
	// Delegation and replica cases also ask for the module's own service.
	// DeliveryCredential authenticates the separate publisher.
	WorkloadCredential func(module, service string) string
	// SecondProcess starts a second process of the host over the same
	// durable state while the first one serves, and answers why it did not
	// start. A host that lets it start has two processes deciding from one
	// store, each blind to what the other revoked.
	//
	// Exactly one of SecondProcess and Replica is set: a host is served by
	// one process, which refuses a second, or by replicas over a store they
	// share (docs/production-profile.md, "Durable state"), which do not.
	SecondProcess func(t *testing.T) error
	// Replica is for a host served by replicas. It starts a second process
	// of the host over the same durable state (the same store, key service
	// and replay store, and nothing else of the first's) while the first
	// serves, and answers a connection to it. The suite then makes each
	// change through one process and holds the other to it on its next
	// call. It is asked for after the case delivered its first pages: on
	// return the second process serves them. One page is delivered after it
	// returned, through the first process: the second serves that too.
	//
	// It is asked a second time, after StopFirst: it then starts one more
	// process over the same durable state, beside the second, and answers a
	// connection to that one (never the second's again). The suite reads
	// there what was changed through the second with the first gone, so a
	// second process that answered from a copy of the store, writing the
	// store nothing, is found out by a process that was not there.
	Replica func(t *testing.T) grpc.ClientConnInterface
	// StopFirst stops the first process, the one Connect answered, and
	// leaves the second serving: required with Replica. The case ends with
	// it, to hold that the second is a process of its own which decides
	// from the store when the first is gone, and then asks Connect again,
	// which answers a process that serves (the second is one).
	//
	// What a stop is: the first serves nothing more and has given up its
	// hold on the durable state. A killed process is one way; a start that
	// runs inside the fixture's own process and closes its listener and its
	// hold on the store is another, and the suite does not tell them apart.
	// The suite reads the stop off the connection Connect answered first: a call on it (AuthorityService.Keys) must answer
	// Unavailable within ReplicaStopWithin of StopFirst returning, which is
	// what a connection to a process that is gone answers. So StopFirst
	// leaves that connection open (closed by the fixture, it answers
	// Canceled, which shows nothing of the process) and must not repoint
	// it at the second process. A SignIn on it must answer Unavailable too:
	// a process that is gone answers no call. The suite then grants and
	// revokes a role and makes and revokes a delegation through the second,
	// so the second must take writes with the first gone, and asks Replica
	// once more for a process to read them from the store.
	StopFirst func(t *testing.T)
	// ReplicaKeysWithin is the bound a host served by replicas declares on
	// its signing keys: how long after the key service published, promoted
	// or withdrew a key through one process another process may still not
	// have learned of it. Everything else a replica answers from what the
	// other wrote on its next call; keys are read from a key service, which
	// a process may cache, so the host states for how long, as it states a
	// freshness. Required with Replica, more than zero (a host that reads
	// its keys on every call declares the smallest wait it holds to) and at
	// most ReplicaKeysCeiling, whatever the host: a withdrawn key that a
	// process went on honouring for longer than that was not withdrawn.
	ReplicaKeysWithin time.Duration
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

// ReplicaStopWithin is how long after RestartCase.StopFirst returned the
// first process's connection may still answer something other than
// Unavailable: a process may take a moment to go. It is a wait of the suite,
// not a bound a host declares.
const ReplicaStopWithin = 5 * time.Second

// ReplicaKeysCeiling is the longest any host may declare for
// RestartCase.ReplicaKeysWithin: sixty seconds, the ceiling a declared
// freshness is held to by default (authority.DefaultMaxFreshness).
const ReplicaKeysCeiling = 60 * time.Second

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
	// The page serves one method that declares no freshness and one that
	// declares productionFreshness, and binds to itself: the binding a
	// delegation to the page issues through, and the page hops on.
	p.c.deliverPageBinding(t, p.ctx, f.Host, productionModule, 1, []string{productionKind},
		[]any{map[string]any{"method": "/conformance.Production/Read", "requires": []any{scopeAsk(productionKind, []string{"read"}, nil)}},
			map[string]any{"method": productionFresh, "requires": []any{scopeAsk(productionKind, []string{"read"}, nil)}, "freshness_seconds": uint32(productionFreshness)}},
		[]solutionhost.AuthorityBinding{{ID: productionSelf, Audience: productionModule, Operations: map[string][]string{"invoke": {productionKind + ":read"}}}},
		f.Host.ViewerToken, "read")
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
	t.Run(caseDelegationRotation, ran(p.rotationDelegation))
	t.Run(caseSingleUseNeverReused, ran(p.singleUseNeverReused))
	t.Run("a restart keeps installations, the roles granted on them and the single-use capabilities already spent", ran(p.restart))
	t.Run("a restart brings back nothing that was removed: a revoked role stays revoked and an uninstalled installation stays uninstalled", ran(p.restartRemoved))
	t.Run("a restart keeps what was delivered and withdrawn: a withdrawal stays terminal, a service a generation dropped stays refused, and a withdrawal is admitted after it", ran(p.restartDeliveries))
	t.Run("a session ended before a restart stays ended after it", ran(p.restartEndedSession))
	t.Run("a suspension placed before a restart stands after it, and one lifted before it stays lifted", ran(p.restartSuspension))
	t.Run("a delegation revoked before a restart stays revoked after it, and another stands", ran(p.restartDelegation))
	t.Run(caseDelegationRestart, ran(p.restartDelegationCapabilities))
	t.Run("a second process over the host's durable state is refused while the first serves, or is a replica that decides from what the first wrote", ran(p.secondProcess))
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

// secondProcess is who decides from the host's durable state, in one of the
// two designs the profile admits. Two processes each deciding from its own
// memory split: one revokes and the other, which never heard, goes on
// issuing.
//
// A host one process serves (Restart.SecondProcess) refuses a second: started
// over the same durable state while the first serves, it does not start, and
// the first goes on serving.
//
// A host served by replicas (Restart.Replica) lets it start, and is held to
// the other half: neither process answers from memory what was changed
// through the other (replicas).
func (p *production) secondProcess(t *testing.T) {
	r := p.f.Restart
	if r == nil || (r.SecondProcess == nil) == (r.Replica == nil) {
		t.Fatal("required production fixture missing: exactly one of Restart.SecondProcess (a host one process serves) and Restart.Replica (a host served by replicas); a host that never tried to start twice over its store proves nothing of who decides from it")
	}
	if r.Replica != nil {
		if r.ReplicaKeysWithin <= 0 {
			t.Fatal("required production fixture missing: Restart.ReplicaKeysWithin, the bound a host served by replicas declares on how long a process may not have learned of a key another published, promoted or withdrew")
		}
		if r.ReplicaKeysWithin > ReplicaKeysCeiling {
			t.Fatalf("Restart.ReplicaKeysWithin is %s, over the %s any host may declare: a key withdrawn through one process is refused by every other within that, whatever the host", r.ReplicaKeysWithin, ReplicaKeysCeiling)
		}
		if r.StopFirst == nil {
			t.Fatal("required production fixture missing: Restart.StopFirst, which stops the first process and leaves the replica serving: without it nothing shows the replica is a process of its own")
		}
		p.replicas(t)
		return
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

// replicas is two processes of the host over one durable state, each asked
// over the wire. What is changed through one is answered by the other on its
// next call, with no wait:
//   - each admits what the other issued;
//   - a role revoked through the first is refused by the second, at Check of
//     what was held and at Issue; granted and revoked through the second, by
//     the first;
//   - a person suspended through the first is refused by the second by a
//     suspension's own reason and signs in at neither; lifted through the
//     second, they are served by the first;
//   - of two delegations made through the first, the one revoked through it
//     stands at neither, and the other, revoked through the second, no longer
//     stands at the first;
//   - a single-use capability spent at either is refused as spent at the
//     other;
//   - an installation uninstalled through the first issues nothing at the
//     second, and is listed there as it is at the first;
//   - the two list the organisation's installations alike, each at the same
//     revision, which never goes backwards from one reading to the next;
//   - a page delivered through the first after the second started is served
//     by the second as by the first: the second issues at it and admits what
//     the first issued there. An addition is decided from the store as a
//     removal is; a replica that composed its modules when it started and
//     never looked again fails here;
//   - that page withdrawn through the first is refused by the second, at
//     Check of what was held there and at Issue;
//   - a session ended through one process ends what it was issued at the
//     other, Unauthenticated, in both directions;
//   - a key published as next, promoted, and a previous one withdrawn,
//     through the host's key service, are the second process's within the
//     bound the host declares (Restart.ReplicaKeysWithin), and no later:
//     the one thing here that is not "on the next call", because a process
//     may cache what its key service says;
//   - the first process is then stopped for real: its connection answers
//     Unavailable. The second goes on serving what stands and refusing what
//     was revoked, and goes on deciding from the store: a role granted and
//     then revoked through it, with the first gone, is refused on its next
//     call;
//   - what the second changed with the first gone is in the store: one more
//     process, started over it then, reads a delegation made through the
//     second as standing and one revoked through it as revoked, admits
//     what the second issued on a role granted through it, issues on that
//     role itself, and refuses the capability whose role was revoked;
//   - a delegation and the listing are read twice under one session by one
//     request, around the change, at each process: an answer kept by
//     session and request is as stale as one kept by what it is about.
func (p *production) replicas(t *testing.T) {
	r := p.f.Restart
	if r.Uninstall == nil || r.SingleUse == nil || r.WorkloadCredential == nil {
		t.Fatal("required production fixture missing: Restart (Uninstall, SingleUse, WorkloadCredential), which the replica case makes through one process and reads at the other")
	}
	k := p.f.Keys
	if k == nil || k.PublishNext == nil || k.Promote == nil || k.Withdraw == nil {
		t.Fatal("required production fixture missing: Keys (PublishNext, Promote, Withdraw), which the replica case rotates through the key service and reads at the second process")
	}
	viewer := p.f.Host.ViewerToken
	for _, page := range []string{productionReplicaRevoked, productionReplicaUninstalled} {
		kind := strings.ReplaceAll(page, "conformance-", "conformance.")
		p.c.deliverPageWithMethods(t, p.ctx, p.f.Host, page, 1, []string{kind},
			[]any{map[string]any{"method": "/conformance.Production/Read", "requires": []any{scopeAsk(kind, []string{"read"}, nil)}}}, viewer, "read")
	}
	// Obtain the running service's credential before either replica checks
	// it. The release carrier's credential authenticates delivery only.
	actorCredential := r.WorkloadCredential(productionModule, productionModule)
	first := p.c
	second, err := newClient(r.Replica(t), p.f.Descriptors)
	if err != nil {
		t.Fatalf("conformance: %v", err)
	}
	type process struct {
		name string
		c    *client
	}
	a, b := process{"the first process", first}, process{"the second process", second}
	signIn := func(at process, token string) context.Context {
		t.Helper()
		return as(p.ctx, at.c.must(t, p.ctx, sessionService, "SignIn", map[string]any{"fixture_token": token}))
	}
	issue := func(at process, token, module string) (string, error) {
		t.Helper()
		out, err := at.c.call(signIn(at, token), authorityService, "Issue", map[string]any{"person": map[string]any{}, "audience": module})
		if err != nil {
			return "", err
		}
		return str(out, "token"), nil
	}
	mustIssue := func(at process, token, module string) string {
		t.Helper()
		out, err := issue(at, token, module)
		if err != nil {
			t.Fatalf("Issue at %s for %s, asked of %s: %v", module, token, at.name, err)
		}
		return out
	}
	check := func(at process, token, module string) error {
		_, err := at.c.call(p.ctx, authorityService, "Check", map[string]any{"token": token, "audience": module})
		return err
	}
	// issueOn asks one process for the viewer's capability under a session
	// already open: one opened before the change a step probes, or at the
	// other process. A process that decides from what it learned when a
	// session opened, or serves only the sessions it opened itself, passes
	// every ask made under a fresh session of its own and fails these.
	issueOn := func(at process, session context.Context, module string) (string, error) {
		out, err := at.c.call(session, authorityService, "Issue", map[string]any{"person": map[string]any{}, "audience": module})
		if err != nil {
			return "", err
		}
		return str(out, "token"), nil
	}
	// listed is the organisation's installations as one process lists them
	// to its administrator, by id: target, status, principal and revision.
	listed := func(at process) map[string]protoreflect.Message {
		t.Helper()
		out := map[string]protoreflect.Message{}
		for _, inst := range listMsgs(at.c.must(t, signIn(at, p.f.Host.AdminToken), "host.installation.v1.InstallationService", "List", map[string]any{"organization_id": p.f.Host.Organization}), "installations") {
			out[str(inst, "id")] = inst
		}
		return out
	}
	installed := func(at process, target string) (id, status string) {
		t.Helper()
		for id, inst := range listed(at) {
			if str(inst, "target") == target {
				return id, enumName(inst, "status")
			}
		}
		return "", ""
	}
	// agree holds the two processes to one account of the installations,
	// and each installation's revision to never going backwards.
	revisions := map[string]uint64{}
	agree := func(when string) {
		t.Helper()
		atA, atB := listed(a), listed(b)
		if len(atA) != len(atB) {
			t.Fatalf("%s the first process lists %d installations and the second %d", when, len(atA), len(atB))
		}
		for id, inst := range atA {
			other, ok := atB[id]
			if !ok {
				t.Fatalf("%s the second process does not list installation %s (%s)", when, id, str(inst, "target"))
			}
			was := str(inst, "target") + " " + enumName(inst, "status") + " " + installationPrincipal(inst)
			if is := str(other, "target") + " " + enumName(other, "status") + " " + installationPrincipal(other); is != was {
				t.Fatalf("%s installation %s is %q at the first process and %q at the second", when, id, was, is)
			}
			if u64(inst, "revision") != u64(other, "revision") {
				t.Fatalf("%s installation %s (%s) is at revision %d at the first process and %d at the second", when, id, str(inst, "target"), u64(inst, "revision"), u64(other, "revision"))
			}
			if u64(inst, "revision") < revisions[id] {
				t.Fatalf("%s the revision of installation %s (%s) went backwards, from %d to %d", when, id, str(inst, "target"), revisions[id], u64(inst, "revision"))
			}
			revisions[id] = u64(inst, "revision")
		}
	}
	role := func(through process, grant bool, installation, person string) {
		t.Helper()
		method := "RevokeRole"
		if grant {
			method = "GrantRole"
		}
		through.c.must(t, signIn(through, p.f.Host.AdminToken), "host.installation.v1.InstallationService", method, map[string]any{
			"organization_id": p.f.Host.Organization, "installation_id": installation, "role": "user", "person_id": person})
	}
	person := str(first.must(t, p.ctx, sessionService, "SignIn", map[string]any{"fixture_token": viewer}), "person_id")
	agree("when the second process starts")

	// Each admits what the other issued.
	held := mustIssue(a, viewer, productionModule)
	if err := check(b, held, productionModule); err != nil {
		t.Fatalf("the second process refuses a capability the first issued: %v", err)
	}
	if err := check(a, mustIssue(b, viewer, productionModule), productionModule); err != nil {
		t.Fatalf("the first process refuses a capability the second issued: %v", err)
	}

	// A role revoked through one is refused by the other.
	page, _ := installed(a, productionReplicaRevoked)
	atPage := mustIssue(a, viewer, productionReplicaRevoked)
	older := signIn(b, viewer)
	// Asked of the second before the first revokes: a process that answers
	// a question from its own first answer to it has one to go on giving.
	if err := check(b, atPage, productionReplicaRevoked); err != nil {
		t.Fatalf("the second process refuses a capability the first issued at %s, before its role is revoked: %v", productionReplicaRevoked, err)
	}
	role(a, false, page, person)
	if code := grpcCode(check(b, atPage, productionReplicaRevoked)); code != codes.PermissionDenied {
		t.Fatalf("a capability whose role was revoked through the first process is answered %s by the second", code)
	}
	if _, err := issue(b, viewer, productionReplicaRevoked); grpcCode(err) != codes.PermissionDenied {
		t.Fatalf("the viewer, whose role was revoked through the first process, is answered %v by the second", err)
	}
	if _, err := issueOn(b, older, productionReplicaRevoked); grpcCode(err) != codes.PermissionDenied {
		t.Fatalf("under a session opened at the second process before the role was revoked through the first, the viewer is answered %v by the second", err)
	}
	role(b, true, page, person)
	atPage = mustIssue(a, viewer, productionReplicaRevoked)
	older = signIn(a, viewer)
	role(b, false, page, person)
	if code := grpcCode(check(a, atPage, productionReplicaRevoked)); code != codes.PermissionDenied {
		t.Fatalf("a capability whose role was revoked through the second process is answered %s by the first", code)
	}
	if _, err := issue(a, viewer, productionReplicaRevoked); grpcCode(err) != codes.PermissionDenied {
		t.Fatalf("the viewer, whose role was revoked through the second process, is answered %v by the first", err)
	}
	if _, err := issueOn(a, older, productionReplicaRevoked); grpcCode(err) != codes.PermissionDenied {
		t.Fatalf("under a session opened at the first process before the role was revoked through the second, the viewer is answered %v by the first", err)
	}
	if err := check(b, held, productionModule); err != nil {
		t.Fatalf("revoking a role on one installation ended a capability held at another: %v", err)
	}
	agree("after the revocations")

	// A suspension placed through the first stops the second, and lifted
	// through the second frees the first.
	subject := map[string]any{"kind": "SUSPENSION_SUBJECT_KIND_PERSON", "id": person}
	t.Cleanup(func() {
		// Through whichever process still answers: the first is stopped
		// by the end of the case.
		for _, at := range []process{b, a} {
			if admin, err := at.c.call(p.ctx, sessionService, "SignIn", map[string]any{"fixture_token": p.f.Host.AdminToken}); err == nil {
				_, _ = at.c.call(as(p.ctx, admin), authorityService, "Resume", map[string]any{"subject": subject, "reason": "conformance: lifted"})
				return
			}
		}
	})
	first.must(t, signIn(a, p.f.Host.AdminToken), authorityService, "Suspend", map[string]any{"subject": subject, "reason": suspensionWhy})
	suspendedRefusal(t, "at the first process, Check of what a person it suspended held", check(a, held, productionModule))
	suspendedRefusal(t, "at the second process, Check of what a person suspended through the first held", check(b, held, productionModule))
	for _, at := range []process{a, b} {
		if _, err := at.c.call(p.ctx, sessionService, "SignIn", map[string]any{"fixture_token": viewer}); err == nil {
			t.Fatalf("a person suspended through the first process signs in at %s", at.name)
		}
	}
	second.must(t, signIn(b, p.f.Host.AdminToken), authorityService, "Resume", map[string]any{"subject": subject, "reason": "conformance: lifted"})
	if err := check(a, held, productionModule); err != nil {
		t.Fatalf("a suspension lifted through the second process still stops the first: %v", err)
	}
	if err := check(b, held, productionModule); err != nil {
		t.Fatalf("a suspension lifted through the second process still stops the second: %v", err)
	}

	// A delegation revoked through one stands at neither.
	delegate := func(purpose string) string {
		t.Helper()
		return str(first.must(t, signIn(a, viewer), authorityService, "Delegate", map[string]any{"module": productionModule, "purpose": purpose,
			"scopes": []any{scopeAsk(productionKind, []string{"read"}, nil)}}), "delegation_id")
	}
	standing := func(at process, id string) bool {
		t.Helper()
		return bool_(at.c.must(t, signIn(at, viewer), authorityService, "GetDelegation", map[string]any{"delegation_id": id}), "active")
	}
	revoked, kept := delegate("conformance: revoked through the first process"), delegate("conformance: revoked through the second process")
	if !standing(b, revoked) || !standing(b, kept) {
		t.Fatal("the second process does not read as standing the delegations made through the first")
	}
	// DEL-DUR-005. What a delegation issued through one process is admitted
	// by the other, and refused by both once the delegation is revoked
	// through either: reading the delegation back as revoked is not enough,
	// a process that decides Check from what it knew passes that.
	issued := func(through process, id string) string {
		t.Helper()
		out, err := through.c.call(p.ctx, authorityService, "Issue", map[string]any{"delegation": map[string]any{"delegation_id": id},
			"actor": map[string]any{"credential": actorCredential}, "audience": productionModule, "operation_binding_id": productionSelf})
		if err != nil {
			t.Fatalf("an issue from a delegation made through the first process, asked of %s: %v", through.name, err)
		}
		return str(out, "token")
	}
	fromRevoked, fromKept := issued(a, revoked), issued(b, kept)
	if err := check(b, fromRevoked, productionModule); err != nil {
		t.Fatalf("the second process refuses what a delegation issued through the first: %v", err)
	}
	if err := check(a, fromKept, productionModule); err != nil {
		t.Fatalf("the first process refuses what a delegation issued through the second: %v", err)
	}
	// The first is asked too, before either is revoked: a process that
	// answers from its own first reading of a delegation has one.
	if !standing(a, revoked) || !standing(a, kept) {
		t.Fatal("the first process does not read as standing the delegations made through it")
	}
	// Asked again below under these very sessions, by the very request: a
	// process that keeps its answers by session and request (finer than by
	// what is asked about) answers a fresh session rightly every time, and
	// this one from what it kept.
	standingUnder := func(at process, session context.Context, id string) bool {
		t.Helper()
		return bool_(at.c.must(t, session, authorityService, "GetDelegation", map[string]any{"delegation_id": id}), "active")
	}
	readerA, readerB := signIn(a, viewer), signIn(b, viewer)
	if !standingUnder(a, readerA, revoked) || !standingUnder(b, readerB, revoked) || !standingUnder(a, readerA, kept) || !standingUnder(b, readerB, kept) {
		t.Fatal("under a session each process keeps open, the delegations made through the first are not read as standing")
	}
	first.must(t, signIn(a, viewer), authorityService, "RevokeDelegation", map[string]any{"delegation_id": revoked})
	if standingUnder(a, readerA, revoked) {
		t.Fatal("a delegation revoked through the first process stands at the first, asked again under the session and by the request it was read standing with")
	}
	if standingUnder(b, readerB, revoked) {
		t.Fatal("a delegation revoked through the first process stands at the second, asked again under the session and by the request it was read standing with")
	}
	if standing(b, revoked) {
		t.Fatal("a delegation revoked through the first process stands at the second")
	}
	if standing(a, revoked) {
		t.Fatal("a delegation revoked through the first process stands at the first")
	}
	if !standing(b, kept) {
		t.Fatal("revoking one delegation through the first process ended another at the second")
	}
	for _, at := range []process{b, a} {
		if code := grpcCode(check(at, fromRevoked, productionModule)); code != codes.PermissionDenied {
			t.Fatalf("what a delegation revoked through the first process issued is answered %s by %s", code, at.name)
		}
		if err := check(at, fromKept, productionModule); err != nil {
			t.Fatalf("revoking one delegation through the first process refused what another issued, at %s: %v", at.name, err)
		}
	}
	second.must(t, signIn(b, viewer), authorityService, "RevokeDelegation", map[string]any{"delegation_id": kept})
	if standing(a, kept) {
		t.Fatal("a delegation revoked through the second process stands at the first")
	}
	for _, at := range []process{a, b} {
		if code := grpcCode(check(at, fromKept, productionModule)); code != codes.PermissionDenied {
			t.Fatalf("what a delegation revoked through the second process issued is answered %s by %s", code, at.name)
		}
	}

	// A single-use capability spent at either is spent at both.
	for _, spent := range [][2]process{{a, b}, {b, a}} {
		at, other := spent[0], spent[1]
		once, err := r.SingleUse(p.ctx, productionModule)
		if err != nil {
			t.Fatalf("SingleUse: %v", err)
		}
		if err := check(at, once, productionModule); err != nil {
			t.Fatalf("a single-use capability, presented once, at %s: %v", at.name, err)
		}
		if code := grpcCode(check(other, once, productionModule)); code != codes.Unauthenticated {
			t.Fatalf("a single-use capability spent at %s is answered %s at %s, presented again", at.name, code, other.name)
		}
		if code := grpcCode(check(at, once, productionModule)); code != codes.Unauthenticated {
			t.Fatalf("a single-use capability is answered %s at %s, where it was spent, presented again", code, at.name)
		}
	}

	// An installation uninstalled through the first issues nothing at the
	// second.
	atUninstalled, err := issue(b, viewer, productionReplicaUninstalled)
	if err != nil {
		t.Fatalf("the viewer holds nothing at %s, asked of the second process, before it is uninstalled: %v", productionReplicaUninstalled, err)
	}
	older = signIn(b, viewer)
	uninstalled, _ := installed(a, productionReplicaUninstalled)
	// The listing is asked twice under one session of each process, by one
	// request, around the uninstall: as the delegations are, and for the
	// same kind of cache.
	statusUnder := func(at process, session context.Context, id string) string {
		t.Helper()
		for _, inst := range listMsgs(at.c.must(t, session, "host.installation.v1.InstallationService", "List", map[string]any{"organization_id": p.f.Host.Organization}), "installations") {
			if str(inst, "id") == id {
				return enumName(inst, "status")
			}
		}
		return ""
	}
	listerA, listerB := signIn(a, p.f.Host.AdminToken), signIn(b, p.f.Host.AdminToken)
	for _, at := range []struct {
		process
		session context.Context
	}{{a, listerA}, {b, listerB}} {
		if got := statusUnder(at.process, at.session, uninstalled); got != "STATUS_ACTIVE" {
			t.Fatalf("before it is uninstalled, %s lists the installation of %s as %q", at.name, productionReplicaUninstalled, got)
		}
	}
	if err := r.Uninstall(p.ctx, uninstalled); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if err := check(b, atUninstalled, productionReplicaUninstalled); err == nil {
		t.Fatalf("the second process admits a capability at %s, which was uninstalled through the first", productionReplicaUninstalled)
	}
	if _, err := issueOn(b, older, productionReplicaUninstalled); err == nil {
		t.Fatalf("under a session opened before the uninstall, the second process issues at %s, which was uninstalled through the first", productionReplicaUninstalled)
	}
	if _, err := issue(b, viewer, productionReplicaUninstalled); err == nil {
		t.Fatalf("the second process issues at %s, which was uninstalled through the first", productionReplicaUninstalled)
	}
	if _, status := installed(b, productionReplicaUninstalled); status == "STATUS_ACTIVE" {
		t.Fatalf("the installation uninstalled through the first process is listed %s by the second", status)
	}
	for _, at := range []struct {
		process
		session context.Context
	}{{a, listerA}, {b, listerB}} {
		if got := statusUnder(at.process, at.session, uninstalled); got == "STATUS_ACTIVE" {
			t.Fatalf("an installation uninstalled through the first process is listed active by %s, asked again under the session and by the request it was listed active with", at.name)
		}
	}
	agree("after the uninstall")

	// A page delivered through the first process after the second started
	// is served by the second as by the first.
	lateKind := strings.ReplaceAll(productionReplicaLate, "conformance-", "conformance.")
	older = signIn(b, viewer)
	p.c.deliverPageWithMethods(t, p.ctx, p.f.Host, productionReplicaLate, 1, []string{lateKind},
		[]any{map[string]any{"method": "/conformance.Production/Read", "requires": []any{scopeAsk(lateKind, []string{"read"}, nil)}}}, viewer, "read")
	// The call that is the second process's next after the delivery: under
	// a session it opened before the page existed, so nothing but this ask
	// could have told it of the page.
	atLate, err := issueOn(b, older, productionReplicaLate)
	if err != nil {
		t.Fatalf("the second process issues nothing at a page delivered through the first after it started, asked under a session opened before the delivery: %v: a replica decides from what the store holds now, and not from what it composed when it started or when a session opened", err)
	}
	if _, err := issue(b, viewer, productionReplicaLate); err != nil {
		t.Fatalf("the second process issues nothing at a page delivered through the first after it started: %v", err)
	}
	if err := check(a, atLate, productionReplicaLate); err != nil {
		t.Fatalf("the first process refuses what the second issued at a page delivered after the second started: %v", err)
	}
	if err := check(b, mustIssue(a, viewer, productionReplicaLate), productionReplicaLate); err != nil {
		t.Fatalf("the second process refuses what the first issued at a page delivered after the second started: %v", err)
	}
	agree("after a page was delivered through the first process")

	// Withdrawn through the first, it is refused by the second.
	older = signIn(b, viewer)
	if err := p.manifest(productionReplicaLate, 2, true); err != nil {
		t.Fatalf("withdrawing %s through the first process: %v", productionReplicaLate, err)
	}
	if err := check(b, atLate, productionReplicaLate); err == nil {
		t.Fatalf("the second process admits a capability at %s, which was withdrawn through the first", productionReplicaLate)
	}
	if _, err := issue(b, viewer, productionReplicaLate); err == nil {
		t.Fatalf("the second process issues at %s, which was withdrawn through the first", productionReplicaLate)
	}
	if _, err := issueOn(b, older, productionReplicaLate); err == nil {
		t.Fatalf("under a session opened before the withdrawal, the second process issues at %s, which was withdrawn through the first", productionReplicaLate)
	}
	agree("after the withdrawal")

	// A session ended through one process ends what it was issued, at the
	// other.
	for _, ended := range [][2]process{{a, b}, {b, a}} {
		at, other := ended[0], ended[1]
		session := as(p.ctx, at.c.must(t, p.ctx, sessionService, "SignIn", map[string]any{"fixture_token": viewer}))
		out, err := at.c.call(session, authorityService, "Issue", map[string]any{"person": map[string]any{}, "audience": productionModule})
		if err != nil {
			t.Fatalf("Issue to a session opened at %s: %v", at.name, err)
		}
		if err := check(other, str(out, "token"), productionModule); err != nil {
			t.Fatalf("a capability of a session open at %s is refused at %s: %v", at.name, other.name, err)
		}
		at.c.must(t, session, sessionService, "End", map[string]any{})
		if code := grpcCode(check(other, str(out, "token"), productionModule)); code != codes.Unauthenticated {
			t.Fatalf("a capability of a session ended through %s is answered %s at %s", at.name, code, other.name)
		}
	}

	// A session is the host's, not a process's: one opened at either serves
	// at the other, and ended at either is refused at the other.
	for _, across := range [][2]process{{a, b}, {b, a}} {
		at, other := across[0], across[1]
		opened := as(p.ctx, at.c.must(t, p.ctx, sessionService, "SignIn", map[string]any{"fixture_token": viewer}))
		if _, err := issueOn(other, opened, productionModule); err != nil {
			t.Fatalf("a session opened at %s issues nothing at %s: %v: replicas serve one host's sessions, whichever of them opened one", at.name, other.name, err)
		}
		at.c.must(t, opened, sessionService, "End", map[string]any{})
		if _, err := issueOn(other, opened, productionModule); err == nil {
			t.Fatalf("a session ended at %s still issues at %s", at.name, other.name)
		}
	}

	// The signing keys, last: a withdrawn key ends what it signed, at both.
	// What the key service does through one process the other has learned
	// within the bound the host declares, and is held to from then on.
	within := func(what string, learned func() bool) {
		t.Helper()
		deadline := time.Now().Add(r.ReplicaKeysWithin)
		for !learned() {
			if time.Now().After(deadline) {
				t.Fatalf("%s within the %s the host declares (Restart.ReplicaKeysWithin)", what, r.ReplicaKeysWithin)
			}
			time.Sleep(min(r.ReplicaKeysWithin/20, 50*time.Millisecond))
		}
	}
	publishedAt := func(at process) []string {
		t.Helper()
		var ids []string
		for _, key := range listMsgs(at.c.must(t, p.ctx, authorityService, "Keys", nil), "keys") {
			ids = append(ids, str(key, "key_id"))
		}
		return ids
	}
	signedAt := func(at process) (token, key string) {
		t.Helper()
		out, err := at.c.call(signIn(at, viewer), authorityService, "Issue", map[string]any{"person": map[string]any{}, "audience": productionModule})
		if err != nil {
			t.Fatalf("Issue at %s, asked of %s: %v", productionModule, at.name, err)
		}
		return str(out, "token"), signedBy(out)
	}
	before, previous := signedAt(a)
	next, err := k.PublishNext(p.ctx)
	if err != nil {
		t.Fatalf("PublishNext: %v", err)
	}
	within("the second process does not publish the key published as next through the first", func() bool { return slices.Contains(publishedAt(b), next) })
	if err := k.Promote(p.ctx); err != nil {
		t.Fatalf("Promote: %v", err)
	}
	after, signing := signedAt(a)
	if signing != next {
		t.Fatalf("after the promotion the first process signs with %q, want %q", signing, next)
	}
	// The second published the key before it signed anything, so what the
	// first signs with it now is admitted by the second at once.
	if err := check(b, after, productionModule); err != nil {
		t.Fatalf("the second process, which published %q before it was promoted, refuses what the first signed with it: %v", next, err)
	}
	within("the second process does not sign with the key promoted through the first", func() bool { _, key := signedAt(b); return key == next })
	if err := k.Withdraw(p.ctx, previous); err != nil {
		t.Fatalf("Withdraw(%s): %v", previous, err)
	}
	for _, at := range []process{a, b} {
		within(at.name+" still publishes a withdrawn key, or admits what it signed,", func() bool {
			return !slices.Contains(publishedAt(at), previous) && grpcCode(check(at, before, productionModule)) == codes.Unauthenticated
		})
	}

	// Both go on serving what nobody removed.
	var standing2 string
	for _, at := range []process{a, b} {
		standing2 = mustIssue(at, viewer, productionModule)
		if err := check(at, standing2, productionModule); err != nil {
			t.Fatalf("after the case %s refuses what it issues on a role nobody revoked: %v", at.name, err)
		}
	}

	// The second process is a process of its own: the first is stopped, and
	// the second goes on deciding from the store, what stands and what was
	// revoked alike. A host one process serves that answered a second
	// connection to itself for a replica has nothing left to answer here.
	r.StopFirst(t)
	// Stopped, the first answers nothing: its connection is Unavailable, as
	// a connection to a process that is gone is. A host that answered a
	// second connection to its one process for a replica, and whose
	// StopFirst stops nothing, still answers here. A process may take a
	// moment to go, so the first connection is asked until it is
	// Unavailable, for at most ReplicaStopWithin.
	stopped := time.Now().Add(ReplicaStopWithin)
	for {
		_, err := a.c.call(p.ctx, authorityService, "Keys", nil)
		if grpcCode(err) == codes.Unavailable {
			break
		}
		if time.Now().After(stopped) {
			t.Fatalf("Restart.StopFirst returned and %s later the first process's connection still answers a call (%v); want Unavailable: the first process is stopped for real, or nothing shows the second is a process of its own", ReplicaStopWithin, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	// And not Keys alone: a process that is gone answers no call.
	if _, err := a.c.call(p.ctx, sessionService, "SignIn", map[string]any{"fixture_token": viewer}); grpcCode(err) != codes.Unavailable {
		t.Fatalf("Restart.StopFirst returned, the first process's connection answers Keys as Unavailable, and a SignIn on it is answered %v; want Unavailable: a process that is gone answers nothing at all", err)
	}
	if err := check(b, standing2, productionModule); err != nil {
		t.Fatalf("once the first process is stopped, the second refuses a capability that stands: %v: a replica is a process of its own, deciding from the store", err)
	}
	if _, err := issue(b, viewer, productionModule); err != nil {
		t.Fatalf("once the first process is stopped, the second issues nothing: %v", err)
	}
	if err := check(b, atPage, productionReplicaRevoked); err == nil {
		t.Fatal("once the first process is stopped, the second admits a capability whose role was revoked")
	}
	// Those three concern what was settled before the stop, which a process
	// that stopped looking when the first went away answers as well as one
	// that decides from the store. So one change is made after the stop,
	// through the second, and the second is held to it on its next call:
	// the role is granted, what it issues on it is admitted, the role is
	// revoked, and that capability and a new issue are both refused.
	role(b, true, page, person)
	alone, err := issue(b, viewer, productionReplicaRevoked)
	if err != nil {
		t.Fatalf("with the first process stopped, a role granted through the second issues nothing at the second: %v", err)
	}
	if err := check(b, alone, productionReplicaRevoked); err != nil {
		t.Fatalf("with the first process stopped, the second refuses what it issued on a role granted through it: %v", err)
	}
	older = signIn(b, viewer)
	role(b, false, page, person)
	if code := grpcCode(check(b, alone, productionReplicaRevoked)); code != codes.PermissionDenied {
		t.Fatalf("with the first process stopped, a capability whose role was revoked through the second is answered %s by the second on its next call: a replica goes on deciding from the store, and not from what stood when the first went away", code)
	}
	if _, err := issue(b, viewer, productionReplicaRevoked); grpcCode(err) != codes.PermissionDenied {
		t.Fatalf("with the first process stopped, the viewer, whose role was revoked through the second, is answered %v by the second", err)
	}
	if _, err := issueOn(b, older, productionReplicaRevoked); grpcCode(err) != codes.PermissionDenied {
		t.Fatalf("with the first process stopped, under a session opened before the role was revoked through the second, the viewer is answered %v by the second", err)
	}
	// Two delegations are made through the second, and one of them revoked
	// through it, each read by one session of the second before and after,
	// by one request: after the stop, too, the second answers from the
	// store and not from what it answered that session before.
	delegateAlone := func(purpose string) string {
		t.Helper()
		return str(second.must(t, signIn(b, viewer), authorityService, "Delegate", map[string]any{"module": productionModule, "purpose": purpose,
			"scopes": []any{scopeAsk(productionKind, []string{"read"}, nil)}}), "delegation_id")
	}
	ended, lasting := delegateAlone("conformance: made and revoked through the second process, the first stopped"), delegateAlone("conformance: made through the second process, the first stopped")
	readerB = signIn(b, viewer)
	if !standingUnder(b, readerB, ended) || !standingUnder(b, readerB, lasting) {
		t.Fatal("with the first process stopped, the second does not read as standing the delegations made through it")
	}
	second.must(t, signIn(b, viewer), authorityService, "RevokeDelegation", map[string]any{"delegation_id": ended})
	if standingUnder(b, readerB, ended) {
		t.Fatal("with the first process stopped, a delegation revoked through the second stands at the second, asked again under the session and by the request it was read standing with")
	}
	// The role is granted once more through the second, and stands.
	role(b, true, page, person)
	stands := mustIssue(b, viewer, productionReplicaRevoked)

	// Everything asked of the second since the stop, the second could
	// answer from a copy of the store it took when the first went away,
	// writing the store nothing: it would agree with itself. So one more
	// process is started over the store (Replica, asked a second time), and
	// held to what was changed through the second with the first gone: a
	// process that was not there reads it from the store or nowhere.
	later, err := newClient(r.Replica(t), p.f.Descriptors)
	if err != nil {
		t.Fatalf("conformance: %v", err)
	}
	c := process{"a process started after the first was stopped", later}
	// Read with an error answered, not required away: a process that never
	// heard of the delegation answers NotFound, which is the finding.
	readAt := func(id string) (bool, error) {
		got, err := c.c.call(signIn(c, viewer), authorityService, "GetDelegation", map[string]any{"delegation_id": id})
		return err == nil && bool_(got, "active"), err
	}
	if stands, err := readAt(lasting); !stands {
		t.Fatalf("a delegation made through the second process, with the first stopped, does not stand at %s (%v): the second did not write it to the store they share", c.name, err)
	}
	if stands, err := readAt(ended); stands || err != nil {
		t.Fatalf("a delegation made and revoked through the second process, with the first stopped, is read as standing=%v at %s (%v): the second did not write the revocation to the store they share", stands, c.name, err)
	}
	if err := check(c, stands, productionReplicaRevoked); err != nil {
		t.Fatalf("a capability the second process issued, with the first stopped, on a role granted through it then, is refused by %s: %v: the second did not write the grant to the store they share", c.name, err)
	}
	fresh, err := issue(c, viewer, productionReplicaRevoked)
	if err != nil {
		t.Fatalf("the viewer, granted a role through the second process with the first stopped, is issued nothing by %s: %v: the second did not write the grant to the store they share", c.name, err)
	}
	if err := check(b, fresh, productionReplicaRevoked); err != nil {
		t.Fatalf("the second process refuses what %s issued: %v", c.name, err)
	}
	if code := grpcCode(check(c, alone, productionReplicaRevoked)); code != codes.PermissionDenied {
		t.Fatalf("a capability whose role was revoked through the second process, with the first stopped, is answered %s by %s: granting the role again revives nothing, at any process", code, c.name)
	}
	// The cases that follow run on whichever process serves now.
	p.connect(t)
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

// RunSecondProcessCase runs the production profile's second-process case
// alone, on the host f.Connect answers, whichever form the fixture names,
// and so its gate: a fixture that names both forms, or neither, fails by
// name. It is what a host's own tests hold their replica fixture to, and
// what this repository proves the replica form against (a pair that shares
// nothing, and pairs where one process answers one thing from a stale copy:
// the case fails for each). It is no claim of the profile, and counts
// toward none: RunProduction is.
func RunSecondProcessCase(t *testing.T, f ProductionCase) {
	t.Helper()
	if f.Connect == nil || len(f.Descriptors) == 0 {
		t.Fatal("required production fixture missing: Connect and the published descriptors")
	}
	p := &production{f: f, ctx: context.Background()}
	p.connect(t)
	// The page serves one method that declares no freshness and one that
	// declares productionFreshness, and binds to itself: the binding a
	// delegation to the page issues through, and the page hops on.
	p.c.deliverPageBinding(t, p.ctx, f.Host, productionModule, 1, []string{productionKind},
		[]any{map[string]any{"method": "/conformance.Production/Read", "requires": []any{scopeAsk(productionKind, []string{"read"}, nil)}},
			map[string]any{"method": productionFresh, "requires": []any{scopeAsk(productionKind, []string{"read"}, nil)}, "freshness_seconds": uint32(productionFreshness)}},
		[]solutionhost.AuthorityBinding{{ID: productionSelf, Audience: productionModule, Operations: map[string][]string{"invoke": {productionKind + ":read"}}}},
		f.Host.ViewerToken, "read")
	t.Run("a second process over the host's durable state is refused while the first serves, or is a replica that decides from what the first wrote", p.secondProcess)
}
