// Package scenario runs permission scenarios against a composition: real
// services, started by Codefly from a plain `go test`, behind the real local
// authority on its fixture. A test acts as a fixture person by name and calls
// what a page calls, through the authority's edge and hop, so every verdict
// and every result is the composition's own: the authority's issuance, the
// hop's admission of the method, the module's handler and each onward hop it
// makes in turn. Nothing here decides, and nothing stands in for a module or
// for the authority.
//
// A composition is one anchor service: a service that never runs, whose
// dependencies are what the run starts (the SDK's dependency stack, with the
// test process standing where the anchor would). The anchor depends on the
// authority's edge (http) and on the local authority (grpc), and on whatever
// the scenarios call. Start one per test package, in TestMain, and share it:
//
//	func TestMain(m *testing.M) { os.Exit(scenario.Main(m, &wiki, scenario.Options{Anchor: "…/services/scenarios"})) }
//
//	func TestTraces(t *testing.T) {
//		wiki.Check(t, scenario.Row{Name: "read the traces", Page: "wiki",
//			Procedure: "tracing.v1.TraceReadService/ListTraces",
//			Want: scenario.Want{"dana": scenario.Allow, "bob": scenario.Deny("holds no role on wiki")}})
//	}
//
// The host is the local authority unless Options.Host names another service
// that serves the same interfaces and the fixture sign-in (SaaS Accounts in a
// local run). What it cannot see: a host with no fixture people (the
// scenarios sign in by fixture token), and anything outside the composition, which a scenario stubs where the module that calls it lets
// a composition configure a stand-in.
package scenario

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	installationv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/installation/v1"
	sessionv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/session/v1"
	"github.com/codefly-dev/authority/libraries/authority-client/go/host"
	"github.com/codefly-dev/core/sdk"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Options is what a test package says of its composition.
type Options struct {
	// Anchor is the anchor service's directory, absolute or relative to the
	// test's working directory.
	Anchor string
	// Scope is the naming scope's prefix; the session adds its own identity,
	// so two packages or two checkouts never share a run. Empty is "scenario".
	Scope string
	// Timeout bounds each phase of the start. Empty is ten minutes: a first
	// start builds every service.
	Timeout time.Duration
	// Without are dependencies ("<module>/<service>") the run leaves out, and
	// WithoutConfigurations the workspace configuration groups that name them.
	Without, WithoutConfigurations []string
	// Roots are services ("<module>/<service>") the run starts as roots
	// beside the anchor's dependencies: what the scenarios need running and
	// nothing they call depends on, a worker that polls a store or a
	// dispatcher that progresses it. The anchor names what the scenarios
	// call; a service private to its module is never one of those, and is
	// named here as `codefly run service` names it on a command line. A root
	// hands the scenarios no address.
	Roots []string
	// Set are workspace configuration values of this run alone.
	Set []Value
	// Install are solutions the organisation's administrator installs before
	// the first scenario, each with the consent the authority reviews for it.
	// A target already installed is left as it is.
	Install []string
	// Seated are the targets the fixture's people keep their roles on. The
	// fixture seats its people on every role-gated target a run composes; a
	// person who holds a product's role in a real organisation holds nothing
	// on the pages of the modules behind it, and a blanket seat there hides a
	// refusal the product's own role should have met. When Seated names any
	// target, the administrator withdraws every role granted on every other
	// installation of their organisation before the first scenario, and the
	// seating holds for the whole run: the host seats its people again on
	// every installation after each install and each delivery (a module
	// starting late, a hot reload), so the harness looks again after every
	// install it makes and before every call a person makes, and withdraws
	// what came back, saying so on stderr. A role a scenario grants itself
	// (Grant) is its own and is kept.
	//
	// Empty leaves the fixture as it is: its people hold their roles on every
	// role-gated target, the pages of the modules behind a product included.
	// A call a person makes at such a module on their own session or from the
	// module's own page is then answered on that seat, whatever the product's
	// role reaches, and their session lists every such page; so a run with no
	// Seated does not show that a module is reached through the product's
	// role alone, and a refusal that depends on it never appears.
	Seated []string
	// Administrator installs and withdraws: a fixture person who administers their
	// organisation. When omitted, it is the one administrator of the
	// composition's own organisation, the one the fixture lists first (Acme,
	// on the local authority's fixture); another organisation's administrator
	// (Outsider) is never chosen for it.
	Administrator string
	// Host is the endpoint that serves the host interfaces (session,
	// installation, authority) for this composition, dialled with gRPC: the
	// local authority's (authority/local/grpc) when empty. A composition
	// whose host is another service names it here, as SaaS Accounts'
	// saas/accounts/connect, whose Connect endpoint answers gRPC too. The
	// host must serve the fixture sign-in (ListFixturePeople, SignIn by
	// fixture token): the scenarios act as fixture people.
	Host Endpoint
	// Edge is the http endpoint a page's calls go through: the authority's
	// edge (authority/edge/http) when empty.
	Edge Endpoint
	// Hop is the http endpoint of the hop in front of the modules, where the
	// edge sends a module's call on and where a call on a narrowed capability
	// is sent (Person.Narrowed): the authority's hop (authority/hop/http)
	// when empty. Only a scenario that makes such a call needs the anchor to
	// depend on it.
	Hop Endpoint
}

// Endpoint names one endpoint of a composed service, as the anchor depends
// on it.
type Endpoint struct{ Module, Service, Endpoint string }

// or is e, or fallback when e names nothing.
func (e Endpoint) or(fallback Endpoint) Endpoint {
	if e == (Endpoint{}) {
		return fallback
	}
	return e
}

func (e Endpoint) String() string { return e.Module + "/" + e.Service + "/" + e.Endpoint }

// LocalHost, LocalEdge and LocalHop are the host, the edge and the hop of a
// composition on the local authority, what Options.Host, Options.Edge and
// Options.Hop are when empty.
var (
	LocalHost = Endpoint{Module: "authority", Service: "local", Endpoint: "grpc"}
	LocalEdge = Endpoint{Module: "authority", Service: "edge", Endpoint: "http"}
	LocalHop  = Endpoint{Module: "authority", Service: "hop", Endpoint: "http"}
)

// Value is one workspace configuration value: group Name, Key, Value.
type Value struct{ Name, Key, Value string }

// Composition is a started composition and the fixture people signed in to it.
type Composition struct {
	deps *sdk.Dependencies
	// delivered is what the run delivered to the anchor, by variable name:
	// the dependency session's environment.
	delivered func() map[string]string
	anchor    string
	conn      *grpc.ClientConn
	origin    string
	// hop is the endpoint of the hop's HTTP face, resolved when a call on a
	// narrowed capability is first sent there.
	hop     Endpoint
	client  *http.Client
	started time.Duration

	mu     sync.Mutex
	people map[string]*sessionv1.FixturePerson
	signed map[string]*Person
	// home is the composition's own organisation: the administrator's, or
	// the one the fixture lists first. Outsider is held against it.
	home string

	// seating is the seating the run asked for (Options.Seated), held before
	// every call; nil when it asked for none.
	seating *seating
}

// seating is the targets the fixture's people keep their roles on, and what
// holding it takes.
type seating struct {
	mu            sync.Mutex
	administrator string
	seated        []string
	// bearer is the administrator's session at the host, opened once.
	bearer string
	// own are the roles a scenario granted itself (Grant), which are kept.
	own map[roleGranted]bool
	// held: the seating was established once; a role withdrawn after that is
	// one the host granted again.
	held bool
}

// roleGranted is one role a scenario granted a person on a target.
type roleGranted struct{ organization, target, role, person string }

// Main runs a package's tests on one composition: it starts it, points
// *composition at it, runs m and tears the run down. A start that fails is
// reported with its reason and fails the package.
func Main(m *testing.M, composition **Composition, options Options) int {
	c, err := Start(context.Background(), options)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scenario: the composition did not start:", err)
		return 1
	}
	*composition = c
	fmt.Fprintf(os.Stderr, "scenario: the composition started in %s\n", c.started.Round(time.Second))
	defer c.Close()
	return m.Run()
}

// Start starts the anchor's dependencies and signs nobody in yet.
func Start(ctx context.Context, options Options) (*Composition, error) {
	anchor, err := filepath.Abs(options.Anchor)
	if err != nil {
		return nil, err
	}
	scope, timeout := options.Scope, options.Timeout
	if scope == "" {
		scope = "scenario"
	}
	if timeout == 0 {
		timeout = 10 * time.Minute
	}
	began := time.Now()
	deps, err := sdk.WithDependencies(ctx, sessionOptions(anchor, scope, timeout, options)...)
	if err != nil {
		return nil, err
	}
	c := &Composition{deps: deps, delivered: deps.EnvironmentVariables, anchor: anchor, client: newEdgeHTTPClient(), signed: map[string]*Person{}, started: time.Since(began)}
	if err := c.connect(ctx, options); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// Credentials and procedure paths belong to the selected edge origin.
func newEdgeHTTPClient() *http.Client {
	return &http.Client{
		Timeout:       2 * time.Minute,
		Transport:     host.HTTPTransport(),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// sessionOptions is what the options say of the dependency session: the
// anchor, the naming scope, what the run leaves out, the roots it starts
// beside the anchor's dependencies and the values of this run alone.
func sessionOptions(anchor, scope string, timeout time.Duration, options Options) []sdk.OptionFunc {
	opts := []sdk.OptionFunc{sdk.WithDirectory(anchor), sdk.WithNamingScope(scope), sdk.WithTimeout(timeout),
		sdk.WithCommandScopedEnvironment(),
		sdk.WithExcludedDependencies(options.Without...), sdk.WithExcludedWorkspaceConfigurations(options.WithoutConfigurations...)}
	if len(options.Roots) > 0 {
		opts = append(opts, sdk.WithCoRoots(options.Roots...))
	}
	for _, v := range options.Set {
		opts = append(opts, sdk.WithWorkspaceConfiguration(v.Name, v.Key, v.Value))
	}
	return opts
}

// Close stops the run and removes what it created.
func (c *Composition) Close() {
	if c.conn != nil {
		_ = c.conn.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_ = c.deps.Destroy(ctx)
}

// Started is how long the composition took to start.
func (c *Composition) Started() time.Duration { return c.started }

// connect resolves the edge and the host from what the run delivered to the
// anchor, reads the fixture's people from the host and installs what the
// options name.
func (c *Composition) connect(ctx context.Context, options Options) error {
	at, serving := options.Edge.or(LocalEdge), options.Host.or(LocalHost)
	if at.Module == "" || at.Service == "" || at.Endpoint == "" || serving.Module == "" || serving.Service == "" || serving.Endpoint == "" {
		return fmt.Errorf("the edge (%s) and the host (%s) each name a module, a service and an endpoint", at, serving)
	}
	edge, err := c.Address(at.Module, at.Service, at.Endpoint)
	if err != nil {
		return err
	}
	address, err := c.Address(serving.Module, serving.Service, serving.Endpoint)
	if err != nil {
		return err
	}
	c.origin, c.hop = "http://"+edge, options.Hop.or(LocalHop)
	if c.conn, err = grpc.NewClient(address, host.DialOptions(insecure.NewCredentials())...); err != nil {
		return err
	}
	listed, err := sessionv1.NewSessionServiceClient(c.conn).ListFixturePeople(ctx, &sessionv1.ListFixturePeopleRequest{})
	if err != nil {
		return fmt.Errorf("the host (%s) lists no fixture people: %w", serving, err)
	}
	c.people = map[string]*sessionv1.FixturePerson{}
	for _, p := range listed.GetPeople() {
		c.people[p.GetPersonId()] = p
	}
	administrator, err := fixtureAdministrator(options, listed.GetPeople())
	if err != nil {
		return err
	}
	c.home = homeOrganization(administrator, listed.GetPeople())
	for _, target := range options.Install {
		if err := c.install(ctx, administrator, target); err != nil {
			return fmt.Errorf("install %s as %s: %w", target, administrator, err)
		}
	}
	return c.seat(ctx, options, administrator)
}

// fixtureAdministrator is who installs and withdraws: the one the options
// name, or the one administrator of the composition's own organisation, the
// one the fixture lists first. A fixture with a second organisation (the
// outsider's) still names one administrator for setup.
func fixtureAdministrator(options Options, people []*sessionv1.FixturePerson) (string, error) {
	if options.Administrator != "" || (len(options.Install) == 0 && len(options.Seated) == 0) {
		return options.Administrator, nil
	}
	home := homeOrganization("", people)
	var admins []string
	for _, person := range people {
		if person.GetOrganizationId() == home && slices.Contains(person.GetRoles(), "admin") {
			admins = append(admins, person.GetPersonId())
		}
	}
	if len(admins) != 1 {
		return "", fmt.Errorf("fixture lists %d administrators of its first organization %q; specify Options.Administrator", len(admins), home)
	}
	return admins[0], nil
}

// homeOrganization is the composition's own organisation: administrator's,
// when the fixture lists them, or the one of the first person it lists.
func homeOrganization(administrator string, people []*sessionv1.FixturePerson) string {
	for _, person := range people {
		if person.GetPersonId() == administrator {
			return person.GetOrganizationId()
		}
	}
	if len(people) == 0 {
		return ""
	}
	return people[0].GetOrganizationId()
}

// seat keeps the fixture's people on options.Seated alone, when it names any
// target, from here to the end of the run.
func (c *Composition) seat(ctx context.Context, options Options, administrator string) error {
	if len(options.Seated) == 0 {
		return nil
	}
	c.seating = &seating{administrator: administrator, seated: options.Seated, own: map[roleGranted]bool{}}
	return c.holdSeats(ctx)
}

// holdSeats holds the seating the run asked for: whatever role stands on an
// installation that is not seated is withdrawn, the first time and every
// time the host granted it again since (it seats its people on every
// installation after each install and each delivery).
func (c *Composition) holdSeats(ctx context.Context) error {
	s := c.seating
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	withdrawn, err := c.seatOnly(ctx, s)
	if status.Code(err) == codes.Unauthenticated && len(withdrawn) == 0 {
		// The administrator's session ended: open another, once.
		s.bearer = ""
		withdrawn, err = c.seatOnly(ctx, s)
	}
	if err != nil {
		return fmt.Errorf("seat the fixture's people on %v alone, as %s: %w", s.seated, s.administrator, err)
	}
	if s.held && len(withdrawn) > 0 {
		fmt.Fprintf(os.Stderr, "scenario: the host seated its people again on %v (an install or a delivery); withdrawn again, as Seated asks\n", withdrawn)
	}
	s.held = true
	return nil
}

// administer is ctx carrying the administrator's own session at the host,
// and their organisation.
func (c *Composition) administer(ctx context.Context, administrator string) (context.Context, *sessionv1.FixturePerson, error) {
	person, ok := c.people[administrator]
	if !ok {
		return nil, nil, fmt.Errorf("%s is not a fixture person", administrator)
	}
	session, err := sessionv1.NewSessionServiceClient(c.conn).SignIn(ctx, &sessionv1.SignInRequest{FixtureToken: person.GetFixtureToken()})
	if err != nil {
		return nil, nil, err
	}
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+session.GetBearer()), person, nil
}

// seatOnly withdraws every role granted on every installation of the
// administrator's organisation whose target is not seated, but those a
// scenario granted itself, and answers the targets it withdrew a role on.
func (c *Composition) seatOnly(ctx context.Context, s *seating) ([]string, error) {
	person, ok := c.people[s.administrator]
	if !ok {
		return nil, fmt.Errorf("%s is not a fixture person", s.administrator)
	}
	if s.bearer == "" {
		session, err := sessionv1.NewSessionServiceClient(c.conn).SignIn(ctx, &sessionv1.SignInRequest{FixtureToken: person.GetFixtureToken()})
		if err != nil {
			return nil, err
		}
		s.bearer = session.GetBearer()
	}
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+s.bearer)
	org := person.GetOrganizationId()
	installations := installationv1.NewInstallationServiceClient(c.conn)
	listed, err := installations.List(ctx, &installationv1.ListRequest{OrganizationId: org})
	if err != nil {
		return nil, err
	}
	var withdrawn []string
	for _, installation := range listed.GetInstallations() {
		if slices.Contains(s.seated, installation.GetTarget()) {
			continue
		}
		grants, err := installations.ListRoleGrants(ctx, &installationv1.ListRoleGrantsRequest{OrganizationId: org, InstallationId: installation.GetId()})
		if err != nil {
			return withdrawn, fmt.Errorf("the roles granted on %s: %w", installation.GetTarget(), err)
		}
		for _, grant := range grants.GetGrants() {
			if grant.GetTeamId() == "" && s.own[roleGranted{org, installation.GetTarget(), grant.GetRole(), grant.GetPersonId()}] {
				continue
			}
			if _, err := installations.RevokeRole(ctx, &installationv1.RevokeRoleRequest{OrganizationId: org, InstallationId: installation.GetId(),
				Role: grant.GetRole(), PersonId: grant.GetPersonId(), TeamId: grant.GetTeamId()}); err != nil {
				return withdrawn, fmt.Errorf("withdraw %s on %s from %s%s: %w", grant.GetRole(), installation.GetTarget(), grant.GetPersonId(), grant.GetTeamId(), err)
			}
			if !slices.Contains(withdrawn, installation.GetTarget()) {
				withdrawn = append(withdrawn, installation.GetTarget())
			}
		}
	}
	return withdrawn, nil
}

// Address is the address the run delivered to the anchor for one endpoint
// of a composed service, host and port: where a scenario sends what the
// harness has no verb for (a held Work Context replayed at a hop, a module's
// own endpoint). The anchor must depend on the service; nothing else is
// resolved, and no address is ever guessed.
func (c *Composition) Address(module, service, endpoint string) (string, error) {
	prefix := "CODEFLY__ENDPOINT__" + key(module) + "__" + key(service) + "__" + key(endpoint) + "__"
	for name, value := range c.delivered() {
		if strings.HasPrefix(name, prefix) && value != "" {
			return strings.TrimPrefix(strings.TrimPrefix(value, "http://"), "https://"), nil
		}
	}
	return "", fmt.Errorf("the run delivered no address of %s/%s/%s: the anchor must depend on it", module, service, endpoint)
}

func key(name string) string { return strings.ToUpper(strings.ReplaceAll(name, "-", "_")) }

// install installs target for the administrator's organisation with the
// consent the authority reviews, unless it is installed already.
func (c *Composition) install(ctx context.Context, administrator, target string) error {
	ctx, person, err := c.administer(ctx, administrator)
	if err != nil {
		return err
	}
	org := person.GetOrganizationId()
	review, err := installationv1.NewOfferServiceClient(c.conn).ReviewOffer(ctx, &installationv1.ReviewRequest{OrganizationId: org, Target: target})
	if err != nil {
		return err
	}
	if review.GetInstallation().GetStatus() == installationv1.Installation_STATUS_ACTIVE {
		return nil
	}
	approval := review.GetApproval()
	if approval.GetOperationId() == "" {
		approval.OperationId = uuid.NewString()
	}
	// No role is named: the installation's own agent holds what the
	// solution's signed declaration says (installation_role).
	installed, err := installationv1.NewInstallationServiceClient(c.conn).Install(ctx, &installationv1.InstallRequest{
		OrganizationId: org, Target: target, OwnerPersonId: person.GetPersonId(), Approval: approval})
	if err != nil {
		return err
	}
	if installed.GetStatus() != installationv1.Installation_STATUS_ACTIVE {
		return fmt.Errorf("the installation is %s, not active", installed.GetStatus())
	}
	return nil
}

// Origin is the edge's origin, for a scenario that drives something other
// than a call (a browser, a tool) against the same composition.
func (c *Composition) Origin() string { return c.origin }

// Install installs target for the organisation administrator administers,
// with the consent the authority reviews: a scenario's own installation, in an
// organisation no other scenario touches, so what it reads is what it wrote.
// The host seats its people again on every installation after an install;
// the seating the run asked for (Options.Seated) is held again here.
func (c *Composition) Install(t testing.TB, administrator, target string) {
	t.Helper()
	if err := c.install(context.Background(), administrator, target); err != nil {
		t.Fatalf("install %s as %s: %v", target, administrator, err)
	}
	if err := c.holdSeats(context.Background()); err != nil {
		t.Fatalf("after installing %s: %v", target, err)
	}
}

// Leave takes person out of team, as administrator: the organisation's
// administrator, signed in for the call. From the host's next decision the
// person holds nothing through the team, and what they were issued through
// it is refused. The test's cleanup puts them back, so a scenario leaves the
// composition's teams as it found them.
//
// It is the session interface's RemoveFixtureTeamMember, which a host run on
// its fixture serves (the local authority). A host that changes membership
// only through its own product surface answers unimplemented, and the
// scenario fails saying so rather than passing on a member who never left.
func (c *Composition) Leave(t testing.TB, administrator, team, person string) {
	t.Helper()
	if err := c.member(administrator, team, person, false); err != nil {
		t.Fatalf("take %s out of %s as %s: %v", person, team, administrator, err)
	}
	t.Cleanup(func() {
		if err := c.member(administrator, team, person, true); err != nil {
			t.Errorf("put %s back in %s as %s: %v", person, team, administrator, err)
		}
	})
}

// Join puts person in team, as administrator (AddFixtureTeamMember, under
// Leave's conditions): from the host's next decision they hold what the team
// is granted. The test's cleanup takes them out again.
func (c *Composition) Join(t testing.TB, administrator, team, person string) {
	t.Helper()
	if err := c.member(administrator, team, person, true); err != nil {
		t.Fatalf("put %s in %s as %s: %v", person, team, administrator, err)
	}
	t.Cleanup(func() {
		if err := c.member(administrator, team, person, false); err != nil {
			t.Errorf("take %s out of %s again as %s: %v", person, team, administrator, err)
		}
	})
}

// member changes one membership on the host, as administrator.
func (c *Composition) member(administrator, team, person string, join bool) error {
	ctx, _, err := c.administer(context.Background(), administrator)
	if err != nil {
		return err
	}
	sessions := sessionv1.NewSessionServiceClient(c.conn)
	if join {
		_, err = sessions.AddFixtureTeamMember(ctx, &sessionv1.AddFixtureTeamMemberRequest{TeamId: team, PersonId: person})
	} else {
		_, err = sessions.RemoveFixtureTeamMember(ctx, &sessionv1.RemoveFixtureTeamMemberRequest{TeamId: team, PersonId: person})
	}
	if status.Code(err) == codes.Unimplemented {
		return fmt.Errorf("the host does not serve the session interface's fixture membership calls, so this composition cannot change a team's members: %w", err)
	}
	return err
}

// Grant grants role on target's installation to person, as administrator. On
// a target the run does not seat (Options.Seated), the grant is the
// scenario's own and is kept.
func (c *Composition) Grant(t testing.TB, administrator, target, role, person string) {
	t.Helper()
	c.setPersonRole(t, administrator, target, role, person, true)
}

// Revoke withdraws the person's direct grant on target as administrator.
// A role held through a team is independent of this grant.
func (c *Composition) Revoke(t testing.TB, administrator, target, role, person string) {
	t.Helper()
	c.setPersonRole(t, administrator, target, role, person, false)
}

func (c *Composition) setPersonRole(t testing.TB, administrator, target, role, person string, grant bool) {
	t.Helper()
	ctx, admin, err := c.administer(context.Background(), administrator)
	if err != nil {
		t.Fatal(err)
	}
	installations := installationv1.NewInstallationServiceClient(c.conn)
	listed, err := installations.List(ctx, &installationv1.ListRequest{OrganizationId: admin.GetOrganizationId()})
	if err != nil {
		t.Fatal(err)
	}
	for _, installation := range listed.GetInstallations() {
		if installation.GetTarget() != target {
			continue
		}
		// Keep holdSeats from observing the host change before own reflects it.
		s := c.seating
		if s != nil {
			s.mu.Lock()
			defer s.mu.Unlock()
		}
		org := admin.GetOrganizationId()
		key := roleGranted{org, target, role, person}
		if grant {
			if _, err := installations.GrantRole(ctx, &installationv1.GrantRoleRequest{OrganizationId: org,
				InstallationId: installation.GetId(), Role: role, PersonId: person}); err != nil {
				t.Fatalf("grant %s on %s to %s as %s: %v", role, target, person, administrator, err)
			}
			if s != nil {
				s.own[key] = true
			}
		} else {
			if _, err := installations.RevokeRole(ctx, &installationv1.RevokeRoleRequest{OrganizationId: org,
				InstallationId: installation.GetId(), Role: role, PersonId: person}); err != nil {
				t.Fatalf("revoke %s on %s from %s as %s: %v", role, target, person, administrator, err)
			}
			if s != nil {
				delete(s.own, key)
			}
		}
		return
	}
	t.Fatalf("%s is not installed for %s", target, admin.GetOrganizationId())
}
