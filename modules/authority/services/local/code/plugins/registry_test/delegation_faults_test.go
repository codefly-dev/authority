// The delegation cases of the suite, proven against hosts broken on purpose.
// The local authority passes them, so by itself it shows only that they can
// pass: a case nobody has seen fail may assert nothing. Here each case is run
// against the local authority behind a connection that gets one thing wrong,
// the way a host that does not hold the property would: it ignores a field
// of the request, lets a call through that it should refuse, does not apply
// a change to what a delegation issued, or answers something it should not.
// Each fault must fail its case, at the property it breaks.
package registry_test

import (
	"context"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"gateway/pkg/business/testkit"
)

// delegationFaultEnvironment names the fault the child process runs one case
// under (TestADelegationCaseUnderOneFault).
const delegationFaultEnvironment = "AUTHORITY_DELEGATION_FAULT"

// wireCall is one call of the suite, as a broken host sees it.
type wireCall struct {
	ctx     context.Context
	full    string // "/service/Method"
	method  string
	request protoreflect.Message
	answer  protoreflect.Message
	bearer  string
	// conn is the host itself, for what a broken host does besides answering.
	conn grpc.ClientConnInterface
}

// forward asks the real host, with the request as it is now.
func (c *wireCall) forward() error {
	return c.conn.Invoke(c.ctx, c.full, c.request.Interface(), c.answer.Interface())
}

// broken is how a host answers one call wrongly; it forwards what it does
// not get wrong.
type broken func(c *wireCall) error

// wireFault is one thing a broken host gets wrong, and the case that says so.
type wireFault struct {
	// kase opens the name of the case it must fail.
	kase string
	// suite is the entry point the case belongs to: empty for the host
	// suite, "principal" for RunSolutionPrincipalTarget, "artifacts" for
	// RunArtifacts, "production" for the production profile.
	suite string
	// with opens the name of another case of that entry point the case
	// cannot run without: the one that makes the change it is about.
	with string
	// name is what the host does.
	name string
	// want is what the case says of it.
	want string
	// make builds the host's wrong behaviour, with state of its own; nil
	// for a host that is wrong only in what its fixture's hooks answer.
	make func() broken
	// hooks, when given, makes the host wrong in what its fixture answers
	// besides its interface: its recorded decisions.
	hooks func(f *conformance.Fixture)
}

// faulty is a connection to the local authority with one fault.
type faulty struct {
	grpc.ClientConnInterface
	mu     sync.Mutex
	answer broken
}

func (f *faulty) Invoke(ctx context.Context, full string, args, reply any, opts ...grpc.CallOption) error {
	call := &wireCall{ctx: ctx, full: full, method: full[strings.LastIndex(full, "/")+1:],
		request: args.(proto.Message).ProtoReflect(), answer: reply.(proto.Message).ProtoReflect(), conn: f.ClientConnInterface}
	if md, ok := metadata.FromOutgoingContext(ctx); ok && len(md.Get("authorization")) > 0 {
		call.bearer = strings.TrimPrefix(md.Get("authorization")[0], "Bearer ")
	}
	// One call at a time: a broken host's memory is read and written in order.
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.answer(call)
}

// --- reading and editing a request, by field path --------------------------

func fieldOf(m protoreflect.Message, name string) protoreflect.FieldDescriptor {
	return m.Descriptor().Fields().ByName(protoreflect.Name(name))
}

// at walks path's messages and answers the last message and field; ok is
// false when a message on the way is absent or a field does not exist.
func at(m protoreflect.Message, path string, create bool) (protoreflect.Message, protoreflect.FieldDescriptor, bool) {
	parts := strings.Split(path, ".")
	for _, part := range parts[:len(parts)-1] {
		fd := fieldOf(m, part)
		if fd == nil || fd.Kind() != protoreflect.MessageKind || (!m.Has(fd) && !create) {
			return nil, nil, false
		}
		m = m.Mutable(fd).Message()
	}
	fd := fieldOf(m, parts[len(parts)-1])
	return m, fd, fd != nil
}

// text is the string at path; empty when absent.
func textAt(m protoreflect.Message, path string) string {
	if m, fd, ok := at(m, path, false); ok && fd.Kind() == protoreflect.StringKind && !fd.IsList() {
		return m.Get(fd).String()
	}
	return ""
}

func intAt(m protoreflect.Message, path string) int64 {
	if m, fd, ok := at(m, path, false); ok && fd.Kind() == protoreflect.Int64Kind {
		return m.Get(fd).Int()
	}
	return 0
}

func has(m protoreflect.Message, path string) bool {
	m, fd, ok := at(m, path, false)
	return ok && m.Has(fd)
}

func setText(m protoreflect.Message, path, value string) {
	if m, fd, ok := at(m, path, true); ok {
		m.Set(fd, protoreflect.ValueOfString(value))
	}
}

func setInt(m protoreflect.Message, path string, value int64) {
	if m, fd, ok := at(m, path, true); ok {
		m.Set(fd, protoreflect.ValueOfInt64(value))
	}
}

func clearAt(m protoreflect.Message, path string) {
	if m, fd, ok := at(m, path, false); ok {
		m.Clear(fd)
	}
}

// fromDelegation is whether a call is an Issue from a delegation; onParent,
// an Issue on a parent capability.
func fromDelegation(c *wireCall) bool { return c.method == "Issue" && has(c.request, "delegation") }
func onParent(c *wireCall) bool {
	return c.method == "Issue" && textAt(c.request, "parent_token") != ""
}

// rewrites is a host that reads a request as another: when applies, edit
// changes what it decides on. It stands for a host that ignores a field.
func rewrites(applies func(c *wireCall) bool, edit func(c *wireCall)) func() broken {
	return func() broken {
		return func(c *wireCall) error {
			if applies(c) {
				edit(c)
			}
			return c.forward()
		}
	}
}

// remembering is a host with a memory: learn sees every call the real host
// answered without error, and wrong answers the ones the host gets wrong
// (true when it answered).
type memory map[string]string

func remembering(learn func(m memory, c *wireCall), wrong func(m memory, c *wireCall) (bool, error)) func() broken {
	return func() broken {
		m := memory{}
		return func(c *wireCall) error {
			if answered, err := wrong(m, c); answered {
				return err
			}
			err := c.forward()
			if err == nil {
				learn(m, c)
			}
			return err
		}
	}
}

// delegationFaults is every property of the delegation cases, each broken once.
var delegationFaults = []wireFault{}

func faults(kase string, list ...wireFault) {
	for _, f := range list {
		f.kase = kase
		delegationFaults = append(delegationFaults, f)
	}
}

// The delegation cases under one fault, or none: the child process of
// TestEveryDelegationCaseFailsOnAHostThatBreaksItsProperty. It is skipped in
// any other run.
func TestADelegationCaseUnderOneFault(t *testing.T) {
	name, child := os.LookupEnv(delegationFaultEnvironment)
	if !child {
		t.Skip("run by TestEveryDelegationCaseFailsOnAHostThatBreaksItsProperty, one fault a process")
	}
	fault, found := wireFault{}, strings.HasPrefix(name, "none :: ")
	for _, f := range delegationFaults {
		if f.kase+" :: "+f.name == name {
			fault, found = f, true
		}
	}
	if !found {
		t.Fatalf("no such fault: %q", name)
	}
	wrap := func(conn grpc.ClientConnInterface) grpc.ClientConnInterface {
		host := &faulty{ClientConnInterface: conn, answer: func(c *wireCall) error { return c.forward() }}
		if fault.make != nil {
			host.answer = fault.make()
		}
		return host
	}
	if os.Getenv(delegationFaultEnvironment+"_SUITE") == "production" {
		// One memory across the restart: the broken host is the host, not
		// one of its processes.
		var host *faulty
		productionConnection = func(conn grpc.ClientConnInterface) grpc.ClientConnInterface {
			if host == nil {
				host = wrap(conn).(*faulty)
			}
			host.mu.Lock()
			defer host.mu.Unlock()
			host.ClientConnInterface = conn
			return host
		}
		runProduction(t, onPostgres(t, testkit.NewOutliving(t)))
		return
	}
	if os.Getenv(delegationFaultEnvironment+"_SUITE") == "artifacts" {
		artifactConnection = wrap
		localArtifacts(t)
		return
	}
	if os.Getenv(delegationFaultEnvironment+"_SUITE") == "principal" {
		principalConnection = wrap
		solutionPrincipalTarget(t, inMemory, func(*testkit.Kit, *conformance.SolutionPrincipalCase) {})
		return
	}
	clock := conformance.NewClock(time.Now().UTC())
	conn, descriptors, fixture := localConformanceFixture(t, clock)
	fixture.Clock = clock
	if fault.hooks != nil {
		fault.hooks(&fixture)
	}
	conformance.Run(t, wrap(conn), descriptors, fixture)
}

// TestFreshnessWithReuseDisabled runs every freshness case against the same
// host and enforcer as the ordinary suite, with a host that advertises zero
// reusable seconds on every successful check.
func TestFreshnessWithReuseDisabled(t *testing.T) {
	const child = "AUTHORITY_TEST_NO_REUSE"
	if os.Getenv(child) == "" {
		cmd := exec.Command(os.Args[0], "-test.run", "^TestFreshnessWithReuseDisabled$/^(freshness:|an_admitted_answer_for_a_single-use_capability)", "-test.v")
		cmd.Env = append(os.Environ(), child+"=1", "CONFORMANCE_REQUIRE_CLAIM=", "CI=")
		out, err := cmd.CombinedOutput()
		passed := func(name string) bool {
			return strings.Contains(string(out), "--- PASS: TestFreshnessWithReuseDisabled/"+name)
		}
		if err != nil || !passed("freshness:") || (claimsProduction() && !passed("an_admitted_answer_for_a_single-use_capability")) {
			t.Fatalf("freshness cases with a zero ceiling: %v\n%s", err, out)
		}
		return
	}
	clock := conformance.NewClock(time.Now())
	conn, descriptors, fixture := localConformanceFixture(t, clock)
	fixture.Clock = clock
	fixture.Enforcement.MaxFreshnessSeconds = 0
	fixture.Enforcement.NoReuse = true
	noReuse := func(conn grpc.ClientConnInterface) grpc.ClientConnInterface {
		return &faulty{ClientConnInterface: conn, answer: func(c *wireCall) error {
			err := c.forward()
			if err == nil && c.method == "Check" {
				c.answer.Clear(fieldOf(c.answer, "freshness_seconds"))
			}
			return err
		}}
	}
	conformance.Run(t, noReuse(conn), descriptors, fixture)
	if claimsProduction() {
		production := productionFixture(t, onPostgres(t, testkit.NewOutliving(t)))
		production.Host.Enforcement = fixture.Enforcement
		connect := production.Connect
		production.Connect = func(t *testing.T) grpc.ClientConnInterface { return noReuse(connect(t)) }
		conformance.RunProduction(t, production)
	}
}

// subtest is a case's name as go test names its subtest, as a pattern.
func subtest(opening string) string {
	return regexp.QuoteMeta(strings.ReplaceAll(opening, " ", "_"))
}

// Every delegation case fails on a host that breaks the property it states,
// and for that reason; and passes on the host unbroken, through the same
// wrapped connection. A fault that did not fail its case would be a property
// the case does not assert.
func TestEveryDelegationCaseFailsOnAHostThatBreaksItsProperty(t *testing.T) {
	if _, child := os.LookupEnv(delegationFaultEnvironment); child {
		t.Skip("this is the child process")
	}
	run := func(of wireFault, fault string) (string, error) {
		pattern := "^" + subtest(of.kase)
		if of.with != "" {
			pattern = "^(" + subtest(of.kase) + "|" + subtest(of.with) + ")"
		}
		cmd := exec.Command(os.Args[0], "-test.run", "^TestADelegationCaseUnderOneFault$/"+pattern, "-test.count", "1", "-test.v")
		// A narrowed run of this binary: it claims nothing.
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(kv, "CONFORMANCE_REQUIRE_CLAIM=") && !strings.HasPrefix(kv, "CI=") {
				cmd.Env = append(cmd.Env, kv)
			}
		}
		cmd.Env = append(cmd.Env, delegationFaultEnvironment+"="+fault, delegationFaultEnvironment+"_SUITE="+of.suite)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	ran := func(out, verdict, kase string) bool {
		return strings.Contains(out, "--- "+verdict+": TestADelegationCaseUnderOneFault/"+strings.ReplaceAll(kase, " ", "_"))
	}
	cases := map[string]wireFault{}
	for _, f := range delegationFaults {
		cases[f.kase] = f
	}
	for kase, of := range cases {
		t.Run("unbroken: "+kase, func(t *testing.T) {
			if of.suite == "production" && !claimsProduction() {
				t.Skip(storeEnvironment + " unset: the production profile's cases run on a Postgres")
			}
			t.Parallel()
			if out, err := run(of, "none :: "+kase); err != nil || !ran(out, "PASS", kase) {
				t.Fatalf("the case does not pass on the host unbroken, so no fault below proves anything: %v\n%s", err, out)
			}
		})
	}
	for _, f := range delegationFaults {
		t.Run(f.kase+" :: "+f.name, func(t *testing.T) {
			if f.suite == "production" && !claimsProduction() {
				t.Skip(storeEnvironment + " unset: the production profile's cases run on a Postgres, and so do their faults")
			}
			t.Parallel()
			out, err := run(f, f.kase+" :: "+f.name)
			if err == nil || !ran(out, "FAIL", f.kase) {
				t.Fatalf("the case passes on a host that %s: it does not assert that property\n%s", f.name, out)
			}
			if !strings.Contains(out, f.want) {
				t.Fatalf("on a host that %s the case fails, and not for that: want %q in\n%s", f.name, f.want, out)
			}
		})
	}
}

// --- what broken hosts are made of ----------------------------------------

// scopesIn is the scopes of a request or answer, as messages to read or edit.
func scopesIn(m protoreflect.Message, name string) protoreflect.List {
	fd := fieldOf(m, name)
	if fd == nil || !fd.IsList() {
		return nil
	}
	return m.Mutable(fd).List()
}

// kindsOf is the resource kinds a request's scopes name, in order.
func kindsOf(request protoreflect.Message) string {
	var kinds []string
	if list := scopesIn(request, "scopes"); list != nil {
		for i := range list.Len() {
			kinds = append(kinds, textAt(list.Get(i).Message(), "resource_kind"))
		}
	}
	return strings.Join(kinds, " ")
}

// effective is the scopes a capability's answer says it effectively
// carries: its last actor's grant.
func effective(answer protoreflect.Message) protoreflect.List {
	wc, fd, ok := at(answer, "context.actor_chain", false)
	if !ok || wc.Mutable(fd).List().Len() == 0 {
		return nil
	}
	chain := wc.Mutable(fd).List()
	return scopesIn(chain.Get(chain.Len()-1).Message(), "granted_scopes")
}

// since is whether the host has answered each of events, in that order.
func since(m memory, events ...string) bool {
	log, from := m["log"], 0
	for _, event := range events {
		i := strings.Index(log[from:], event+" ")
		if i < 0 {
			return false
		}
		from += i + len(event) + 1
	}
	return true
}

// when is which calls a fault applies to, given what the host has seen.
type when func(m memory, c *wireCall) bool

// lenient is a host that answers, without error and with nothing, a call it
// should refuse: every case holds a refusal to its code, so an answer where
// a refusal belongs is what a host that lacks the check looks like.
func lenient(applies when) func() broken {
	return remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
		if !applies(m, c) {
			return false, nil
		}
		if err := c.forward(); err == nil {
			learnIssued(m, c)
		}
		return true, nil
	})
}

// strict is a host that refuses, with code, a call it should answer.
func strict(code codes.Code, applies when) func() broken {
	return remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
		if applies(m, c) {
			return true, status.Error(code, "refused by a host that is wrong")
		}
		return false, nil
	})
}

// tampers is a host that answers a call it admitted with something else.
func tampers(applies when, edit func(m memory, c *wireCall)) func() broken {
	return remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
		if !applies(m, c) {
			return false, nil
		}
		err := c.forward()
		if err == nil {
			learnIssued(m, c)
			edit(m, c)
		}
		return true, err
	})
}

// bearing is a call's context as another bearer's.
func bearing(bearer string) context.Context {
	return metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+bearer)
}
