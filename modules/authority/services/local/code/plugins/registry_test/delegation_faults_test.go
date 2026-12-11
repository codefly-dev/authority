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
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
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
	// name is what the host does.
	name string
	// want is what the case says of it.
	want string
	// make builds the host's wrong behaviour, with state of its own.
	make func() broken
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
	clock := conformance.NewClock(time.Now().UTC())
	conn, descriptors, fixture := localConformanceFixture(t, clock)
	fixture.Clock = clock
	host := &faulty{ClientConnInterface: conn, answer: func(c *wireCall) error { return c.forward() }}
	found := strings.HasPrefix(name, "none :: ")
	for _, f := range delegationFaults {
		if f.kase+" :: "+f.name == name {
			host.answer, found = f.make(), true
		}
	}
	if !found {
		t.Fatalf("no such fault: %q", name)
	}
	conformance.Run(t, host, descriptors, fixture)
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
	run := func(kase, fault string) (string, error) {
		cmd := exec.Command(os.Args[0], "-test.run", "^TestADelegationCaseUnderOneFault$/^"+subtest(kase), "-test.count", "1", "-test.v")
		// A narrowed run of this binary: it claims nothing.
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(kv, "CONFORMANCE_REQUIRE_CLAIM=") && !strings.HasPrefix(kv, "CI=") {
				cmd.Env = append(cmd.Env, kv)
			}
		}
		cmd.Env = append(cmd.Env, delegationFaultEnvironment+"="+fault)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	ran := func(out, verdict, kase string) bool {
		return strings.Contains(out, "--- "+verdict+": TestADelegationCaseUnderOneFault/"+strings.ReplaceAll(kase, " ", "_"))
	}
	cases := map[string]bool{}
	for _, f := range delegationFaults {
		cases[f.kase] = true
	}
	for kase := range cases {
		t.Run("unbroken: "+kase, func(t *testing.T) {
			t.Parallel()
			if out, err := run(kase, "none :: "+kase); err != nil || !ran(out, "PASS", kase) {
				t.Fatalf("the case does not pass on the host unbroken, so no fault below proves anything: %v\n%s", err, out)
			}
		})
	}
	for _, f := range delegationFaults {
		t.Run(f.kase+" :: "+f.name, func(t *testing.T) {
			t.Parallel()
			out, err := run(f.kase, f.kase+" :: "+f.name)
			if err == nil || !ran(out, "FAIL", f.kase) {
				t.Fatalf("the case passes on a host that %s: it does not assert that property\n%s", f.name, out)
			}
			if !strings.Contains(out, f.want) {
				t.Fatalf("on a host that %s the case fails, and not for that: want %q in\n%s", f.name, f.want, out)
			}
		})
	}
}
