// The replica form of the production profile's second-process case, proven
// against pairs that are broken on purpose. The local authority is served by
// one process and refuses a second (it uses Restart.SecondProcess), so it
// cannot fail the replica form by being wrong; a case nobody has seen fail
// may assert nothing. Here it is run against two faces of one process, which
// pass it because they are one, and against that pair with one process
// answering one thing from a stale copy, and against a pair that shares
// nothing. Each fault fails the case, at the property it breaks.
package registry_test

import (
	"context"
	"crypto"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
	delivery "github.com/codefly-dev/authority/libraries/delivery/go"
	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"gateway/pkg/business/testkit"
	authorityv1 "gateway/pkg/gen/host/authority/v1"
)

// replicaFaultEnvironment names the fault the child process runs the replica
// case under (TestAReplicaPairUnderOneFault).
const replicaFaultEnvironment = "AUTHORITY_REPLICA_FAULT"

// replicaFault is one thing a broken pair gets wrong: one process, asked one
// thing, answers it from what it knew before something changed.
type replicaFault struct {
	name string
	// want is what the case says of it.
	want string
	// process is the one that is wrong: "first", "second", or "both".
	process string
	// method is the call it answers wrongly.
	method string
	// after arms the fault once this was seen nth times (a call, or one of
	// the fixture's hooks); empty arms it from the start.
	after string
	nth   int
	// how it answers.
	stale staleness
	// audience narrows absent to one page.
	audience string
	// sessions narrows the fault to calls made under some sessions: a
	// process that is wrong only about those passes every ask made under a
	// session it opened itself, after the change.
	sessions sessionRule
}

type sessionRule int

const (
	// anySession: the fault does not look at the session.
	anySession sessionRule = iota
	// openedBefore: sessions opened before the event that arms the fault.
	openedBefore
)

type staleness int

const (
	// admits a capability it has seen stand, whatever happened since.
	admits staleness = iota
	// refusesForeign refuses a capability the other process issued.
	refusesForeign
	// lastRefusal repeats the last refusal of a capability.
	lastRefusal
	// replays the last answer it gave, or saw given, to the same question.
	replays
	// absent has never heard of a page.
	absent
	// dropsOne lists one installation fewer.
	dropsOne
	// ahead lists every installation one revision on.
	ahead
	// rewinds lists every installation at revision zero.
	rewinds
	// refusesForeignSession serves only the sessions it opened itself.
	refusesForeignSession
	// ownFirst answers a question from this process's own first answer to
	// it, for ever: a cache nothing invalidates.
	ownFirst
	// frozen answers Check from what the pair last saw of a capability, a
	// refusal or that it stood: a process that stopped looking.
	frozen
	// ownFirstBySession answers a request from this process's own first
	// answer to that very request under that very session, once armed: a
	// cache keyed finer than ownFirst, which a fresh session never hits.
	ownFirstBySession
)

// replicaFaults is every property of the replica case, each broken once.
var replicaFaults = []replicaFault{
	{name: "the second does not admit what the first issued", process: "second", method: "Check", stale: refusesForeign,
		want: "the second process refuses a capability the first issued"},
	{name: "the first does not admit what the second issued", process: "first", method: "Check", stale: refusesForeign,
		want: "the first process refuses a capability the second issued"},
	{name: "the second lists one installation fewer", process: "second", method: "List", stale: dropsOne,
		want: "when the second process starts the first process lists"},
	{name: "the second lists another revision", process: "second", method: "List", stale: ahead,
		want: "at the first process and"},
	{name: "the second admits a capability whose role the first revoked", process: "second", method: "Check", after: "RevokeRole", nth: 1, stale: admits,
		want: "a capability whose role was revoked through the first process is answered OK by the second"},
	{name: "the second issues on a role the first revoked", process: "second", method: "Issue", after: "RevokeRole", nth: 1, stale: replays,
		want: "whose role was revoked through the first process, is answered <nil> by the second"},
	{name: "the first admits a capability whose role the second revoked", process: "first", method: "Check", after: "RevokeRole", nth: 2, stale: admits,
		want: "a capability whose role was revoked through the second process is answered OK by the first"},
	{name: "the first issues on a role the second revoked", process: "first", method: "Issue", after: "RevokeRole", nth: 2, stale: replays,
		want: "whose role was revoked through the second process, is answered <nil> by the first"},
	{name: "the second admits what a person suspended through the first held", process: "second", method: "Check", after: "Suspend", nth: 1, stale: admits,
		want: "at the second process, Check of what a person suspended through the first held"},
	{name: "the second signs in a person suspended through the first", process: "second", method: "SignIn", after: "Suspend", nth: 1, stale: replays,
		want: "a person suspended through the first process signs in at the second process"},
	{name: "the first signs in a person it suspended", process: "first", method: "SignIn", after: "Suspend", nth: 1, stale: replays,
		want: "a person suspended through the first process signs in at the first process"},
	{name: "the first still stops a person the second resumed", process: "first", method: "Check", after: "Resume", nth: 1, stale: lastRefusal,
		want: "a suspension lifted through the second process still stops the first"},
	{name: "the second reads as standing a delegation the first revoked", process: "second", method: "GetDelegation", after: "RevokeDelegation", nth: 1, stale: replays,
		want: "a delegation revoked through the first process stands at the second"},
	{name: "the second admits what a delegation the first revoked issued", process: "second", method: "Check", after: "RevokeDelegation", nth: 1, stale: admits,
		want: "what a delegation revoked through the first process issued is answered OK by the second process"},
	{name: "the first admits what a delegation it revoked issued", process: "first", method: "Check", after: "RevokeDelegation", nth: 1, stale: admits,
		want: "what a delegation revoked through the first process issued is answered OK by the first process"},
	{name: "the first admits what a delegation the second revoked issued", process: "first", method: "Check", after: "RevokeDelegation", nth: 2, stale: admits,
		want: "what a delegation revoked through the second process issued is answered OK by the first process"},
	{name: "the second admits what a delegation it revoked issued", process: "second", method: "Check", after: "RevokeDelegation", nth: 2, stale: admits,
		want: "what a delegation revoked through the second process issued is answered OK by the second process"},
	{name: "the first reads as standing a delegation the second revoked", process: "first", method: "GetDelegation", after: "RevokeDelegation", nth: 2, stale: replays,
		want: "a delegation revoked through the second process stands at the first"},
	{name: "the second admits a single-use capability spent at the first", process: "second", method: "Check", after: "SingleUse", nth: 1, stale: admits,
		want: "a single-use capability spent at the first process is answered OK at the second process"},
	{name: "the first admits a single-use capability spent at the second", process: "first", method: "Check", after: "SingleUse", nth: 2, stale: admits,
		want: "a single-use capability spent at the second process is answered OK at the first process"},
	{name: "the second issues at an installation uninstalled through the first", process: "second", method: "Issue", after: "Uninstall", nth: 1, stale: replays,
		want: "the second process issues at conformance-production-replica-uninstalled, which was uninstalled through the first"},
	{name: "the second lists as active an installation uninstalled through the first", process: "second", method: "List", after: "Uninstall", nth: 1, stale: replays,
		want: "the installation uninstalled through the first process is listed STATUS_ACTIVE by the second"},
	{name: "both list revisions that went backwards", process: "both", method: "List", after: "Uninstall", nth: 1, stale: rewinds,
		want: "went backwards"},
	{name: "the second never heard of a page delivered after it started", process: "second", method: "Issue", stale: absent, audience: "conformance-production-replica-late",
		want: "the second process issues nothing at a page delivered through the first after it started"},
	{name: "the second serves a page delivered after it started only to sessions opened since", process: "second", method: "Issue", after: "late page", nth: 1, stale: absent, audience: "conformance-production-replica-late", sessions: openedBefore,
		want: "asked under a session opened before the delivery"},
	{name: "the second decides a revoked role from what a session knew when it opened", process: "second", method: "Issue", after: "RevokeRole", nth: 1, stale: replays, sessions: openedBefore,
		want: "under a session opened at the second process before the role was revoked through the first"},
	{name: "the first decides a revoked role from what a session knew when it opened", process: "first", method: "Issue", after: "RevokeRole", nth: 2, stale: replays, sessions: openedBefore,
		want: "under a session opened at the first process before the role was revoked through the second"},
	{name: "the second still stops a person it resumed", process: "second", method: "Check", after: "Resume", nth: 1, stale: lastRefusal,
		want: "a suspension lifted through the second process still stops the second"},
	{name: "the second admits a capability at an installation uninstalled through the first", process: "second", method: "Check", after: "Uninstall", nth: 1, stale: admits,
		want: "the second process admits a capability at conformance-production-replica-uninstalled, which was uninstalled through the first"},
	{name: "the second issues at an uninstalled installation to sessions opened before", process: "second", method: "Issue", after: "Uninstall", nth: 1, stale: replays, sessions: openedBefore,
		want: "under a session opened before the uninstall"},
	{name: "the second issues at a withdrawn page to sessions opened before", process: "second", method: "Issue", after: "withdrawal", nth: 1, stale: replays, sessions: openedBefore,
		want: "under a session opened before the withdrawal"},
	{name: "the second serves only the sessions it opened", process: "second", method: "Issue", stale: refusesForeignSession,
		want: "a session opened at the first process issues nothing at the second process"},
	{name: "the first serves only the sessions it opened", process: "first", method: "Issue", stale: refusesForeignSession,
		want: "a session opened at the second process issues nothing at the first process"},
	{name: "the second issues to a session ended at the first", process: "second", method: "Issue", after: "End", nth: 3, stale: replays,
		want: "a session ended at the first process still issues at the second process"},
	{name: "the first issues to a session ended at the second", process: "first", method: "Issue", after: "End", nth: 4, stale: replays,
		want: "a session ended at the second process still issues at the first process"},
	{name: "the first still admits what a withdrawn key signed", process: "first", method: "Check", after: "Withdraw", nth: 1, stale: admits,
		want: "the first process still publishes a withdrawn key, or admits what it signed, within"},
	{name: "the second refuses what the first issued at a page delivered after it started", process: "second", method: "Check", stale: absent, audience: "conformance-production-replica-late",
		want: "the second process refuses what the first issued at a page delivered after the second started"},
	{name: "the second admits a capability at a page withdrawn through the first", process: "second", method: "Check", after: "withdrawal", nth: 1, stale: admits,
		want: "the second process admits a capability at conformance-production-replica-late, which was withdrawn through the first"},
	{name: "the second issues at a page withdrawn through the first", process: "second", method: "Issue", after: "withdrawal", nth: 1, stale: replays,
		want: "the second process issues at conformance-production-replica-late, which was withdrawn through the first"},
	{name: "the second admits a capability of a session ended through the first", process: "second", method: "Check", after: "End", nth: 1, stale: admits,
		want: "a capability of a session ended through the first process is answered OK at the second process"},
	{name: "the first admits a capability of a session ended through the second", process: "first", method: "Check", after: "End", nth: 2, stale: admits,
		want: "a capability of a session ended through the second process is answered OK at the first process"},
	{name: "the second never learns of a key published as next", process: "second", method: "Keys", after: "PublishNext", nth: 1, stale: replays,
		want: "the second process does not publish the key published as next through the first within"},
	{name: "the second goes on signing with the key before the promotion", process: "second", method: "Issue", after: "Promote", nth: 1, stale: replays,
		want: "the second process does not sign with the key promoted through the first within"},
	{name: "the second still publishes a withdrawn key", process: "second", method: "Keys", after: "Withdraw", nth: 1, stale: replays,
		want: "the second process still publishes a withdrawn key, or admits what it signed, within"},
	{name: "the second still admits what a withdrawn key signed", process: "second", method: "Check", after: "Withdraw", nth: 1, stale: admits,
		want: "the second process still publishes a withdrawn key, or admits what it signed, within"},
	// The fourth review's: three pairs that passed the case, and the
	// process each belongs beside.
	{name: "the first reads a delegation from its own first reading of it", process: "first", method: "GetDelegation", stale: ownFirst,
		want: "a delegation revoked through the first process stands at the first"},
	{name: "the second reads a delegation from its own first reading of it", process: "second", method: "GetDelegation", stale: ownFirst,
		want: "a delegation revoked through the first process stands at the second"},
	{name: "the second checks a capability from its own first answer to it", process: "second", method: "Check", stale: ownFirst,
		want: "a capability whose role was revoked through the first process is answered OK by the second"},
	{name: "the second stops looking at the store for Check once the first stops", process: "second", method: "Check", after: "StopFirst", nth: 1, stale: frozen,
		want: "with the first process stopped, a capability whose role was revoked through the second is answered OK by the second on its next call"},
	{name: "the second replays what it issued once the first stops", process: "second", method: "Issue", after: "StopFirst", nth: 1, stale: replays,
		want: "with the first process stopped, the second refuses what it issued on a role granted through it"},
	// The fifth review's: a cache keyed by session and request passed for
	// GetDelegation and List, since every ask of either was made under a
	// session of its own; and so did one armed only once the first stops.
	{name: "the first keeps its reading of a delegation by session and request", process: "first", method: "GetDelegation", stale: ownFirstBySession,
		want: "a delegation revoked through the first process stands at the first, asked again under the session and by the request it was read standing with"},
	{name: "the second keeps its reading of a delegation by session and request", process: "second", method: "GetDelegation", stale: ownFirstBySession,
		want: "a delegation revoked through the first process stands at the second, asked again under the session and by the request it was read standing with"},
	{name: "the first keeps its listing by session and request", process: "first", method: "List", stale: ownFirstBySession,
		want: "is listed active by the first process, asked again under the session and by the request it was listed active with"},
	{name: "the second keeps its listing by session and request", process: "second", method: "List", stale: ownFirstBySession,
		want: "is listed active by the second process, asked again under the session and by the request it was listed active with"},
	{name: "the second keeps its reading of a delegation by session and request once the first stops", process: "second", method: "GetDelegation", after: "StopFirst", nth: 1, stale: ownFirstBySession,
		want: "with the first process stopped, a delegation revoked through the second stands at the second, asked again under the session and by the request it was read standing with"},
}

// Fixtures a host must not get past, and a pair that shares nothing.
var replicaMisuses = map[string]string{
	"a pair that shares no state":                                    "when the second process starts",
	"a fixture that names both a refusal and a replica":              "exactly one of Restart.SecondProcess",
	"a fixture that names neither":                                   "exactly one of Restart.SecondProcess",
	"a replica fixture that declares no bound on keys":               "Restart.ReplicaKeysWithin",
	"a replica fixture that declares a bound over what any host may": "over the 1m0s any host may declare",
	"a replica fixture that cannot stop the first process":           "Restart.StopFirst",
	"a replica that is the first process over again":                 "once the first process is stopped",
	// The fourth review's: the same host, whose StopFirst stops nothing, had
	// a second connection that went on answering and passed.
	"one process, a second connection to it, and a StopFirst that stops nothing": "Restart.StopFirst returned and 5s later the first process's connection still answers a call",
	// A fixture that closes its own connection for a stop shows nothing of
	// the process.
	"a StopFirst that closes the fixture's connection and stops no process": "Restart.StopFirst returned and 5s later the first process's connection still answers a call",
	// The fifth review's: everything asked of the second after the stop, it
	// answered from a copy of the store, and the case passed with the store
	// untouched. A process started over the store afterwards reads none of
	// it.
	"after the stop the second serves from a private copy of the store and writes the store nothing": "the second did not write it to the store they share",
	// A fixture that fails the one call the stop was read off. (One that
	// fails every call of the first connection is not told from a stop:
	// the README says so.)
	"one process, and a fixture that answers Unavailable for Keys alone on the first connection": "a process that is gone answers nothing at all",
}

// replicaPair is two connections to a host, watched: what was asked and
// answered through either, which the fault answers from.
type replicaPair struct {
	mu    sync.Mutex
	fault *replicaFault
	seen  map[string]int
	// stands is every capability seen issued or admitted, and by whom it
	// was issued.
	stands   map[string]string
	refusals map[string]error
	answers  map[string][]byte
	// calls counts what the pair has seen, in order; seenAt is that count
	// when an event happened, each time; sessions is every session opened,
	// by its bearer: where, and at which count.
	calls    int
	seenAt   map[string][]int
	sessions map[string]opened
	// own is each process's first answer to each question, for ownFirst.
	own map[string]ownAnswer
}

// ownAnswer is one answer a process gave: what it said, or the refusal.
type ownAnswer struct {
	kept []byte
	err  error
}

// opened is where and when a session was opened.
type opened struct {
	process string
	at      int
}

func (p *replicaPair) saw(event string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.happened(event)
}

// stopped is whether StopFirst was called.
func (p *replicaPair) stopped() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.seen["StopFirst"] > 0
}

// happened counts event. Caller holds mu.
func (p *replicaPair) happened(event string) {
	p.calls++
	p.seen[event]++
	p.seenAt[event] = append(p.seenAt[event], p.calls)
}

// armed is whether the fault applies to method asked of process now, under
// the session bearer names.
func (p *replicaPair) armed(process, method, bearer string) bool {
	f := p.fault
	if f == nil || f.method != method || (f.process != process && f.process != "both") || (f.after != "" && p.seen[f.after] < f.nth) {
		return false
	}
	if f.sessions == openedBefore {
		session, known := p.sessions[bearer]
		return known && f.after != "" && session.at < p.seenAt[f.after][f.nth-1]
	}
	return true
}

// keysDead is a connection that answers Unavailable for Keys alone, once
// told to.
type keysDead struct {
	grpc.ClientConnInterface
	dead atomic.Bool
}

func (k *keysDead) Invoke(ctx context.Context, method string, args, reply any, opts ...grpc.CallOption) error {
	if k.dead.Load() && strings.HasSuffix(method, "/Keys") {
		return status.Error(codes.Unavailable, "the fixture says so")
	}
	return k.ClientConnInterface.Invoke(ctx, method, args, reply, opts...)
}

// repointed is a connection a fixture can point at another process.
type repointed struct {
	mu    sync.Mutex
	inner grpc.ClientConnInterface
}

func (r *repointed) set(conn grpc.ClientConnInterface) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.inner = conn
}

func (r *repointed) Invoke(ctx context.Context, method string, args, reply any, opts ...grpc.CallOption) error {
	r.mu.Lock()
	inner := r.inner
	r.mu.Unlock()
	return inner.Invoke(ctx, method, args, reply, opts...)
}

func (r *repointed) NewStream(ctx context.Context, d *grpc.StreamDesc, method string, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	r.mu.Lock()
	inner := r.inner
	r.mu.Unlock()
	return inner.NewStream(ctx, d, method, opts...)
}

// watched is one process's connection, as the pair watches it.
type watched struct {
	grpc.ClientConnInterface
	pair    *replicaPair
	process string
}

func text(m proto.Message, field string) string {
	r := m.ProtoReflect()
	if fd := r.Descriptor().Fields().ByName(protoreflect.Name(field)); fd != nil && fd.Kind() == protoreflect.StringKind {
		return r.Get(fd).String()
	}
	return ""
}

// question is what a call asks, as the pair files its answer: the method,
// and what it is about.
func (w *watched) question(method string, request proto.Message) string {
	switch method {
	case "Issue":
		return method + " " + text(request, "audience")
	case "SignIn":
		return method + " " + text(request, "fixture_token")
	case "GetDelegation":
		return method + " " + text(request, "delegation_id")
	case "List", "Keys":
		return method + " at " + w.process
	}
	return method
}

// bySession files an answer by the process, the session and the request
// itself, byte for byte.
func bySession(process, bearer, method string, request proto.Message) string {
	raw, _ := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	return process + "|" + bearer + "|" + method + "|" + string(raw)
}

func (w *watched) Invoke(ctx context.Context, full string, args, reply any, opts ...grpc.CallOption) error {
	method := full[strings.LastIndex(full, "/")+1:]
	request, answer := args.(proto.Message), reply.(proto.Message)
	p := w.pair
	bearer := ""
	if md, ok := metadata.FromOutgoingContext(ctx); ok && len(md.Get("authorization")) > 0 {
		bearer = strings.TrimPrefix(md.Get("authorization")[0], "Bearer ")
	}
	p.mu.Lock()
	armed := p.armed(w.process, method, bearer)
	if armed {
		f, token := p.fault, text(request, "token")
		switch f.stale {
		case refusesForeignSession:
			if session, known := p.sessions[bearer]; known && session.process != w.process {
				p.mu.Unlock()
				return status.Error(codes.Unauthenticated, "this process opened no such session")
			}
		case admits:
			if _, stands := p.stands[token]; stands {
				p.mu.Unlock()
				return nil
			}
		case refusesForeign:
			if by, known := p.stands[token]; known && by != w.process {
				p.mu.Unlock()
				return status.Error(codes.Unauthenticated, "this process issued no such capability")
			}
		case lastRefusal:
			if err := p.refusals[w.process+" "+token]; err != nil {
				p.mu.Unlock()
				return err
			}
		case replays:
			if kept, ok := p.answers[w.question(method, request)]; ok {
				p.mu.Unlock()
				return proto.Unmarshal(kept, answer)
			}
		case ownFirst:
			if a, ok := p.own[w.process+"|"+w.question(method, request)+"|"+token]; ok {
				p.mu.Unlock()
				if a.err != nil {
					return a.err
				}
				return proto.Unmarshal(a.kept, answer)
			}
		case ownFirstBySession:
			if a, ok := p.own[bySession(w.process, bearer, method, request)]; ok {
				p.mu.Unlock()
				if a.err != nil {
					return a.err
				}
				return proto.Unmarshal(a.kept, answer)
			}
		case frozen:
			for _, process := range []string{"first", "second"} {
				if err := p.refusals[process+" "+token]; err != nil {
					p.mu.Unlock()
					return err
				}
			}
			if _, stands := p.stands[token]; stands {
				p.mu.Unlock()
				return nil
			}
		case absent:
			if text(request, "audience") == f.audience {
				p.mu.Unlock()
				return status.Errorf(codes.NotFound, "%s is not composed", f.audience)
			}
		}
	}
	p.mu.Unlock()
	err := w.ClientConnInterface.Invoke(ctx, full, args, reply, opts...)
	p.mu.Lock()
	defer p.mu.Unlock()
	if f := p.fault; f != nil && f.stale == ownFirst && f.method == method && (f.process == w.process || f.process == "both") {
		key := w.process + "|" + w.question(method, request) + "|" + text(request, "token")
		if _, ok := p.own[key]; !ok {
			first := ownAnswer{err: err}
			if err == nil {
				first.kept, _ = proto.Marshal(answer)
			}
			p.own[key] = first
		}
	}
	if f := p.fault; armed && f.stale == ownFirstBySession {
		first := ownAnswer{err: err}
		if err == nil {
			first.kept, _ = proto.Marshal(answer)
		}
		p.own[bySession(w.process, bearer, method, request)] = first
	}
	// What a stale process answers from is what stood before it went stale.
	if !armed {
		switch {
		case err != nil && method == "Check":
			p.refusals[w.process+" "+text(request, "token")] = err
		case err == nil && method == "Check":
			if _, known := p.stands[text(request, "token")]; !known {
				p.stands[text(request, "token")] = ""
			}
			delete(p.refusals, w.process+" "+text(request, "token"))
		case err == nil && method == "Issue":
			p.stands[text(answer, "token")] = w.process
		}
		if f := p.fault; err == nil && !(f != nil && f.method == method && f.after != "" && p.seen[f.after] >= f.nth) {
			if kept, merr := proto.Marshal(answer); merr == nil {
				p.answers[w.question(method, request)] = kept
			}
		}
	}
	if armed && err == nil && method == "List" {
		installations := answer.ProtoReflect().Descriptor().Fields().ByName("installations")
		list := answer.ProtoReflect().Mutable(installations).List()
		switch p.fault.stale {
		case dropsOne:
			list.Truncate(list.Len() - 1)
		case ahead, rewinds:
			for i := range list.Len() {
				inst := list.Get(i).Message()
				revision := inst.Descriptor().Fields().ByName("revision")
				next := inst.Get(revision).Uint() + 1
				if p.fault.stale == rewinds {
					next = 0
				}
				inst.Set(revision, protoreflect.ValueOfUint64(next))
			}
		}
	}
	if err == nil {
		p.happened(method)
		if method == "SignIn" {
			p.sessions[text(answer, "bearer")] = opened{process: w.process, at: p.calls}
		}
	}
	return err
}

// The replica case under one fault, or none: the child process of
// TestTheReplicaCaseFailsForEveryPropertyABrokenPairBreaks. It is skipped in
// any other run.
func TestAReplicaPairUnderOneFault(t *testing.T) {
	name, child := os.LookupEnv(replicaFaultEnvironment)
	if !child {
		t.Skip("run by TestTheReplicaCaseFailsForEveryPropertyABrokenPairBreaks, one fault a process")
	}
	pair := &replicaPair{seen: map[string]int{}, stands: map[string]string{}, refusals: map[string]error{}, answers: map[string][]byte{},
		seenAt: map[string][]int{}, sessions: map[string]opened{}, own: map[string]ownAnswer{}}
	for i, f := range replicaFaults {
		if f.name == name {
			pair.fault = &replicaFaults[i]
		}
	}
	if _, misuse := replicaMisuses[name]; pair.fault == nil && !misuse && name != "" {
		t.Fatalf("no such fault: %q", name)
	}
	o := testkit.NewOutliving(t)
	signer, verifier := testkit.NewRelease(t, "local")
	keys := map[string]crypto.PublicKey{signer.KeyID(): signer.Public()}
	host := servePinning(t, o, verifier, keys)
	descriptors, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "..", "..", "..", "libraries", "authority-client", "contract", "contract.binpb"))
	if err != nil {
		t.Fatal(err)
	}
	rotations := 0
	first := &watched{ClientConnInterface: host.conn, pair: pair, process: "first"}
	var answering grpc.ClientConnInterface = first
	restart := &conformance.RestartCase{
		WorkloadCredential: func(module, service string) string { return host.kit.ServiceCredential(t, module, service) },
		ReplicaKeysWithin:  300 * time.Millisecond,
		// The first face is taken down; the second, a server of its own
		// over the same state, goes on. The server is stopped and the
		// connection to it left open, as a host's fixture leaves it: the
		// case reads the stop off that connection.
		StopFirst: func(*testing.T) {
			host.server.Stop()
			pair.saw("StopFirst")
		},
		Uninstall: func(_ context.Context, id string) error {
			defer pair.saw("Uninstall")
			return host.kit.State.UninstallAsHost(id)
		},
		SingleUse: func(_ context.Context, audience string) (string, error) {
			defer pair.saw("SingleUse")
			return o.SingleUse(host.kit, "acme", "maya", audience, testkit.Scope("conformance.production", "read"))
		},
		// Two faces of one process: they decide alike because they are one,
		// which is what two replicas over one store must look like.
		// Asked a second time, after the stop, it answers one more face
		// over the same state: the process the case starts to read what the
		// second wrote with the first gone.
		Replica: func(t *testing.T) grpc.ClientConnInterface {
			if pair.stopped() {
				return &watched{ClientConnInterface: serving(t, host.kit, verifier, keys).conn, pair: pair, process: "later"}
			}
			second := &watched{ClientConnInterface: serving(t, host.kit, verifier, keys).conn, pair: pair, process: "second"}
			// Each process has read its keys once, as a process that
			// caches them has: what a stale one goes on answering.
			for _, process := range []*watched{first, second} {
				if _, err := authorityv1.NewAuthorityServiceClient(process).Keys(context.Background(), &authorityv1.KeysRequest{}); err != nil {
					t.Fatal(err)
				}
			}
			answering = second
			return second
		},
	}
	switch name {
	case "a pair that shares no state":
		restart.Replica = func(t *testing.T) grpc.ClientConnInterface {
			return servePinning(t, testkit.NewOutliving(t), verifier, keys).conn
		}
	case "a fixture that names both a refusal and a replica":
		restart.SecondProcess = func(*testing.T) error { return fmt.Errorf("refused") }
	case "a fixture that names neither":
		restart.Replica = nil
	case "a replica fixture that declares no bound on keys":
		restart.ReplicaKeysWithin = 0
	case "a replica fixture that declares a bound over what any host may":
		restart.ReplicaKeysWithin = conformance.ReplicaKeysCeiling + time.Second
	case "a replica fixture that cannot stop the first process":
		restart.StopFirst = nil
	case "one process, a second connection to it, and a StopFirst that stops nothing":
		restart.Replica = func(*testing.T) grpc.ClientConnInterface {
			return &watched{ClientConnInterface: host.conn, pair: pair, process: "second"}
		}
		restart.StopFirst = func(*testing.T) { pair.saw("StopFirst") }
	case "one process, and a fixture that answers Unavailable for Keys alone on the first connection":
		// Nothing is stopped; the fixture knows which call the case reads
		// the stop off, and fails that one.
		dead := &keysDead{ClientConnInterface: first.ClientConnInterface}
		first.ClientConnInterface = dead
		restart.Replica = func(*testing.T) grpc.ClientConnInterface {
			return &watched{ClientConnInterface: host.conn, pair: pair, process: "second"}
		}
		restart.StopFirst = func(*testing.T) { dead.dead.Store(true); pair.saw("StopFirst") }
	case "a StopFirst that closes the fixture's connection and stops no process":
		// Two connections to the one process; the first is closed.
		first.ClientConnInterface = serving(t, host.kit, verifier, keys).conn
		closing := first.ClientConnInterface.(*grpc.ClientConn)
		restart.Replica = func(*testing.T) grpc.ClientConnInterface {
			return &watched{ClientConnInterface: host.conn, pair: pair, process: "second"}
		}
		restart.StopFirst = func(*testing.T) { _ = closing.Close(); pair.saw("StopFirst") }
	case "after the stop the second serves from a private copy of the store and writes the store nothing":
		// The second's connection is repointed, at the stop, at a host over
		// copies of the journals; the store the pair shares hears nothing
		// more. A later process (Replica, asked again) starts over the
		// shared store.
		moved := &repointed{}
		replica := restart.Replica
		restart.Replica = func(t *testing.T) grpc.ClientConnInterface {
			conn := replica(t)
			if pair.stopped() {
				return conn
			}
			moved.set(conn)
			answering = moved
			return moved
		}
		restart.StopFirst = func(t *testing.T) {
			copyOf := func(j memstore.Journal) memstore.Journal {
				image, _, err := j.Load(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				c := &memstore.MemoryJournal{}
				if len(image) > 0 {
					c.Overwrite(image)
				}
				return c
			}
			private := &testkit.Outliving{Journal: copyOf(o.Journal), Admissions: copyOf(o.Admissions), Replay: o.Replay, Ring: o.Ring, Launcher: o.Launcher, Clock: o.Clock}
			moved.set(&watched{ClientConnInterface: servePinning(t, private, verifier, keys).conn, pair: pair, process: "second"})
			host.server.Stop()
			pair.saw("StopFirst")
		}
	case "a replica that is the first process over again":
		// A host one process serves, answering a second connection to it.
		restart.Replica = func(*testing.T) grpc.ClientConnInterface {
			return &watched{ClientConnInterface: host.conn, pair: pair, process: "second"}
		}
	}
	f := conformance.ProductionCase{
		// The first process, and after it is stopped whichever serves.
		Connect: func(*testing.T) grpc.ClientConnInterface {
			if pair.stopped() {
				return answering
			}
			return first
		},
		Descriptors: descriptors,
		Host: conformance.Fixture{
			Organization: "acme", AdminToken: "fixture-alex", ViewerToken: "fixture-maya",
			HostCoordinate: "local", HostDomain: "local",
			SignManifest: func(doc []byte) ([]byte, error) {
				// A withdrawal is the one delivery of the case that lists no workload.
				if m, err := solutionhost.ManifestFromVerified(doc); err == nil && m.Removed {
					defer pair.saw("withdrawal")
				} else if err == nil && m.Alias == "conformance-production-replica-late" {
					pair.saw("late page")
				}
				return solutionhost.SignEnvelope(doc, signer)
			},
			SignAuthority:      func(doc []byte) ([]byte, error) { return delivery.Sign(doc, signer.KeyID(), signer.Sign) },
			DeliveryCredential: func(module string) string { return host.kit.Credential(t, module) },
		},
		Keys: &conformance.KeyRotationCase{
			PublishNext: func(context.Context) (string, error) {
				defer pair.saw("PublishNext")
				rotations++
				key := testkit.NewSigningKey(t, fmt.Sprintf("replica-rotated-%d", rotations))
				return key.ID, o.Ring.PublishNext(key)
			},
			Promote: func(context.Context) error {
				defer pair.saw("Promote")
				return o.Ring.Promote()
			},
			Withdraw: func(_ context.Context, keyID string) error {
				defer pair.saw("Withdraw")
				return o.Ring.Withdraw(keyID)
			},
		},
		Restart: restart,
	}
	conformance.RunSecondProcessCase(t, f)
}

// The replica case fails for every property a broken pair breaks, and
// passes on a pair that is not broken. Each fault is one process of the
// pair answering one thing from what it knew before a change made through
// the other: a revocation, a suspension, a lift, a delegation's revocation,
// a spent capability, an uninstall, a page delivered or withdrawn, an ended
// session, a key published, promoted or withdrawn, a listing. Beside them: a
// pair that shares nothing, and the fixtures a host must not get past (both
// forms named, neither, no bound declared on keys). A property whose fault
// did not fail the case would be one the case does not assert.
func TestTheReplicaCaseFailsForEveryPropertyABrokenPairBreaks(t *testing.T) {
	if _, child := os.LookupEnv(replicaFaultEnvironment); child {
		t.Skip("this is the child process")
	}
	run := func(fault string) (string, error) {
		cmd := exec.Command(os.Args[0], "-test.run", "^TestAReplicaPairUnderOneFault$", "-test.count", "1", "-test.v")
		// A narrowed run of this binary: it claims nothing.
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(kv, "CONFORMANCE_REQUIRE_CLAIM=") && !strings.HasPrefix(kv, "CI=") {
				cmd.Env = append(cmd.Env, kv)
			}
		}
		cmd.Env = append(cmd.Env, replicaFaultEnvironment+"="+fault)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	t.Run("a pair that is not broken passes", func(t *testing.T) {
		t.Parallel()
		if out, err := run(""); err != nil || !strings.Contains(out, "--- PASS: TestAReplicaPairUnderOneFault") {
			t.Fatalf("two faces of one process fail the replica case, so no fault below proves anything: %v\n%s", err, out)
		}
	})
	type broken struct{ name, want string }
	var all []broken
	for _, f := range replicaFaults {
		all = append(all, broken{f.name, f.want})
	}
	for name, want := range replicaMisuses {
		all = append(all, broken{name, want})
	}
	for _, b := range all {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()
			out, err := run(b.name)
			if err == nil {
				t.Fatalf("the replica case passes on a pair where %s: it does not assert that property\n%s", b.name, out)
			}
			if !strings.Contains(out, b.want) {
				t.Fatalf("on a pair where %s the replica case fails, and not for that: want %q in\n%s", b.name, b.want, out)
			}
		})
	}
}
