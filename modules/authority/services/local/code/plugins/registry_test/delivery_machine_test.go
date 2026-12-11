// The invariant of what a start serves, driven as a state machine: whatever
// sequence of deliveries, cuts, refused replays, withdrawals, key rotations,
// profile changes and restarts a host goes through, no process serves a
// module the core holds unless that process read it again (state,
// unread.go). Run with every go test, on journals in the process.
//
// What the machine asks, after EVERY step and not only after a start:
//   - whether the module is served is read off the core, from what a check
//     of a capability the host itself signed for the module answers
//     (testkit.Outliving.CheckAt): a made-up token is told nothing of a
//     module the host does not serve, and reads nothing;
//   - a module served that was not served before the step has, among the
//     kept records, the delivery composing the generation the core holds,
//     signed by a release key this process pins: a delivery that failed
//     leaves no module served on a record under a key the process does not
//     pin, whatever it verified itself (the next start would refuse it);
//   - a module whose withdrawal was admitted and kept is served no more,
//     whether or not the core has taken the withdrawal yet;
//   - a process with no delivery trust serves no delivered module; none
//     serves the reading an older binary left, or a module held in-process
//     that the run does not list;
//   - what the host's own gate refuses, the core refuses, and its workload
//     is not verified; a workload no delivery lists is never verified;
//   - after a start: the module can be withdrawn, and another module,
//     sign-in and the kill switches are served.
//
// A cut is counted from where it is made (memstore.MemoryJournal.FailFrom):
// counted on the journal's own counter, a cut that followed a cut refused
// its first commit, and three of the fixed sequences below never built the
// records they describe.
package registry_test

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity/native"

	"gateway/pkg/business/testkit"
	compositionv1 "gateway/pkg/gen/host/composition/v1"
)

const machineModule = "conformance-production-narrowed"

type stepKind int

const (
	deliverNext  stepKind = iota // the generation after the newest delivered
	deliverAgain                 // one already delivered, again
	withdrawNext
	restart // the process ends and another starts
)

// step is one thing that happens to a host's deliveries of one module.
type step struct {
	kind stepKind
	// generation is the one delivered again.
	generation uint64
	// cut is the commit of the delivery the store refuses from; zero cuts
	// nothing.
	cut int
	// listed is whether the next start's composition states the in-process
	// profile the module declares.
	listed bool
	// trust is whether the start has its delivery trust.
	trust bool
	// key is the release key that signs the delivery: 0 or 1.
	key int
	// pins are the release keys the start pins, as bits: 1, 2 or 3. Zero
	// on a start with trust is both.
	pins int
	// plain is a next generation delivered with no authority document.
	plain bool
	// startCut is the commit of the start itself the store refuses from;
	// zero cuts nothing.
	startCut int
}

func (s step) String() string {
	switch s.kind {
	case deliverNext:
		return fmt.Sprintf("deliver the next generation (key %d, authority document %v), cut at commit %d", s.key, !s.plain, s.cut)
	case deliverAgain:
		return fmt.Sprintf("deliver generation %d again (key %d), cut at commit %d", s.generation, s.key, s.cut)
	case withdrawNext:
		return fmt.Sprintf("withdraw (key %d), cut at commit %d", s.key, s.cut)
	}
	return fmt.Sprintf("restart (trust=%v, profile listed=%v, pins=%b, the start cut at commit %d)", s.trust, s.listed, s.pins, s.startCut)
}

// machine is one host driven through steps, and what was asked of it.
type machine struct {
	t       *testing.T
	o       *testkit.Outliving
	signers [2]*solutionhost.InMemorySigner
	// host is the process serving when it started with its trust; kit is
	// the process serving either way.
	host *served
	kit  *testkit.Kit
	// pins are those of the serving process, zero with no trust; lastPin
	// those of the last start that had its trust.
	pins, lastPin int
	// newest is the highest generation ever delivered or withdrawn at.
	newest uint64
	// plain is the form each generation was delivered in; tombs are the
	// generations a withdrawal was sent at.
	plain map[uint64]bool
	tombs map[uint64]bool
	done  []string
	// orphan and norecord say the machine reached the two states of the
	// records a start must not decide from: the core holds a generation no
	// kept record composes, and the core holds the module and no kept
	// record names it at all (the third review's).
	orphan, norecord bool
	// failed is the first thing that did not hold, with the steps before it.
	failed string
	// wasServed is whether the serving process served the module after the
	// step before; sentGen the generation this step delivered under a key
	// the process pins (the process verified those bytes itself).
	wasServed bool
	sentGen   uint64
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	m := &machine{t: t, o: testkit.NewOutliving(t), plain: map[uint64]bool{}, tombs: map[uint64]bool{}}
	m.signers = [2]*solutionhost.InMemorySigner{testkit.NewReleaseKey(t, "release-a"), testkit.NewReleaseKey(t, "release-b")}
	m.o.Launcher.Declare(testkit.ServiceWorkload(machineModule, "ghost"))
	t.Cleanup(m.stopServing)
	m.start(step{trust: true, listed: true, pins: 3})
	return m
}

func (m *machine) trustOf(pins int) (*solutionhost.Verifier, map[string]crypto.PublicKey) {
	var signers []*solutionhost.InMemorySigner
	for i, s := range m.signers {
		if pins&(1<<i) != 0 {
			signers = append(signers, s)
		}
	}
	return testkit.Pinning(m.t, "local", signers...)
}

// failf records the first thing that did not hold; the machine goes on, so
// a sequence is reported once, with every step that led to it.
func (m *machine) failf(format string, args ...any) {
	if m.failed == "" {
		m.failed = fmt.Sprintf("%s\nafter:\n  %s", fmt.Sprintf(format, args...), strings.Join(m.done, "\n  "))
	}
}

func (m *machine) stopServing() {
	if m.host != nil {
		m.host.stop()
	}
	if m.kit != nil {
		m.kit.Issuer.ReleaseAdmissions()
		m.kit.State.Close()
	}
	m.host, m.kit = nil, nil
}

var errCut = errors.New("the store refused the commit")

func (m *machine) journal() *memstore.MemoryJournal { return m.o.Journal.(*memstore.MemoryJournal) }

func (m *machine) start(s step) {
	m.stopServing()
	m.o.Stop()
	m.o.Enforcement = nil
	if s.listed {
		m.o.Enforcement = map[string]string{machineModule: domain.EnforcementInProcess}
	}
	m.journal().FailFrom(s.startCut, errCut)
	k, err := m.o.BootBeside(m.t)
	if err != nil {
		// The process died in its start; the next one starts whole.
		m.journal().FailFrom(0, nil)
		m.done = append(m.done, "  (that start failed: "+err.Error()+"; the next starts)")
		if k, err = m.o.BootBeside(m.t); err != nil {
			m.t.Fatalf("a start after a failed one: %v", err)
		}
	}
	m.kit, m.pins, m.wasServed = k, 0, false
	if s.trust {
		pins := s.pins
		if pins == 0 {
			pins = 3
		}
		verifier, keys := m.trustOf(pins)
		m.host = serving(m.t, k, verifier, keys)
		m.pins, m.lastPin = pins, pins
	}
	m.journal().FailFrom(0, nil)
}

func (m *machine) send(key int, generation uint64, removed, plain bool) error {
	signer := m.signers[key]
	req := &compositionv1.ApplyManifestRequest{Credential: m.host.kit.Credential(m.t, machineModule)}
	if removed || plain {
		payload, envelope := carried(m.t, signer, machineModule, generation, removed)
		req.Carrier = &compositionv1.SignedManifestV1{Document: payload, Envelope: envelope}
	} else {
		payload, envelope, document, signed := inProcessDelivery(m.t, signer, machineModule, generation)
		req.Carrier = &compositionv1.SignedManifestV1{Document: payload, Envelope: envelope}
		req.Authority = &compositionv1.SignedManifestV1{Document: document, Envelope: signed}
	}
	_, err := compositionv1.NewCompositionServiceClient(m.host.conn).ApplyManifest(context.Background(), req)
	return err
}

// do makes one step happen, and asks the invariant of the process serving
// after it. A delivery or a withdrawal the host refuses is part of the
// machine, not a failure of it.
func (m *machine) do(s step) {
	m.done = append(m.done, s.String())
	if s.kind == restart {
		// What the store holds is an older binary's reading of the module,
		// which a start that reads the delivery again narrows.
		if composed, ok := m.kit.State.Module(machineModule); ok {
			marked := false
			for _, kind := range composed.ResourceKinds {
				marked = marked || kind.GetResourceKind() == olderReading
			}
			if !marked {
				composed.ResourceKinds = append(composed.ResourceKinds, testkit.Scope(olderReading, "read"))
				if err := m.kit.State.HoldComposed(composed); err != nil {
					m.t.Fatalf("holding an older reading: %v", err)
				}
			}
		}
		m.start(s)
		m.holds("the start", true)
		return
	}
	if m.host == nil {
		return // a start with no trust admits no delivery
	}
	m.journal().FailFrom(s.cut, errCut)
	var err error
	m.sentGen = 0
	pinned := m.pins&(1<<s.key) != 0
	switch s.kind {
	case deliverNext:
		m.newest++
		m.plain[m.newest] = s.plain
		err = m.send(s.key, m.newest, false, s.plain)
		if pinned {
			m.sentGen = m.newest
		}
	case deliverAgain:
		if s.generation >= 1 && s.generation <= m.newest && !m.tombs[s.generation] {
			err = m.send(s.key, s.generation, false, m.plain[s.generation])
			if pinned {
				m.sentGen = s.generation
			}
		}
	case withdrawNext:
		m.newest++
		m.tombs[m.newest] = true
		err = m.send(s.key, m.newest, true, false)
	}
	m.journal().FailFrom(0, nil)
	if err != nil {
		msg := err.Error()
		if len(msg) > 160 {
			msg = msg[:160]
		}
		m.done = append(m.done, "  -> "+msg)
	}
	m.holds(s.String(), false)
}

// holds is the invariant, asked of the process serving, after a step.
func (m *machine) holds(after string, started bool) {
	ctx := context.Background()
	k := m.kit
	if started {
		// Everything else is served: another module, sign-in, a kill switch.
		if err := k.State.RefusedModule("records"); err != nil {
			m.failf("[%s] a module no delivery composed is refused: %v", after, err)
		}
		if _, err := k.PersonIssue(m.t, "maya", "records"); err != nil {
			m.failf("[%s] a person is issued nothing at a module no delivery composed: %v", after, err)
		}
		subject := authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "remi", Organization: "acme", Reason: "the kill switches are served"}
		if _, err := k.State.Service().SuspendAsHost(ctx, "operator", subject); err != nil {
			m.failf("[%s] a kill switch is not served: %v", after, err)
		}
		if _, err := k.State.Service().ResumeAsHost(ctx, "operator", subject); err != nil {
			m.failf("[%s] a kill switch is not lifted: %v", after, err)
		}
	}
	composed, ok := k.State.Module(machineModule)
	if !ok {
		m.wasServed = false
		return
	}
	kept, err := k.State.KeptDeliveries()
	if err != nil {
		m.failf("[%s] the kept deliveries do not read: %v", after, err)
		return
	}
	named, at := false, false
	var signer string
	for _, record := range kept {
		for _, module := range record.Modules {
			named = named || module == machineModule
		}
		if held, found := record.At(machineModule, composed.Generation); found {
			at, signer = true, held.Carrier.Signer().KeyID
		}
	}
	// A withdrawal admitted is terminal, applied or not: where the core has
	// not taken it yet (the store refused that commit), the module is still
	// composed and must not be served meanwhile.
	withdrawn := false
	for _, record := range kept {
		if latest, err := record.Latest.Carrier.Manifest(); err == nil && latest.Removed && latest.Alias == machineModule {
			withdrawn = true
		}
	}
	m.orphan = m.orphan || !at
	m.norecord = m.norecord || !named
	// Served or not, as the core answers a capability the host signed.
	why := m.o.CheckAt(m.t, k, machineModule)
	serves := !testkit.NotServed(why)
	refusal := k.State.RefusedModule(machineModule)
	older := false
	for _, kind := range composed.ResourceKinds {
		older = older || kind.GetResourceKind() == olderReading
	}
	if serves {
		switch {
		case withdrawn:
			m.failf("[%s] the module is served at generation %d after its withdrawal was admitted and kept: the core has not taken the withdrawal, and nothing holds the module meanwhile", after, composed.Generation)
		case refusal != nil:
			m.failf("[%s] the host refuses the module (%v) and the core serves it: a check of a capability at it answers %v", after, refusal, why)
		case older:
			m.failf("[%s] the module is served at generation %d as the older binary read it: the core never read it again in this process", after, composed.Generation)
		case composed.Enforcement == domain.EnforcementInProcess && m.o.Enforcement == nil:
			m.failf("[%s] the module is served under the in-process profile, which this run does not list", after)
		case m.pins == 0:
			m.failf("[%s] a process with no delivery trust serves the module, which the core holds at generation %d and nothing read again", after, composed.Generation)
		case m.wasServed:
			// Served before this step by this process, which read it then.
		case !at && m.sentGen != composed.Generation:
			m.failf("[%s] the module is served at generation %d, which it was not before this step, and no kept record composes that generation", after, composed.Generation)
		default:
			pinned := false
			for i, s := range m.signers {
				pinned = pinned || (m.pins&(1<<i) != 0 && s.KeyID() == signer)
			}
			if !pinned {
				m.failf("[%s] the module is served at generation %d, whose kept delivery is signed by %s, which this process does not pin (pins=%b)", after, composed.Generation, signer, m.pins)
			}
		}
	}
	m.wasServed = serves
	if _, err := k.State.VerifyWorkload(ctx, k.Credential(m.t, machineModule)); err == nil {
		if !serves {
			m.failf("[%s] the module's workload is verified while the core refuses the module (%v)", after, why)
		}
		if refusal != nil {
			m.failf("[%s] the module is refused (%v) and its workload is verified", after, refusal)
		}
	}
	ghost, err := k.Launcher.Issue(native.Subject{Workload: testkit.ServiceWorkload(machineModule, "ghost"), Container: "ghost"}, testkit.Audience)
	if err != nil {
		m.t.Fatal(err)
	}
	if _, err := k.State.VerifyWorkload(ctx, ghost); err == nil {
		m.failf("[%s] a workload no delivery lists is verified", after)
	}
	if started {
		m.withdrawable(after)
	}
}

// withdrawable holds that whatever the store holds of the module can be
// withdrawn: on a copy of the store, by a start with its trust (the pins of
// the last start that had it), with a withdrawal after every generation
// delivered. It leaves the machine's own store as it is.
func (m *machine) withdrawable(after string) {
	image, _, err := m.journal().Load(context.Background())
	if err != nil {
		m.t.Fatal(err)
	}
	journal := &memstore.MemoryJournal{}
	journal.Overwrite(image)
	clone := &testkit.Outliving{Journal: journal, Admissions: &memstore.MemoryJournal{}, Replay: m.o.Replay, Ring: m.o.Ring, Launcher: m.o.Launcher, Clock: m.o.Clock, Enforcement: m.o.Enforcement}
	k, err := clone.BootBeside(m.t)
	if err != nil {
		m.failf("[%s] a copy of the store does not start: %v", after, err)
		return
	}
	defer func() { k.Issuer.ReleaseAdmissions(); k.State.Close() }()
	verifier, keys := m.trustOf(m.lastPin)
	host := serving(m.t, k, verifier, keys)
	defer host.stop()
	if _, composed := k.State.Module(machineModule); !composed {
		return // a withdrawal admitted before was finished by this start
	}
	key := 0
	if m.lastPin&1 == 0 {
		key = 1
	}
	err = m.anyWithdrawal(func(at uint64) error {
		payload, envelope := carried(m.t, m.signers[key], machineModule, at, true)
		_, err := compositionv1.NewCompositionServiceClient(host.conn).ApplyManifest(context.Background(), &compositionv1.ApplyManifestRequest{
			Carrier: &compositionv1.SignedManifestV1{Document: payload, Envelope: envelope}, Credential: k.Credential(m.t, machineModule)})
		return err
	})
	if err != nil {
		m.failf("[%s] the module the core holds cannot be withdrawn: %v", after, err)
		return
	}
	if _, composed := k.State.Module(machineModule); composed {
		m.failf("[%s] the module was withdrawn and is still composed", after)
	}
}

// endLive holds that the process serving, when it has its trust, takes a
// withdrawal of the module too.
func (m *machine) endLive() {
	if m.host == nil || m.failed != "" {
		return
	}
	if _, composed := m.kit.State.Module(machineModule); !composed {
		return
	}
	key := 0
	if m.pins&1 == 0 {
		key = 1
	}
	m.done = append(m.done, "withdraw, of the process serving")
	if err := m.anyWithdrawal(func(at uint64) error { return m.send(key, at, true, false) }); err != nil {
		m.failf("the process serving refuses the withdrawal of a module the core holds: %v", err)
		return
	}
	if _, composed := m.kit.State.Module(machineModule); composed {
		m.failf("the module was withdrawn of the process serving and is still composed")
	}
}

// anyWithdrawal sends a withdrawal after every generation delivered and,
// where the binding answers that a withdrawal was admitted before, that
// withdrawal again (its replay finishes it).
func (m *machine) anyWithdrawal(send func(at uint64) error) error {
	err := send(m.newest + 1)
	if err == nil || !strings.Contains(err.Error(), "was withdrawn") {
		return err
	}
	for at := range m.tombs {
		if send(at) == nil {
			return nil
		}
	}
	return err
}

// end is how every sequence ends: the next two starts hold, with trust and
// without. It answers what did not hold, or "".
func (m *machine) end() string {
	if m.failed == "" {
		m.do(step{kind: restart, trust: true, listed: true, pins: 3})
		m.do(step{kind: restart, trust: false, listed: true})
	}
	return m.failed
}

// The sequence the third review found, step for step, and its two variants.
// Generation 1 is delivered whole; generations 2 and 3 are each cut before
// the core's commit, so the record is "3, unapplied, replacing 2" and the
// record of generation 1, which the core holds, is gone. A run whose core
// refuses both (it does not list the profile they declare) receives a
// replay of 3 and then of 2: both refused, and the host, deciding from its
// records, dropped the last one. The next start then knew of no delivery of
// a module the core still held at generation 1, and served it.
var machineFixed = map[string][]step{
	"two cut admissions, both replays refused newest first, then a start": {
		{kind: deliverNext}, {kind: restart, trust: true, listed: true},
		{kind: deliverNext, cut: 2}, {kind: restart, trust: true, listed: true},
		{kind: deliverNext, cut: 2}, {kind: restart, trust: true, listed: false},
		{kind: deliverAgain, generation: 3}, {kind: deliverAgain, generation: 2},
		{kind: restart, trust: true, listed: true}, {kind: restart, trust: false, listed: true},
	},
	"the same with no restart between the cuts": {
		{kind: deliverNext}, {kind: deliverNext, cut: 2}, {kind: deliverNext, cut: 2},
		{kind: restart, trust: true, listed: false},
		{kind: deliverAgain, generation: 3}, {kind: deliverAgain, generation: 2},
		{kind: restart, trust: true, listed: true}, {kind: restart, trust: false, listed: true},
	},
	"the same with one refused replay a process": {
		{kind: deliverNext}, {kind: restart, trust: true, listed: true},
		{kind: deliverNext, cut: 2}, {kind: restart, trust: true, listed: true},
		{kind: deliverNext, cut: 2}, {kind: restart, trust: true, listed: false},
		{kind: deliverAgain, generation: 3}, {kind: restart, trust: true, listed: false},
		{kind: deliverAgain, generation: 2}, {kind: restart, trust: true, listed: true},
		{kind: restart, trust: false, listed: true},
	},
	// Oldest first, the replay of 2 is answered as stale (the binding stands
	// at 3) and drops nothing; the replay of 3 puts the binding back to 2;
	// only 2 sent once more drops the last record. Without that third
	// replay the sequence never left the core holding a module no record
	// names, and held nothing a start deciding from the records got wrong.
	"the same, replays oldest first, the older one sent again": {
		{kind: deliverNext}, {kind: deliverNext, cut: 2}, {kind: deliverNext, cut: 2},
		{kind: restart, trust: true, listed: false},
		{kind: deliverAgain, generation: 2}, {kind: deliverAgain, generation: 3}, {kind: deliverAgain, generation: 2},
		{kind: restart, trust: true, listed: true}, {kind: restart, trust: false, listed: true},
	},
	// Three cut admissions in a row, and no whole one: the first is cut at
	// its last commit (the core took generation 1, and its record was never
	// marked applied), the next two before the core took them. The store
	// keeps one admission behind the newest, so the record of generation 1
	// is gone at the next start and both replays, refused, drop the rest.
	// (Cut each at its last commit, as this case once read, the core holds
	// the newest generation and its record is never dropped: that sequence
	// passed whatever a start decided from.)
	"three cut admissions in a row, the first at its last commit and two before the core took them": {
		{kind: deliverNext, cut: 3}, {kind: deliverNext, cut: 2}, {kind: deliverNext, cut: 2},
		{kind: restart, trust: true, listed: false},
		{kind: deliverAgain, generation: 3}, {kind: deliverAgain, generation: 2},
		{kind: restart, trust: true, listed: true}, {kind: restart, trust: false, listed: false},
	},
	// The form that case had before, kept beside it: three admissions each
	// cut at its last commit, and all three sent again. It holds what it
	// always held (every generation the core took unmarked, replayed newest
	// first under a run that refuses each), and reaches neither state of
	// the records, since the core holds the newest generation and that
	// record is never dropped: it is not asked to.
	machineLastCommit: {
		{kind: deliverNext, cut: 3}, {kind: deliverNext, cut: 3}, {kind: deliverNext, cut: 3},
		{kind: restart, trust: true, listed: false},
		{kind: deliverAgain, generation: 3}, {kind: deliverAgain, generation: 2}, {kind: deliverAgain, generation: 1},
		{kind: restart, trust: true, listed: true}, {kind: restart, trust: false, listed: false},
	},
	// Not about the records a start decides from: a withdrawal is admitted
	// for good, and the start that follows finishes it, trust or no trust.
	machineWithdrawal + ", then a start with no trust": {
		{kind: deliverNext}, {kind: withdrawNext, cut: 2}, {kind: restart, trust: false, listed: true}, {kind: restart, trust: true, listed: true},
	},
}

const machineWithdrawal = "a withdrawal cut before the core took it"

const machineLastCommit = "three cut admissions in a row, each at its last commit"

// machineSeeds is how many sequences of each generator run, by default and
// as AUTHORITY_MACHINE_SEEDS asks (a search runs thousands).
func machineSeeds(byDefault int) int {
	if n, err := strconv.Atoi(os.Getenv("AUTHORITY_MACHINE_SEEDS")); err == nil && n > 0 {
		return n
	}
	return byDefault
}

// No process serves a module the core holds unless it read it again,
// whatever came before. Three sets of sequences:
//
//   - the fixed ones, found by review, each of which is required to build
//     the records it describes (the core holding a generation no kept record
//     composes, or no record naming the module) and not only to pass;
//   - 120 seeded ones, drawn as they always were: deliveries, deliveries
//     again (newest first and oldest first) and withdrawals, each whole or
//     cut at any of its commits, across starts with and without trust,
//     under a composition that lists the module's profile or does not;
//   - guided ones, which walk toward the states review found on purpose
//     (admissions cut before the core took them, a start whose core refuses
//     their replays, the replays in any order, some under the other release
//     key, starts that pin one key or are themselves cut) and then go on at
//     random. The plain seeds reach "no record names the module" in none of
//     their sequences, which is why review found it and they did not; the
//     guided ones are required to reach both states, so a generator that
//     stops reaching them fails instead of passing for nothing.
func TestNoStartServesAModuleTheCoreHoldsUnlessThisProcessReadItAgain(t *testing.T) {
	for name, steps := range machineFixed {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			for _, s := range steps {
				m.do(s)
			}
			if failed := m.end(); failed != "" {
				t.Fatal(failed)
			}
			// Each sequence about the records builds the records it
			// describes, or it passes for nothing (as three of them did
			// while a cut that followed a cut was cut at its first commit).
			if !strings.HasPrefix(name, machineWithdrawal) && name != machineLastCommit && !(m.orphan && m.norecord) {
				t.Fatalf("the sequence left the core holding a generation no kept record composes: %v, and the module with no record naming it: %v; it is here to reach both", m.orphan, m.norecord)
			}
		})
	}
	// Each seed a subtest of its own, as they always were: one that fails is
	// named and run alone (-run '/seed_17$').
	const sequences, length = 120, 14
	for seed := uint64(1); seed <= sequences; seed++ {
		t.Run(fmt.Sprintf("seed %d", seed), func(t *testing.T) {
			r := rand.New(rand.NewPCG(seed, 0x1a7e))
			m := newMachine(t)
			for range length {
				s := step{cut: []int{0, 0, 1, 2, 2, 3, 3}[r.IntN(7)], trust: r.IntN(3) != 0, listed: r.IntN(3) != 0}
				switch r.IntN(10) {
				case 0, 1, 2:
					s.kind = deliverNext
				case 3, 4, 5:
					s.kind = deliverAgain
					// Newest first, oldest first, or any.
					s.generation = []uint64{m.newest, m.newest - 1, 1, 2, uint64(r.IntN(4))}[r.IntN(5)]
				case 6:
					s.kind = withdrawNext
				default:
					s.kind = restart
				}
				m.do(s)
			}
			if failed := m.end(); failed != "" {
				t.Fatal(failed)
			}
		})
	}
	t.Run("guided", func(t *testing.T) {
		seeds := machineSeeds(150)
		var orphan, norecord, failures int
		for seed := 1; seed <= seeds; seed++ {
			r := rand.New(rand.NewPCG(uint64(seed), 0xfeed))
			m := newMachine(t)
			anyRestart := func(listed bool) step {
				return step{kind: restart, trust: r.IntN(6) != 0, listed: listed, pins: []int{3, 3, 3, 1, 2}[r.IntN(5)], startCut: []int{0, 0, 0, 1, 2, 3, 4}[r.IntN(7)]}
			}
			var steps []step
			// Some generations delivered whole, or cut at the last commit.
			for range r.IntN(3) {
				steps = append(steps, step{kind: deliverNext, key: r.IntN(2), plain: r.IntN(8) == 0, cut: []int{0, 0, 0, 3}[r.IntN(4)]})
				if r.IntN(3) == 0 {
					steps = append(steps, step{kind: restart, trust: true, listed: true, pins: 3})
				}
			}
			// One to three admissions in a row the core never took.
			for range 1 + r.IntN(3) {
				steps = append(steps, step{kind: deliverNext, key: r.IntN(2), cut: []int{2, 2, 2, 3}[r.IntN(4)]})
				if r.IntN(3) == 0 {
					steps = append(steps, step{kind: restart, trust: true, listed: r.IntN(4) != 0, pins: 3})
				}
			}
			// A start whose core, most often, refuses their replays.
			steps = append(steps, step{kind: restart, trust: true, listed: r.IntN(5) == 0, pins: 3})
			for _, s := range steps {
				m.do(s)
			}
			// The replays, in any order, some under the other key, a start
			// between some.
			for _, g := range r.Perm(int(m.newest)) {
				if m.failed != "" {
					break
				}
				m.do(step{kind: deliverAgain, generation: uint64(g + 1), key: r.IntN(2), cut: []int{0, 0, 0, 0, 1, 2, 3}[r.IntN(7)]})
				if r.IntN(4) == 0 {
					m.do(anyRestart(r.IntN(3) == 0))
				}
			}
			// Then anything.
			for range 8 {
				if m.failed != "" {
					break
				}
				s := step{cut: []int{0, 0, 0, 1, 2, 2, 3}[r.IntN(7)], key: r.IntN(2)}
				switch r.IntN(12) {
				case 0, 1:
					s.kind = deliverNext
				case 2, 3, 4, 5:
					s.kind = deliverAgain
					s.generation = uint64(1 + r.IntN(int(m.newest)+1))
				case 6:
					s.kind = withdrawNext
				default:
					s = anyRestart(r.IntN(3) != 0)
				}
				m.do(s)
			}
			m.endLive()
			if failed := m.end(); failed != "" {
				if failures++; failures <= 4 {
					t.Errorf("seed %d: %s", seed, failed)
				}
			}
			if m.orphan {
				orphan++
			}
			if m.norecord {
				norecord++
			}
			m.stopServing()
		}
		t.Logf("%d guided sequences: %d left the core holding a generation no kept record composes, %d left it holding the module with no record naming it, %d did not hold", seeds, orphan, norecord, failures)
		if orphan == 0 || norecord == 0 {
			t.Fatalf("the guided sequences no longer reach the states they are here for: %d left the core holding a generation no kept record composes, %d the module with no record naming it", orphan, norecord)
		}
	})
}
