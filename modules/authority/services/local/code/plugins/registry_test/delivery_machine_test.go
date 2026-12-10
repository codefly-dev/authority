// The invariant of what a start serves, driven as a state machine: whatever
// sequence of deliveries, cuts, refused replays, withdrawals, profile
// changes and restarts a host goes through, no start serves a module the
// core holds unless this process read it again (state, unread.go). Run with
// every go test, on journals in the process.
package registry_test

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	"github.com/codefly-dev/authority/libraries/solutionhost/go"

	"gateway/pkg/business/testkit"
)

// step is one thing that happens to a host's deliveries of one module.
type step struct {
	kind stepKind
	// generation is the one delivered, delivered again or withdrawn at:
	// zero is "the next one" for a delivery and a withdrawal.
	generation uint64
	// cut is the commit of the delivery the store refuses from; zero cuts
	// nothing.
	cut int
	// listed is whether the next start's composition states the in-process
	// profile the module declares.
	listed bool
	// trust is whether the start has its delivery trust.
	trust bool
}

type stepKind int

const (
	deliverNext  stepKind = iota // the generation after the newest delivered
	deliverAgain                 // one already delivered, again
	withdrawNext
	restart // the process ends and another starts
)

func (s step) String() string {
	switch s.kind {
	case deliverNext:
		return fmt.Sprintf("deliver the next generation, cut at commit %d", s.cut)
	case deliverAgain:
		return fmt.Sprintf("deliver generation %d again, cut at commit %d", s.generation, s.cut)
	case withdrawNext:
		return fmt.Sprintf("withdraw, cut at commit %d", s.cut)
	}
	return fmt.Sprintf("restart (trust=%v, profile listed=%v)", s.trust, s.listed)
}

// machine is one host driven through steps, and what was asked of it.
type machine struct {
	t        *testing.T
	o        *testkit.Outliving
	signer   *solutionhost.InMemorySigner
	verifier *solutionhost.Verifier
	// host is the process serving when it started with its trust; kit is
	// the process serving either way.
	host *served
	kit  *testkit.Kit
	// newest is the highest generation ever delivered or withdrawn at.
	newest uint64
	done   []string
}

const machineModule = "conformance-production-narrowed"

func newMachine(t *testing.T) *machine {
	t.Helper()
	m := &machine{t: t, o: testkit.NewOutliving(t)}
	m.o.Enforcement = map[string]string{machineModule: domain.EnforcementInProcess}
	m.signer, m.verifier = testkit.NewRelease(t, "local")
	m.host = serve(t, m.o, m.signer, m.verifier)
	m.kit = m.host.kit
	return m
}

func (m *machine) failf(format string, args ...any) {
	m.t.Helper()
	m.t.Fatalf("%s\nafter:\n  %s", fmt.Sprintf(format, args...), strings.Join(m.done, "\n  "))
}

// do makes one step happen. A delivery or a withdrawal the host refuses is
// part of the machine, not a failure of it.
func (m *machine) do(s step) {
	m.t.Helper()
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
					m.failf("holding an older reading: %v", err)
				}
			}
		}
		if m.host != nil {
			m.host.stop()
		}
		m.o.Enforcement = nil
		if s.listed {
			m.o.Enforcement = map[string]string{machineModule: domain.EnforcementInProcess}
		}
		if s.trust {
			m.host = serve(m.t, m.o, m.signer, m.verifier)
			m.kit = m.host.kit
		} else {
			m.host, m.kit = nil, m.o.Boot(m.t)
		}
		m.holds(s)
		return
	}
	if m.host == nil {
		return // a start with no trust admits no delivery
	}
	journal := m.o.Journal.(*memstore.MemoryJournal)
	if s.cut > 0 {
		down := errors.New("the store refused the commit")
		journal.FailOn = func(n int) error {
			if n >= s.cut {
				return down
			}
			return nil
		}
	}
	switch s.kind {
	case deliverNext:
		m.newest++
		_ = deliverInProcess(m.t, m.host, m.signer, machineModule, m.newest)
	case deliverAgain:
		if s.generation >= 1 && s.generation <= m.newest {
			_ = deliverInProcess(m.t, m.host, m.signer, machineModule, s.generation)
		}
	case withdrawNext:
		m.newest++
		_ = deliver(m.t, m.host, m.signer, machineModule, m.newest, true)
	}
	journal.FailOn = nil
}

// holds is the invariant, asked of the process that just started.
func (m *machine) holds(started step) {
	m.t.Helper()
	ctx := context.Background()
	k := m.kit
	if composed, ok := k.State.Module(machineModule); ok {
		refusal := k.State.RefusedModule(machineModule)
		older := false
		for _, kind := range composed.ResourceKinds {
			older = older || kind.GetResourceKind() == olderReading
		}
		switch {
		case refusal == nil && !started.trust:
			m.failf("a start with no delivery trust serves the module, which the core holds at generation %d and nothing read again", composed.Generation)
		case refusal == nil && older:
			m.failf("a start serves the module at generation %d as the older binary read it: the core never read it again in this process", composed.Generation)
		case refusal != nil:
			// Refused, at every gate.
			if _, err := k.Issuer.Check(ctx, "any", machineModule, ""); err == nil {
				m.failf("the module is refused (%v) and a check at it reaches the core", refusal)
			}
			if _, err := k.State.VerifyWorkload(ctx, k.Credential(m.t, machineModule)); err == nil {
				m.failf("the module is refused (%v) and its workload is verified", refusal)
			}
		}
	}
	// Everything else is served: another module, sign-in, a kill switch.
	if err := k.State.RefusedModule("records"); err != nil {
		m.failf("a module no delivery composed is refused: %v", err)
	}
	if _, err := k.PersonIssue(m.t, "maya", "records"); err != nil {
		m.failf("a person is issued nothing at a module no delivery composed: %v", err)
	}
	subject := authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "remi", Organization: "acme", Reason: "the kill switches are served"}
	if _, err := k.State.Service().SuspendAsHost(ctx, "operator", subject); err != nil {
		m.failf("a kill switch is not served: %v", err)
	}
	if _, err := k.State.Service().ResumeAsHost(ctx, "operator", subject); err != nil {
		m.failf("a kill switch is not lifted: %v", err)
	}
	m.withdrawable()
}

// withdrawable holds that whatever the store holds of the module can be
// withdrawn: on a copy of the store, by a start with its trust, with a
// withdrawal after every generation delivered. It leaves the machine's own
// store as it is.
func (m *machine) withdrawable() {
	m.t.Helper()
	if _, composed := m.kit.State.Module(machineModule); !composed {
		return
	}
	image, _, err := m.o.Journal.(*memstore.MemoryJournal).Load(context.Background())
	if err != nil {
		m.failf("reading the store: %v", err)
	}
	journal := &memstore.MemoryJournal{}
	journal.Overwrite(image)
	clone := &testkit.Outliving{Journal: journal, Admissions: &memstore.MemoryJournal{}, Replay: m.o.Replay, Ring: m.o.Ring, Launcher: m.o.Launcher, Clock: m.o.Clock, Enforcement: m.o.Enforcement}
	host := serve(m.t, clone, m.signer, m.verifier)
	defer func() {
		host.stop()
		clone.Stop()
	}()
	if err := deliver(m.t, host, m.signer, machineModule, m.newest+1, true); err != nil {
		m.failf("the module the core holds cannot be withdrawn: %v", err)
	}
	if _, composed := host.kit.State.Module(machineModule); composed {
		m.failf("the module was withdrawn and is still composed")
	}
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
	"the same, replays oldest first": {
		{kind: deliverNext}, {kind: deliverNext, cut: 2}, {kind: deliverNext, cut: 2},
		{kind: restart, trust: true, listed: false},
		{kind: deliverAgain, generation: 2}, {kind: deliverAgain, generation: 3},
		{kind: restart, trust: true, listed: true}, {kind: restart, trust: false, listed: true},
	},
	"three cut admissions in a row, each at its last commit": {
		{kind: deliverNext, cut: 3}, {kind: deliverNext, cut: 3}, {kind: deliverNext, cut: 3},
		{kind: restart, trust: true, listed: false},
		{kind: deliverAgain, generation: 3}, {kind: deliverAgain, generation: 2}, {kind: deliverAgain, generation: 1},
		{kind: restart, trust: true, listed: true}, {kind: restart, trust: false, listed: false},
	},
	"a withdrawal cut before the core took it, then a start with no trust": {
		{kind: deliverNext}, {kind: withdrawNext, cut: 2}, {kind: restart, trust: false, listed: true}, {kind: restart, trust: true, listed: true},
	},
}

// No start serves a module the core holds unless this process read it
// again, whatever came before. The fixed sequences are the ones found by
// review, which a search did not reach; the seeded ones search the rest:
// deliveries, deliveries again (newest first and oldest first), and
// withdrawals, each whole or cut at any of its commits, with the process
// dying after or not, under a composition that lists the module's profile
// or does not, across starts with and without delivery trust, with up to
// three admissions in a row the core never took. After every start: the
// module is refused or was read again in this process; it can be withdrawn;
// and another module, sign-in and the kill switches are served.
func TestNoStartServesAModuleTheCoreHoldsUnlessThisProcessReadItAgain(t *testing.T) {
	for name, steps := range machineFixed {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			for _, s := range steps {
				m.do(s)
			}
		})
	}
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
			// However it ends, the next two starts hold.
			m.do(step{kind: restart, trust: true, listed: true})
			m.do(step{kind: restart, trust: false, listed: true})
		})
	}
}
