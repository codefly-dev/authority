// What a start serves of a delivery an earlier process kept and this one
// did not read again: nothing. Run with every go test, on journals in the
// process.
package registry_test

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	"github.com/codefly-dev/authority/libraries/solutionhost/go"

	"gateway/pkg/business/testkit"
	compositionv1 "gateway/pkg/gen/host/composition/v1"
	"gateway/plugins/composition"
)

// olderReading is a kind only the binary that ran before read out of a
// delivery: a module that still serves it after a start was not read again.
const olderReading = "conformance.read-by-the-older-binary"

// cutShort is one delivery the process died in the middle of: the store
// takes the commits before the one named and none from it on.
type cutShort struct {
	o        *testkit.Outliving
	signer   *solutionhost.InMemorySigner
	verifier *solutionhost.Verifier
	// whole says the delivery was not cut after all: the store took every
	// commit of it.
	whole bool
	// third says the store holds what only a death at the last commit
	// leaves: the module composed at the delivered generation, and its
	// kept record still marked unapplied.
	third bool
}

// cutDelivery delivers generation of module to a host on o, the store
// refusing every commit from the one numbered commit on, and stops the host.
// before, when set, is a generation delivered whole first. Where the module
// is composed afterwards, the store is made to hold an older binary's
// reading of it (olderReading).
func cutDelivery(t *testing.T, module string, before, generation uint64, commit int) cutShort {
	t.Helper()
	c := cutShort{o: testkit.NewOutliving(t)}
	c.signer, c.verifier = testkit.NewRelease(t, "local")
	host := serve(t, c.o, c.signer, c.verifier)
	if before != 0 {
		if err := deliver(t, host, c.signer, module, before, false); err != nil {
			t.Fatal(err)
		}
	}
	journal := c.o.Journal.(*memstore.MemoryJournal)
	down := errors.New("the process died here")
	journal.FailOn = func(n int) error {
		if n >= commit {
			return down
		}
		return nil
	}
	err := deliver(t, host, c.signer, module, generation, false)
	journal.FailOn = nil
	c.whole = err == nil
	if composed, ok := host.kit.State.Module(module); ok {
		kept := string(host.kit.State.Store().Record("host/deliveries"))
		c.third = !c.whole && composed.Generation == generation && strings.Contains(kept, `"Unapplied":true`)
		composed.ResourceKinds = append(composed.ResourceKinds, testkit.Scope(olderReading, "read"))
		if err := host.kit.State.HoldComposed(composed); err != nil {
			t.Fatal(err)
		}
	}
	host.stop()
	return c
}

// refusedOrAbsent fails the test when k serves module on a reading this start
// did not make: the module is composed, not refused, and either its
// workloads are verified, a check reaches it, or it still serves what only
// the older binary read.
func refusedOrAbsent(t *testing.T, k *testkit.Kit, module string) {
	t.Helper()
	if _, composed := k.State.Module(module); !composed {
		return
	}
	if err := k.State.RefusedModule(module); err == nil || !strings.Contains(err.Error(), "delivered to an earlier start") {
		t.Fatalf("%s is composed, its kept delivery was not read again, and it is served: RefusedModule answers %v", module, err)
	}
	if _, err := k.State.VerifyWorkload(context.Background(), k.Credential(t, module)); err == nil {
		t.Fatalf("a workload of %s, whose kept delivery was not read again, is verified", module)
	}
	if _, err := k.Issuer.Check(context.Background(), "any", module, ""); err == nil || !strings.Contains(err.Error(), "delivered to an earlier start") {
		t.Fatalf("a check at %s, whose kept delivery was not read again: %v", module, err)
	}
}

// A delivery is three commits of the store: the admission kept, the core's,
// and the admission marked applied. A process that dies at any of them
// leaves the next start, with no delivery trust, one of two things: no
// module, or a module it refuses. Never a third: a module composed, kept as
// "not applied yet", and served unread because the start refused only the
// deliveries it counted as held, and counted that one out. A first delivery
// of a binding and the generation after one are both cut at each commit.
func TestADeliveryCutShortAtAnyCommitIsNeverServedUnreadByAStartWithNoTrust(t *testing.T) {
	const module = "conformance-production-late"
	for name, generations := range map[string][2]uint64{"the first delivery of a binding": {0, 1}, "the generation after one": {1, 2}} {
		t.Run(name, func(t *testing.T) {
			third := false
			for commit := 1; ; commit++ {
				if commit > 20 {
					t.Fatal("the delivery is never whole: the case does not end")
				}
				c := cutDelivery(t, module, generations[0], generations[1], commit)
				third = third || c.third
				k := c.o.Boot(t)
				refused, err := k.State.RefuseUnreadDeliveries()
				if err != nil {
					t.Fatal(err)
				}
				t.Run(fmt.Sprintf("cut at commit %d", commit), func(t *testing.T) { refusedOrAbsent(t, k, module) })
				if _, composed := k.State.Module(module); composed && len(refused) != 1 {
					t.Fatalf("cut at commit %d, the start refuses %v, want %s alone", commit, refused, module)
				}
				// Everything else is served.
				if err := k.State.RefusedModule("records"); err != nil {
					t.Fatalf("a module no delivery composed is refused: %v", err)
				}
				c.o.Stop()
				if c.whole {
					break
				}
			}
			if !third {
				t.Fatal("no cut left the module composed and its kept record unapplied: the case would prove nothing of the third state")
			}
		})
	}
}

// The same cuts, and a start that has its delivery trust: it reads again
// what the core holds, whichever kept record composes it, or refuses the
// module. A module composed by the admission the record still calls
// unapplied was read from nothing (the start read the deliveries it counted
// as held, and that one was not), and went on serving the older binary's
// reading until its replay arrived. After the start the delivery, delivered
// again, is finished and served.
func TestADeliveryCutShortAtAnyCommitIsReadAgainOrRefusedByAStartWithItsTrust(t *testing.T) {
	const module = "conformance-production-late"
	for name, generations := range map[string][2]uint64{"the first delivery of a binding": {0, 1}, "the generation after one": {1, 2}} {
		t.Run(name, func(t *testing.T) {
			third := false
			for commit := 1; ; commit++ {
				if commit > 20 {
					t.Fatal("the delivery is never whole: the case does not end")
				}
				c := cutDelivery(t, module, generations[0], generations[1], commit)
				third = third || c.third
				host := serve(t, c.o, c.signer, c.verifier)
				if composed, ok := host.kit.State.Module(module); ok && host.kit.State.RefusedModule(module) == nil {
					for _, kind := range composed.ResourceKinds {
						if kind.GetResourceKind() == olderReading {
							t.Fatalf("cut at commit %d, the start with its trust serves %s at generation %d as the older binary read it: it neither read the kept delivery again nor refused the module", commit, module, composed.Generation)
						}
					}
				} else {
					refusedOrAbsent(t, host.kit, module)
				}
				// Delivered again, the generation is finished and served.
				if err := deliver(t, host, c.signer, module, generations[1], false); err != nil {
					t.Fatalf("cut at commit %d, the delivery delivered again after the restart: %v", commit, err)
				}
				if err := host.kit.State.RefusedModule(module); err != nil {
					t.Fatalf("cut at commit %d, the module delivered again is refused: %v", commit, err)
				}
				if composed, _ := host.kit.State.Module(module); composed.Generation != generations[1] {
					t.Fatalf("cut at commit %d, delivered again the core holds generation %d", commit, composed.Generation)
				}
				host.stop()
				c.o.Stop()
				if c.whole {
					break
				}
			}
			if !third {
				t.Fatal("no cut left the module composed and its kept record unapplied: the case would prove nothing of the third state")
			}
		})
	}
}

// A start that has its delivery trust and cannot read one kept delivery
// again refuses that delivery's module, by name, and serves every other: it
// does not serve the module on the earlier binary's reading, which is what
// a start with no trust at all refuses for every delivered module. Here the
// key the module's authority document was signed under is no longer pinned.
// The record stays: a start that pins the key again reads it and serves the
// module, and so does the delivery delivered again and verified.
func TestAStartThatCannotReadOneKeptDeliveryAgainRefusesItsModuleAndServesTheRest(t *testing.T) {
	const module, other = "conformance-production-narrowed", "conformance-production-late"
	o := testkit.NewOutliving(t)
	o.Enforcement = map[string]string{module: domain.EnforcementInProcess}
	signer, verifier := testkit.NewRelease(t, "local")
	host := serve(t, o, signer, verifier)
	if err := deliverInProcess(t, host, signer, module, 1); err != nil {
		t.Fatal(err)
	}
	if err := deliver(t, host, signer, other, 1, false); err != nil {
		t.Fatal(err)
	}
	host.stop()

	// The next start pins no key for the authority's documents.
	host = servePinning(t, o, verifier, map[string]crypto.PublicKey{})
	k := host.kit
	if _, composed := k.State.Module(module); !composed {
		t.Fatal("the delivered module's records are gone: the case would prove nothing")
	}
	refusedOrAbsent(t, k, module)
	// The delivery read without a document, and everything else, is served.
	for _, served := range []string{other, "records"} {
		if err := k.State.RefusedModule(served); err != nil {
			t.Fatalf("%s, whose delivery reads (or which no delivery composed), is refused: %v", served, err)
		}
	}
	if _, err := k.State.VerifyWorkload(context.Background(), k.Credential(t, other)); err != nil {
		t.Fatalf("a workload of %s, read again at this start, is not verified: %v", other, err)
	}
	if _, err := k.PersonIssue(t, "maya", "records"); err != nil {
		t.Fatalf("a module no delivery composed issues nothing: %v", err)
	}
	if _, generation := heldOf(host, module); generation != 1 {
		t.Fatalf("the refused module's kept delivery is held at generation %d: the refusal un-admitted it", generation)
	}

	// The delivery delivered again to this host, which still cannot read its
	// document, is refused, and the module stays refused.
	if err := deliverInProcess(t, host, signer, module, 1); err == nil {
		t.Fatal("a delivery whose authority document does not verify was admitted")
	}
	refusedOrAbsent(t, k, module)
	// Verified by a reader that pins the key, the same delivery is a replay
	// the core reads again, and the module is served.
	// The store holds an older binary's reading of it, which the replay
	// must not put back in service unread.
	wider, _ := k.State.Module(module)
	wider.ResourceKinds = append(wider.ResourceKinds, testkit.Scope(olderReading, "read"))
	if err := k.State.HoldComposed(wider); err != nil {
		t.Fatal(err)
	}
	payload, envelope, document, signed := inProcessDelivery(t, signer, module, 1)
	pinning := &composition.Plugin{State: k.State, Coordinate: "local", Verifier: verifier, Carrier: k.CarrierAuthority,
		Keys: map[string]crypto.PublicKey{signer.KeyID(): signer.Public()}}
	if _, err := pinning.ApplyManifest(context.Background(), &compositionv1.ApplyManifestRequest{
		Carrier:   &compositionv1.SignedManifestV1{Document: payload, Envelope: envelope},
		Authority: &compositionv1.SignedManifestV1{Document: document, Envelope: signed}, Credential: k.Credential(t, module)}); err != nil {
		t.Fatalf("the delivery delivered again and verified: %v", err)
	}
	if err := k.State.RefusedModule(module); err != nil {
		t.Fatalf("the module delivered again, verified and read by this process, is still refused: %v", err)
	}
	narrowed, _ := k.State.Module(module)
	for _, kind := range narrowed.ResourceKinds {
		if kind.GetResourceKind() == olderReading {
			t.Fatal("a replay ended the refusal and the core never read it: the module is served again as the older binary read it")
		}
	}
	host.stop()

	// A start without the key refuses it again; one that pins it serves it.
	host = servePinning(t, o, verifier, map[string]crypto.PublicKey{})
	refusedOrAbsent(t, host.kit, module)
	host.stop()
	host = serve(t, o, signer, verifier)
	if err := host.kit.State.RefusedModule(module); err != nil {
		t.Fatalf("a start that pins the key again and reads the kept delivery refuses its module: %v", err)
	}
}
