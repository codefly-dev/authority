// What a start serves of a delivery an earlier process kept and this one
// did not read again: nothing. Run with every go test, on journals in the
// process.
package registry_test

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"gateway/pkg/business/state"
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
func refusedOrAbsent(t *testing.T, o *testkit.Outliving, k *testkit.Kit, module string) {
	t.Helper()
	if _, composed := k.State.Module(module); !composed {
		return
	}
	if err := k.State.RefusedModule(module); err == nil || !strings.Contains(err.Error(), "held from an earlier start") {
		t.Fatalf("%s is composed, its kept delivery was not read again, and it is served: RefusedModule answers %v", module, err)
	}
	if _, err := k.State.VerifyWorkload(context.Background(), k.Credential(t, module)); err == nil {
		t.Fatalf("a workload of %s, whose kept delivery was not read again, is verified", module)
	}
	// A capability the host itself signed for the module is told why it is
	// refused; a token that proves nothing is refused and told nothing.
	if err := o.CheckAt(t, k, module); !testkit.NotServed(err) || !strings.Contains(err.Error(), "held from an earlier start") {
		t.Fatalf("a check of a capability at %s, whose kept delivery was not read again: %v", module, err)
	}
	if _, err := k.Issuer.Check(context.Background(), "any", module, ""); err == nil || testkit.NotServed(err) {
		t.Fatalf("a check of a token that proves nothing at %s, which the host does not serve: %v; want it refused and told nothing of the module", module, err)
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
				refused := k.State.UnreadModules()
				t.Run(fmt.Sprintf("cut at commit %d", commit), func(t *testing.T) { refusedOrAbsent(t, c.o, k, module) })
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
					refusedOrAbsent(t, c.o, host.kit, module)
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
	refusedOrAbsent(t, o, k, module)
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
	refusedOrAbsent(t, o, k, module)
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
	refusedOrAbsent(t, o, host.kit, module)
	host.stop()
	host = serve(t, o, signer, verifier)
	if err := host.kit.State.RefusedModule(module); err != nil {
		t.Fatalf("a start that pins the key again and reads the kept delivery refuses its module: %v", err)
	}
}

// refusedReplay is the store a refused replay leaves: a first delivery of
// module, under the in-process profile, died at its last commit (composed
// at generation 1, its kept record unapplied, and an older binary's reading
// held for it); the next run's composition no longer states the profile, so
// the module is refused, and its delivery, delivered again, is refused by
// the core. It answers what outlives that run, stopped.
func refusedReplay(t *testing.T, module string) cutShort {
	t.Helper()
	c := cutShort{o: testkit.NewOutliving(t)}
	c.o.Enforcement = map[string]string{module: domain.EnforcementInProcess}
	c.signer, c.verifier = testkit.NewRelease(t, "local")
	host := serve(t, c.o, c.signer, c.verifier)
	journal := c.o.Journal.(*memstore.MemoryJournal)
	down := errors.New("the process died here")
	journal.FailOn = func(n int) error {
		if n >= 3 {
			return down
		}
		return nil
	}
	err := deliverInProcess(t, host, c.signer, module, 1)
	journal.FailOn = nil
	composed, ok := host.kit.State.Module(module)
	if err == nil || !ok || composed.Generation != 1 || !strings.Contains(string(host.kit.State.Store().Record("host/deliveries")), `"Unapplied":true`) {
		t.Fatalf("the delivery cut at its last commit left (%v, composed %v at generation %d): the case would prove nothing", err, ok, composed.Generation)
	}
	composed.ResourceKinds = append(composed.ResourceKinds, testkit.Scope(olderReading, "read"))
	if err := host.kit.State.HoldComposed(composed); err != nil {
		t.Fatal(err)
	}
	host.stop()

	// The next run's composition does not state the in-process profile.
	c.o.Enforcement = nil
	host = serve(t, c.o, c.signer, c.verifier)
	if err := host.kit.State.RefusedModule(module); err == nil {
		t.Fatal("the module is served under a profile this run does not state: the case would prove nothing")
	}
	if err := deliverInProcess(t, host, c.signer, module, 1); err == nil {
		t.Fatal("the core applied a delivery under a profile the host no longer permits")
	}
	if _, composed := host.kit.State.Module(module); !composed {
		t.Fatal("the core no longer holds the module: the case would prove nothing")
	}
	host.stop()
	// A later run states the profile again.
	c.o.Enforcement = map[string]string{module: domain.EnforcementInProcess}
	return c
}

// A replay the core refuses does not take the kept record of a module the
// core holds. The host dropped the record of an admission it had kept as
// unapplied whenever the core refused its replay, which is right only when
// the core never took the admission. A delivery cut at its last commit is
// held by the core and still marked unapplied: with its record dropped, no
// later start knew the module had been delivered. A start with no trust
// refused nothing; a start with its trust read nothing again and served the
// older reading; a workload the delivery never listed was verified, since
// nothing listed any; and the publisher's withdrawal was refused as naming
// no admitted binding.
func TestAReplayTheCoreRefusesKeepsTheRecordOfAModuleTheCoreHolds(t *testing.T) {
	const module = "conformance-production-narrowed"
	t.Run("the next start with no trust refuses the module", func(t *testing.T) {
		c := refusedReplay(t, module)
		k := c.o.Boot(t)
		refused := k.State.UnreadModules()
		if len(refused) != 1 || refused[0] != module {
			t.Fatalf("a start with no trust, over a module whose replay the core refused, refuses %v: the kept record of the module is gone", refused)
		}
		refusedOrAbsent(t, c.o, k, module)
	})
	t.Run("the next start with its trust reads it again, verifies only its listed workloads and takes its withdrawal", func(t *testing.T) {
		c := refusedReplay(t, module)
		host := serve(t, c.o, c.signer, c.verifier)
		k := host.kit
		composed, ok := k.State.Module(module)
		if !ok {
			t.Fatal("the module is gone")
		}
		if err := k.State.RefusedModule(module); err != nil {
			t.Fatalf("a start that states the profile and reads the kept delivery again refuses the module: %v", err)
		}
		for _, kind := range composed.ResourceKinds {
			if kind.GetResourceKind() == olderReading {
				t.Fatal("the start with its trust serves the module as the older binary read it: nothing told it the module had been delivered")
			}
		}
		if _, generation := heldOf(host, module); generation != 0 {
			// Still to be marked applied; its replay does that below.
			t.Fatalf("the host counts generation %d as held before its replay finished the admission", generation)
		}
		if _, err := k.State.VerifyWorkload(context.Background(), k.Credential(t, module)); err != nil {
			t.Fatalf("the workload the delivery lists is not verified: %v", err)
		}
		if _, err := k.State.VerifyWorkload(context.Background(), k.ServiceCredential(t, module, "probe")); err == nil {
			t.Fatal("a service the delivery does not list is verified as the module's workload: nothing the host kept lists the module's workloads")
		}
		// Delivered again under the profile stated, the admission is finished.
		if err := deliverInProcess(t, host, c.signer, module, 1); err != nil {
			t.Fatalf("the delivery delivered again under the profile it declares: %v", err)
		}
		if _, generation := heldOf(host, module); generation != 1 {
			t.Fatalf("after its replay the host holds generation %d", generation)
		}
		// And the publisher withdraws it.
		if err := deliver(t, host, c.signer, module, 2, true); err != nil {
			t.Fatalf("the withdrawal of a module whose replay the core once refused: %v", err)
		}
		if _, composed := k.State.Module(module); composed {
			t.Fatal("the withdrawn module is still composed")
		}
	})
	t.Run("its withdrawal is taken by the run that refused its replay", func(t *testing.T) {
		c := refusedReplay(t, module)
		c.o.Enforcement = nil
		host := serve(t, c.o, c.signer, c.verifier)
		if err := deliverInProcess(t, host, c.signer, module, 1); err == nil {
			t.Fatal("the core applied a delivery under a profile the host no longer permits")
		}
		if err := deliver(t, host, c.signer, module, 2, true); err != nil {
			t.Fatalf("the withdrawal of a module whose replay the core refused: %v", err)
		}
		if _, composed := host.kit.State.Module(module); composed {
			t.Fatal("the withdrawn module is still composed")
		}
	})
}

// deliverListing delivers generation of module listing these services as
// its workloads, beside the module's own.
func deliverListing(t *testing.T, host *served, signer *solutionhost.InMemorySigner, module string, generation uint64, services ...string) error {
	t.Helper()
	m := &solutionhost.ModuleManifest{
		Schema: solutionhost.SchemaModuleManifestV1, Binding: module, Alias: module, Kind: solutionhost.Kind("module"), Generation: generation,
		Host:      solutionhost.HostTarget{Coordinate: "local", Domain: "local"},
		Release:   solutionhost.Release{Publisher: "conformance", Name: module, Version: "0.1.0"},
		Workloads: []solutionhost.Workload{{Service: module, Container: "app"}},
		Authority: &solutionhost.Authority{Principal: module, ResourceKinds: []string{"conformance.production-withdrawn"}},
	}
	for _, service := range services {
		m.Workloads = append(m.Workloads, solutionhost.Workload{Service: service, Container: "app"})
	}
	payload, err := solutionhost.SignedPayload(m)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := solutionhost.SignEnvelope(payload, signer)
	if err != nil {
		t.Fatal(err)
	}
	_, err = compositionv1.NewCompositionServiceClient(host.conn).ApplyManifest(context.Background(), &compositionv1.ApplyManifestRequest{
		Carrier: &compositionv1.SignedManifestV1{Document: payload, Envelope: envelope}, Credential: host.kit.Credential(t, module)})
	return err
}

// A module's workloads are those the generation the core holds lists. A
// record still to apply does not say which generation that is, so the
// generation composed decides: a service only the generation after lists is
// not verified while the core holds the one before (the host read the last
// record kept, whatever the core had made of it), and is verified once the
// core holds the one that lists it, marked applied or not.
func TestAModulesWorkloadsAreThoseOfTheGenerationTheCoreHolds(t *testing.T) {
	const module, added = "conformance-production-narrowed", "probe"
	for name, tc := range map[string]struct {
		commit int
		holds  uint64
	}{
		"cut before the core took the generation that adds a service": {2, 1},
		"cut after the core took it, before it was marked applied":    {3, 2},
	} {
		t.Run(name, func(t *testing.T) {
			o := testkit.NewOutliving(t)
			signer, verifier := testkit.NewRelease(t, "local")
			host := serve(t, o, signer, verifier)
			if err := deliverListing(t, host, signer, module, 1); err != nil {
				t.Fatal(err)
			}
			journal := o.Journal.(*memstore.MemoryJournal)
			down := errors.New("the process died here")
			journal.FailOn = func(n int) error {
				if n >= tc.commit {
					return down
				}
				return nil
			}
			err := deliverListing(t, host, signer, module, 2, added)
			journal.FailOn = nil
			composed, _ := host.kit.State.Module(module)
			if err == nil || composed.Generation != tc.holds || !strings.Contains(string(host.kit.State.Store().Record("host/deliveries")), `"Unapplied":true`) {
				t.Fatalf("the cut left (%v, the core at generation %d): the case would prove nothing", err, composed.Generation)
			}
			// In the process that was cut, and in the next one, which
			// reads again what the core holds.
			host.stop()
			for _, k := range []*testkit.Kit{host.kit, serve(t, o, signer, verifier).kit} {
				if _, err := k.State.VerifyWorkload(context.Background(), k.Credential(t, module)); err != nil {
					t.Fatalf("the module's own workload, listed by both generations, is not verified: %v", err)
				}
				_, err := k.State.VerifyWorkload(context.Background(), k.ServiceCredential(t, module, added))
				if tc.holds == 1 && err == nil {
					t.Fatal("a service only generation 2 lists is verified while the core holds generation 1")
				}
				if tc.holds == 2 && err != nil {
					t.Fatalf("a service the generation the core holds lists is not verified: %v", err)
				}
			}
		})
	}
}

// A re-read on demand accounts for what the core holds as the re-read at a
// start does: the module of an admission cut at its last commit is read
// again, where the on-demand re-read read the deliveries counted as held,
// found none for it, and left the older binary's reading in service.
func TestAReReadOnDemandReadsTheModuleOfAnAdmissionCutAtItsLastCommit(t *testing.T) {
	const module = "conformance-production-late"
	c := cutDelivery(t, module, 0, 1, 3)
	if !c.third {
		t.Fatal("the cut did not leave the module composed and its record unapplied: the case would prove nothing")
	}
	k := c.o.Boot(t)
	reader := &composition.Plugin{State: k.State, Coordinate: "local", Verifier: c.verifier, Carrier: k.CarrierAuthority,
		Keys: map[string]crypto.PublicKey{c.signer.KeyID(): c.signer.Public()}}
	if err := reader.Reread(context.Background()); err != nil {
		t.Fatal(err)
	}
	composed, _ := k.State.Module(module)
	for _, kind := range composed.ResourceKinds {
		if kind.GetResourceKind() == olderReading {
			t.Fatal("after a re-read on demand the module still serves what only the older binary read out of its delivery")
		}
	}
	if err := k.State.RefusedModule(module); err != nil {
		t.Fatalf("a re-read on demand refused the module: %v", err)
	}
}

// Rotating a release key. A host pins the new key beside the old, the
// module is delivered again under the new one, at the generation held, and
// the old key is unpinned: the module is served at that start and at every
// start after it. The kept delivery took the signatures it was delivered
// again under; before, a replay left the record and its old signatures as
// they were, so the redelivery ended the refusal for the life of one
// process and the next start refused the module again.
//
// Only a delivery that is the one held is taken: the same manifest and the
// same authority document, verified by this process and re-read by the
// core. One that differs at the generation held is refused as it always
// was, and the record keeps the signatures it had.
func TestADeliveryDeliveredAgainUnderANewKeyOutlivesTheOldKeysUnpinning(t *testing.T) {
	const module = "conformance-production-narrowed"
	o := testkit.NewOutliving(t)
	o.Enforcement = map[string]string{module: domain.EnforcementInProcess}
	retiring, next := testkit.NewReleaseKey(t, "release-retiring"), testkit.NewReleaseKey(t, "release-next")
	both, bothKeys := testkit.Pinning(t, "local", retiring, next)
	onlyNext, nextKeys := testkit.Pinning(t, "local", next)
	signedBy := func(host *served) string {
		held, _ := heldOf(host, module)
		return held.Carrier.Signer().KeyID
	}

	host := servePinning(t, o, both, bothKeys)
	if err := deliverInProcess(t, host, retiring, module, 1); err != nil {
		t.Fatal(err)
	}
	// A delivery that differs, at the generation held, is no rotation.
	if err := deliver(t, host, next, module, 1, false); err == nil {
		t.Fatal("another delivery at the generation held was taken")
	}
	if got := signedBy(host); got != retiring.KeyID() {
		t.Fatalf("a refused delivery changed the signatures kept: the record is signed by %s", got)
	}
	// The same delivery, signed again under the new key.
	if err := deliverInProcess(t, host, next, module, 1); err != nil {
		t.Fatalf("the delivery delivered again under the new key: %v", err)
	}
	if got := signedBy(host); got != next.KeyID() {
		t.Fatalf("delivered again under the new key, the kept delivery is still signed by %s", got)
	}
	host.stop()

	// The old key is unpinned; two starts.
	for start := 1; start <= 2; start++ {
		host = servePinning(t, o, onlyNext, nextKeys)
		if err := host.kit.State.RefusedModule(module); err != nil {
			t.Fatalf("start %d after the old key was unpinned refuses the module delivered again under the new one: %v", start, err)
		}
		if got := signedBy(host); got != next.KeyID() {
			t.Fatalf("start %d holds the delivery as signed by %s", start, got)
		}
		restored, _ := heldOf(host, module)
		if _, err := solutionhost.VerifyDelivered(context.Background(), &solutionhost.Signed{Document: restored.Carrier.Payload(), Envelope: restored.Envelope}, onlyNext); err != nil {
			t.Fatalf("start %d: the kept delivery does not verify under the key still pinned: %v", start, err)
		}
		host.stop()
	}

	// Unpinned before anything was delivered again, the module is refused at
	// each start until it is; then it is served at the start after, too.
	other := testkit.NewOutliving(t)
	other.Enforcement = o.Enforcement
	host = servePinning(t, other, both, bothKeys)
	if err := deliverInProcess(t, host, retiring, module, 1); err != nil {
		t.Fatal(err)
	}
	host.stop()
	host = servePinning(t, other, onlyNext, nextKeys)
	refusedOrAbsent(t, other, host.kit, module)
	if err := deliverInProcess(t, host, next, module, 1); err != nil {
		t.Fatalf("the refused module, delivered again under the key pinned: %v", err)
	}
	if err := host.kit.State.RefusedModule(module); err != nil {
		t.Fatal(err)
	}
	host.stop()
	host = servePinning(t, other, onlyNext, nextKeys)
	if err := host.kit.State.RefusedModule(module); err != nil {
		t.Fatalf("the start after a redelivery that ended the refusal refuses the module again: %v", err)
	}
}

// A kept delivery is verified again, under a release key the start pins,
// before it is read again: its own signature, whether or not an authority
// document was delivered beside it. A start read a kept delivery again by
// verifying its authority document alone, so one delivered with none, under
// a key unpinned since, was read under no signature and served at every
// start. Its record stays: a start that pins the key again serves it.
func TestAKeptDeliveryWithNoAuthorityDocumentIsNotServedUnderAKeyNoLongerPinned(t *testing.T) {
	const module = "conformance-production-late"
	o := testkit.NewOutliving(t)
	retiring, next := testkit.NewReleaseKey(t, "release-retiring"), testkit.NewReleaseKey(t, "release-next")
	both, bothKeys := testkit.Pinning(t, "local", retiring, next)
	onlyNext, nextKeys := testkit.Pinning(t, "local", next)
	host := servePinning(t, o, both, bothKeys)
	if err := deliver(t, host, retiring, module, 1, false); err != nil {
		t.Fatal(err)
	}
	host.stop()

	host = servePinning(t, o, onlyNext, nextKeys)
	refusedOrAbsent(t, o, host.kit, module)
	if _, composed := host.kit.State.Module(module); !composed {
		t.Fatal("the delivered module's records are gone: the case would prove nothing")
	}
	if _, generation := heldOf(host, module); generation != 1 {
		t.Fatalf("the refusal un-admitted the delivery: held at generation %d", generation)
	}
	host.stop()

	host = servePinning(t, o, both, bothKeys)
	if err := host.kit.State.RefusedModule(module); err != nil {
		t.Fatalf("a start that pins the key again refuses the module: %v", err)
	}
}

// A stand-in this start has not read again is refused, and is never
// erasable: a signed withdrawal naming its alias, from a binding no delivery
// of it ever held, is refused as it is for a stand-in the start serves. An
// unread module is withdrawable record or no record because a delivery
// composed it; nothing delivered a stand-in, so being unread opens nothing.
// (The unread stand-in is reached by the shipped start alone: the kit's own
// boot applies its modules again at every start.)
func TestAStandInHeldUnreadIsNotErasedByAWithdrawalNamingItsAlias(t *testing.T) {
	document := func(actions string) []byte {
		return []byte("schema: " + state.CompositionSchema + "\nmodules:\n  - module: model\n    kinds:\n      - {kind: modelservice.profiles, actions: [" + actions + "]}\n")
	}
	signer, verifier := testkit.NewRelease(t, "local")
	for name, restarted := range map[string][]byte{
		"served by the start that composed it":    nil,
		"unread: its document states it no more":  []byte("schema: " + state.CompositionSchema + "\n"),
		"unread: its document states it another":  document("read, invoke, write"),
		"read again by a start that states it so": document("read, invoke"),
	} {
		t.Run(name, func(t *testing.T) {
			o := testkit.NewOutliving(t)
			o.Shipped, o.Composition = true, document("read, invoke")
			// The first case is served by the start that composes the
			// stand-in; every other by a start after it.
			if restarted != nil {
				o.Boot(t)
				o.Composition = restarted
			}
			host := serve(t, o, signer, verifier)
			if host.kit.State.Restarted() != (restarted != nil) {
				t.Fatalf("the start serving is a restart=%v, and this case means %v", host.kit.State.Restarted(), restarted != nil)
			}
			unread := slices.Contains(host.kit.State.UnreadModules(), "model")
			if want := strings.HasPrefix(name, "unread"); unread != want {
				t.Fatalf("the stand-in is unread=%v, and this case means %v", unread, want)
			}
			err := deliver(t, host, signer, "model", 2, true)
			if status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "no admitted binding") {
				t.Fatalf("a withdrawal naming a stand-in's alias: %v", err)
			}
			if held, composed := host.kit.State.Module("model"); !composed || !held.StandIn {
				t.Fatalf("the withdrawal erased the stand-in: %+v (composed %v)", held, composed)
			}
		})
	}
}
