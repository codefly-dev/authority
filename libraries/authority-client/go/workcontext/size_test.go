package workcontext_test

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-client/go/refusal"
	reader "github.com/codefly-dev/authority/libraries/authority-client/go/workcontext"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	core "github.com/codefly-dev/core/workcontext"
)

// Core bounds a presented token before anything is decoded (MaxTokenSize).
// The bound is Core's, and nothing here asserted it: of the mutations made to
// a copy of the pinned Core, removing it was the one no test caught.
//
// Two things hold it. The first is a token ONLY the bound refuses: the
// authority's own signature over a canonical payload, valid in every claim,
// grown one resource id at a time until the token is one byte over the
// bound, beside the same token one id smaller, which authenticates. With the
// bound removed the larger one authenticates too.
func oversized(t *testing.T) (under, over *basev1.WorkContextV1) {
	t.Helper()
	grown := func(ids int) *basev1.WorkContextV1 {
		c := body(t, "session")
		scope := &basev1.WorkScopeV1{ResourceKind: "record", Actions: []string{"read"}}
		for n := range ids {
			scope.ResourceIds = append(scope.ResourceIds, fmt.Sprintf("resource-%06d", n))
		}
		c.AuthorityScopes = []*basev1.WorkScopeV1{scope}
		return c
	}
	for ids := 1; ids < 1<<14; ids++ {
		if c := grown(ids); len(tokenFor(t, c)) > core.MaxTokenSize {
			return grown(ids - 1), c
		}
	}
	t.Fatal("no number of resource ids takes a token over the bound")
	return nil, nil
}

func TestATokenOverTheSizeBoundIsRefusedWhateverItSays(t *testing.T) {
	under, over := oversized(t)
	small, large := tokenFor(t, under), tokenFor(t, over)
	if len(small) > core.MaxTokenSize || len(large) <= core.MaxTokenSize || len(large)-len(small) > 64 {
		t.Fatalf("the pair is %d and %d bytes around a bound of %d", len(small), len(large), core.MaxTokenSize)
	}
	// The control: the same token one resource id smaller is believed, so
	// nothing but its size refuses the larger one.
	if _, err := reader.AuthenticateToken(small, under.GetAudience(), trustFor(under)); err != nil {
		t.Fatalf("a token of %d bytes, under the bound, is refused: %v", len(small), err)
	}
	_, err := reader.AuthenticateToken(large, over.GetAudience(), trustFor(over))
	var reason refusal.Reason
	if !errors.Is(err, reader.ErrUnauthenticated) || !errors.As(err, &reason) || reason != refusal.Malformed {
		t.Fatalf("a token of %d bytes, over the %d-byte bound, was answered %v", len(large), core.MaxTokenSize, err)
	}
	// Core's own entry points, as this repository calls them: the structural
	// read, the hop's inspection and the full verifier.
	if _, err := core.Decode(large); !errors.Is(err, core.ErrInvalid) || !strings.Contains(err.Error(), "maximum") {
		t.Fatalf("Decode: %v", err)
	}
	trust := trustFor(over)
	inspector := core.Inspector{Issuer: trust.Issuer, Keys: trust.Keys, Now: trust.Now}
	if _, err := inspector.Inspect(large, over.GetAudience()); !errors.Is(err, core.ErrInvalid) || !strings.Contains(err.Error(), "maximum") {
		t.Fatalf("Inspect: %v", err)
	}
	verifier := &core.Verifier{Issuer: trust.Issuer, Audience: over.GetAudience(), Keys: trust.Keys, Now: trust.Now,
		Revisions: core.FixtureRevisions(), Seals: core.FixtureSeals(), Replay: core.NewMemoryReplayStore(), Grants: core.FixtureGrants(trust.Now())}
	if _, err := verifier.Verify(context.Background(), large); !errors.Is(err, core.ErrInvalid) || !strings.Contains(err.Error(), "maximum") {
		t.Fatalf("Verify: %v", err)
	}
}

// The second: the refusal comes BEFORE any work that grows with the token.
// A token of 32 MiB is refused without being decoded: the reader allocates
// almost nothing and returns at once, where decoding it would allocate tens
// of megabytes. Shapes that would be the most work if read: one long payload,
// one long signature, and separators without end.
func TestAnOversizedTokenIsRefusedBeforeAnyWorkThatGrowsWithIt(t *testing.T) {
	session := body(t, "session")
	trust := trustFor(session)
	const size = 32 << 20
	genuine := tokenFor(t, session)
	payload, signature, _ := strings.Cut(genuine, ".")
	for name, token := range map[string]string{
		"a long payload":            strings.Repeat("A", size) + "." + signature,
		"a long signature":          payload + "." + strings.Repeat("A", size),
		"separators without end":    strings.Repeat("A.", size/2),
		"a genuine token, repeated": strings.Repeat(genuine, size/len(genuine)),
		"one byte over the bound":   strings.Repeat("A", core.MaxTokenSize) + ".",
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		start := time.Now()
		const runs = 20
		for range runs {
			_, err := reader.AuthenticateToken(token, session.GetAudience(), trust)
			var reason refusal.Reason
			if !errors.As(err, &reason) || reason != refusal.Malformed {
				t.Fatalf("%s: answered %v", name, err)
			}
			if err := reader.CheckSignature(token); err != nil {
				t.Fatalf("%s: the strict signature rule judged an oversized token: %v", name, err)
			}
		}
		took := time.Since(start) / runs
		runtime.ReadMemStats(&after)
		allocated := (after.TotalAlloc - before.TotalAlloc) / runs
		// Decoding it would allocate at least three quarters of its size.
		if allocated > 64<<10 {
			t.Errorf("%s (%d bytes): refusing it allocated %d bytes a call: it was read before it was refused", name, len(token), allocated)
		}
		if took > 20*time.Millisecond {
			t.Errorf("%s (%d bytes): refusing it took %v a call", name, len(token), took)
		}
	}
}
