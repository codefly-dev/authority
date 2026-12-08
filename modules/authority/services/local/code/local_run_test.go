package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/core/resources"
	"github.com/codefly-dev/core/workcontext"
)

// The local authority answers an advisory check as advice only in the run
// named exactly "local": the environment the composition started it in, the
// one signal it reads. Any other run, or none stated, enforces every check.
func TestAdviceIsServedOnlyInTheRunNamedLocal(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for environment, want := range map[string]bool{"local": true, "": false, "Local": false, "staging": false, "local-preview": false} {
		t.Setenv(resources.EnvironmentPrefix, environment)
		if got := localRun(); got != want {
			t.Errorf("%s=%q: local run %v, want %v", resources.EnvironmentPrefix, environment, got, want)
		}
		ring, err := authority.NewKeyring(authority.SigningKey{ID: "k", Signer: key})
		if err != nil {
			t.Fatal(err)
		}
		if got := coreConfig(ring).Advisory; got != want {
			t.Errorf("%s=%q: the core serves advice %v, want %v", resources.EnvironmentPrefix, environment, got, want)
		}
		// The same signal makes the host the local profile, the one that
		// may observe agent bounds instead of enforcing them.
		if got := coreConfig("k", key).LocalProfile; got != want {
			t.Errorf("%s=%q: the core is the local profile %v, want %v", resources.EnvironmentPrefix, environment, got, want)
		}
	}
}

// The local authority serves a fixture and nothing else, so it starts only on
// a fixture the run selected by name, in the run named exactly "local".
// Nothing is defaulted: an environment that selected no fixture (it loads a
// real provider) gets no fixture people, and a fixture selected anywhere but
// a developer's own run is refused.
func TestTheFixtureIsServedOnlyWhenSelectedInALocalRun(t *testing.T) {
	for name, tc := range map[string]struct {
		environment, fixture, want, refusal string
	}{
		"selected in a local run":      {"local", "local", "local", ""},
		"no fixture selected":          {"local", "", "", "selected no fixture"},
		"selected outside a local run": {"staging", "local", "", `"staging"`},
		"no run named":                 {"", "local", "", "names no environment"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(resources.EnvironmentPrefix, tc.environment)
			t.Setenv(resources.FixturePrefix, tc.fixture)
			got, err := selectedFixture()
			if tc.refusal == "" {
				if err != nil || got != tc.want {
					t.Fatalf("fixture %q, %v; want %q", got, err, tc.want)
				}
				return
			}
			if err == nil || got != "" || !strings.Contains(err.Error(), tc.refusal) {
				t.Fatalf("fixture %q, error %v; want a refusal naming %s", got, err, tc.refusal)
			}
		})
	}
}

func TestRunSignerSelectsTheConfiguredAlgorithm(t *testing.T) {
	for _, algorithm := range []string{workcontext.Algorithm, workcontext.AlgorithmMLDSA87} {
		signing, err := runSigner(algorithm)
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := workcontext.MarshalVerificationKey(signing.Public())
		if err != nil || got != algorithm {
			t.Fatalf("%s produced algorithm %q: %v", algorithm, got, err)
		}
	}
	for _, unsupported := range []string{"", "ML-DSA-44"} {
		if _, err := runSigner(unsupported); err == nil {
			t.Fatalf("accepted unsupported algorithm %q", unsupported)
		}
	}
}
