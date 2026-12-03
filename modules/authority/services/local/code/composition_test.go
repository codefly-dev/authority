package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gateway/pkg/business/delivery"
	"gateway/pkg/business/state"
	"gateway/pkg/business/testkit"
	"gateway/pkg/wiring"

	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity/native"
	"github.com/codefly-dev/core/configurations"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/resources"
	"github.com/codefly-dev/core/workcontext"
	codefly "github.com/codefly-dev/sdk-go"
)

// Exercise the production boot hook through Codefly's file loader and SDK
// document carrier, rather than passing fixture bytes straight to state.
func TestCompositionReachesBootThroughCodefly(t *testing.T) {
	ctx := context.Background()
	t.Setenv(resources.EnvironmentPrefix, "local")
	t.Cleanup(func() { _ = codefly.InjectConfigurations() })
	for _, tc := range []struct {
		name, document, path, reason string
		standsIn                     bool
	}{
		{name: "absent", reason: "no fixture-composition document was delivered"},
		{name: "shipped default", path: testkit.DefaultCompositionPath()},
		{name: "composition", document: "schema: codefly.dev/authority/fixture-composition/v1\nmodules:\n  - module: oracle\n    kinds: [{kind: oracle.answers, actions: [read]}]\n", standsIn: true},
		// A document that grants an organisation role a module's kinds never
		// boots: no organisation role reaches a module.
		{name: "a roles section", document: "schema: codefly.dev/authority/fixture-composition/v1\nroles: [{organization: acme, name: admin, scopes: [{kind: ledger.entry, actions: [write]}]}]", reason: "a composition grants no organisation role a module's kinds"},
		{name: "an unknown schema", document: "schema: codefly.dev/authority/fixture-composition/v2\nmodules:\n  - module: oracle\n    kinds: [{kind: oracle.answers, actions: [read]}]\n", reason: "state the schema as codefly.dev/authority/fixture-composition/v1"},
		{name: "null", document: "null", reason: "not a mapping"},
		{name: "unversioned", document: "{}", reason: "schema is"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := codefly.InjectConfigurations(); err != nil {
				t.Fatal(err)
			}
			if tc.path != "" {
				data, err := os.ReadFile(tc.path)
				if err != nil {
					t.Fatal(err)
				}
				tc.document = string(data)
			}
			if tc.document != "" {
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, "fixture-composition.yaml"), []byte(tc.document), 0600); err != nil {
					t.Fatal(err)
				}
				infos, err := configurations.LoadConfigurationInformationsFromFiles(ctx, dir)
				if err != nil {
					t.Fatal(err)
				}
				if err := codefly.InjectConfigurations(&basev1.Configuration{Origin: resources.ConfigurationWorkspace, Infos: infos}); err != nil {
					t.Fatal(err)
				}
			}
			k := testkit.New(t)
			ledger := state.Manifest{Name: "ledger", Principal: "ledger", Kind: "module", Generation: 1, ResourceKinds: []*basev1.WorkScopeV1{testkit.Scope("ledger.entry", "write")}}
			if _, err := k.State.ApplyManifest(ledger); err != nil {
				t.Fatal(err)
			}
			err := applyComposition(ctx, k.State)
			if tc.reason != "" {
				if err == nil || !strings.Contains(err.Error(), tc.reason) {
					t.Fatalf("got %v, want %s", err, tc.reason)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if _, composed := k.State.Module("oracle"); composed != tc.standsIn {
				t.Fatalf("the composition's stand-in module composed = %v, want %v", composed, tc.standsIn)
			}
			// Whatever the document said, the organisation's administrator
			// holds nothing at the module.
			if held, err := k.PersonScopes(t, "alex", "ledger"); err == nil || len(held) != 0 {
				t.Fatalf("alex, who administers acme, holds %v at ledger (%v)", held, err)
			}
		})
	}
}

func TestConfiguredLocalAuthorityPublishesSelectedSigningKey(t *testing.T) {
	ctx := context.Background()
	launcher := testkit.New(t).Launcher
	anchorPath := filepath.Join(t.TempDir(), "anchor.json")
	if err := launcher.Anchor().WriteFile(anchorPath); err != nil {
		t.Fatal(err)
	}
	t.Setenv(native.AnchorEnvironment, anchorPath)
	t.Setenv(resources.EnvironmentPrefix, "local")
	t.Setenv(resources.FixturePrefix, "local")
	t.Setenv(resources.ModulePrefix, "authority")
	t.Setenv(resources.ServicePrefix, "local")
	t.Setenv(delivery.TrustAnchorEnvironment, "")
	oldState, oldIssuer, oldFixture := wiring.State(), wiring.Issuer(), wiring.FixtureRun()
	t.Cleanup(func() {
		wiring.Set(oldState, oldIssuer)
		wiring.SetFixtureRun(oldFixture)
		_ = codefly.InjectConfigurations()
	})
	infos, err := configurations.LoadConfigurationInformationsFromFiles(ctx, filepath.Dir(testkit.DefaultCompositionPath()))
	if err != nil {
		t.Fatal(err)
	}
	if err := codefly.InjectConfigurations(&basev1.Configuration{Origin: resources.ConfigurationWorkspace, Infos: infos}); err != nil {
		t.Fatal(err)
	}
	configKey := resources.ServiceConfigurationKeyFromUnique(resources.ServiceUnique("authority", "local"), "work-context-signing", "algorithm")
	seen := map[string]bool{}
	for _, algorithm := range []string{workcontext.Algorithm, workcontext.AlgorithmMLDSA87, workcontext.AlgorithmMLDSA87} {
		t.Setenv(configKey, algorithm)
		clean, err := configureLocalAuthority(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if clean != nil {
			t.Cleanup(clean)
		}
		keys := wiring.Issuer().Keys().GetKeys()
		if len(keys) != 1 || keys[0].GetAlgorithm() != algorithm || keys[0].GetPurpose() != "work-context" {
			t.Fatalf("unexpected published algorithm or purpose for %s", algorithm)
		}
		id := keys[0].GetKeyId()
		if id == "" || seen[id] {
			t.Fatal("issuer reused a verification key id across ephemeral keys")
		}
		seen[id] = true
		if _, err := workcontext.ParseVerificationKey(algorithm, keys[0].GetPublicKey()); err != nil {
			t.Fatal(err)
		}
	}
}
