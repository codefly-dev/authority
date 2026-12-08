package solutionhost_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/codefly-dev/authority/libraries/solutionhost/go"
)

// A declared service dependency is part of the signed manifest: it moves the
// digest, survives the canonical round trip, and is refused when it names a
// binding the module does not declare or anything but exact scopes.
func TestServiceDependenciesAreSignedAndValidated(t *testing.T) {
	manifest := valid(t)
	require.NotEmpty(t, manifest.Authority.Bindings)
	before, err := manifest.CanonicalBytes()
	require.NoError(t, err)
	binding := manifest.Authority.Bindings[0].ID
	manifest.Authority.ServiceDependencies = []solutionhost.ServiceDependency{{Method: "/wiki.Wiki/Summarize", Binding: binding, Scopes: []string{"b.kind:read", "a.kind:read"}}}
	after, err := manifest.CanonicalBytes()
	require.NoError(t, err)
	require.NotEqual(t, string(before), string(after), "a declared dependency is covered by the signature")
	again, err := solutionhost.Parse(after)
	require.NoError(t, err)
	require.Equal(t, []string{"a.kind:read", "b.kind:read"}, again.Authority.ServiceDependencies[0].Scopes)

	for name, change := range map[string]func(*solutionhost.ServiceDependency){
		"an undeclared binding": func(d *solutionhost.ServiceDependency) { d.Binding = "absent" },
		"no method":             func(d *solutionhost.ServiceDependency) { d.Method = "" },
		"no scope":              func(d *solutionhost.ServiceDependency) { d.Scopes = nil },
		"every action":          func(d *solutionhost.ServiceDependency) { d.Scopes = []string{"a.kind:*"} },
		"a bare kind":           func(d *solutionhost.ServiceDependency) { d.Scopes = []string{"a.kind"} },
		"a scope twice":         func(d *solutionhost.ServiceDependency) { d.Scopes = []string{"a.kind:read", "a.kind:read"} },
	} {
		bad := valid(t)
		d := solutionhost.ServiceDependency{Method: "/wiki.Wiki/Summarize", Binding: binding, Scopes: []string{"a.kind:read"}}
		change(&d)
		bad.Authority.ServiceDependencies = []solutionhost.ServiceDependency{d}
		require.ErrorIs(t, bad.Validate(), solutionhost.ErrInvalid, name)
	}
	twice := valid(t)
	d := solutionhost.ServiceDependency{Method: "/wiki.Wiki/Summarize", Binding: binding, Scopes: []string{"a.kind:read"}}
	twice.Authority.ServiceDependencies = []solutionhost.ServiceDependency{d, d}
	require.ErrorIs(t, twice.Validate(), solutionhost.ErrInvalid)
}
