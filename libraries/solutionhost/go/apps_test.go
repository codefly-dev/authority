package solutionhost_test

import (
	"bytes"
	"testing"

	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"github.com/stretchr/testify/require"
)

func appManifest(t *testing.T) *solutionhost.ModuleManifest {
	t.Helper()
	m := valid(t)
	m.Kind = solutionhost.KindSolution
	m.Apps = []solutionhost.SolutionApp{{
		Solution: m.Alias, Name: "reader", Title: "Reader",
		Actions: []solutionhost.AppAction{
			{Label: "Profiles", Operation: "profiles.list", Call: &solutionhost.AppCall{
				Audience: "modelservice", Binding: "model", Procedure: "/models.v1.Profiles/ListProfiles",
				Input: "organization", Scopes: []string{"modelservice.profiles:read"},
			}},
			{Label: "Details", Operation: "profiles.details"},
		},
	}}
	return m
}

func TestSolutionAppsRequireBoundReads(t *testing.T) {
	type manifest = solutionhost.ModuleManifest
	for name, change := range map[string]func(*manifest){
		"module":            func(m *manifest) { m.Kind = solutionhost.KindModule },
		"withdrawal":        func(m *manifest) { apps := m.Apps; *m = *removed(t); m.Kind = solutionhost.KindSolution; m.Apps = apps },
		"empty":             func(m *manifest) { m.Apps = []solutionhost.SolutionApp{} },
		"wrong solution":    func(m *manifest) { m.Apps[0].Solution = "other" },
		"wrong principal":   func(m *manifest) { m.Authority.Principal = "other" },
		"no authority":      func(m *manifest) { m.Authority = nil },
		"duplicate":         func(m *manifest) { m.Apps = append(m.Apps, m.Apps[0]) },
		"name":              func(m *manifest) { m.Apps[0].Name = "../reader" },
		"title":             func(m *manifest) { m.Apps[0].Title = " \uFEFF " },
		"label":             func(m *manifest) { m.Apps[0].Actions[0].Label = "a\nb" },
		"operation":         func(m *manifest) { m.Apps[0].Actions[0].Operation = "profiles..list" },
		"duplicate action":  func(m *manifest) { m.Apps[0].Actions[1] = m.Apps[0].Actions[0] },
		"no call":           func(m *manifest) { m.Apps[0].Actions[0].Call = nil },
		"missing privilege": func(m *manifest) { delete(m.Authority.Bindings[0].Operations, "invoke") },
		"conflicting calls": func(m *manifest) {
			other := appManifest(t).Apps[0]
			other.Name = "search"
			other.Actions[0].Call.Input = "empty"
			m.Apps = append(m.Apps, other)
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := appManifest(t)
			change(m)
			_, err := solutionhost.SignedPayload(m)
			require.ErrorIs(t, err, solutionhost.ErrInvalid)
		})
	}
	for name, change := range map[string]func(*solutionhost.AppCall){
		"missing binding": func(c *solutionhost.AppCall) { c.Binding = "other" },
		"audience":        func(c *solutionhost.AppCall) { c.Audience = "other" },
		"write":           func(c *solutionhost.AppCall) { c.Procedure = "/models.v1.Profiles/DeleteProfile" },
		"path":            func(c *solutionhost.AppCall) { c.Procedure += "?write=true" },
		"input":           func(c *solutionhost.AppCall) { c.Input = "request" },
		"no scopes":       func(c *solutionhost.AppCall) { c.Scopes = nil },
		"nonread scope":   func(c *solutionhost.AppCall) { c.Scopes[0] = "modelservice.profiles:invoke" },
		"duplicate scope": func(c *solutionhost.AppCall) { c.Scopes = append(c.Scopes, c.Scopes[0]) },
		"wider scope":     func(c *solutionhost.AppCall) { c.Scopes = append(c.Scopes, "private:list") },
	} {
		t.Run(name, func(t *testing.T) {
			m := appManifest(t)
			change(m.Apps[0].Actions[0].Call)
			require.ErrorIs(t, m.Validate(), solutionhost.ErrInvalid)
		})
	}
}

func TestSolutionAppsAreSigned(t *testing.T) {
	m := appManifest(t)
	data, err := solutionhost.Marshal(m)
	require.NoError(t, err)
	read, err := solutionhost.Parse(data)
	require.NoError(t, err)
	require.Equal(t, m.Apps, read.Apps)
	for _, bad := range []string{"name: true", "name: 42", "name: reader\n      grants: []"} {
		_, err := solutionhost.Parse(bytes.Replace(data, []byte("name: reader"), []byte(bad), 1))
		require.ErrorIs(t, err, solutionhost.ErrInvalid)
	}
	carrier := signedManifest(t, m)
	delivered, err := solutionhost.VerifyDelivered(t.Context(), carrier, testVerifier(t))
	require.NoError(t, err)
	got, err := delivered.Manifest()
	require.NoError(t, err)
	require.Equal(t, m.Apps, got.Apps)
	before, err := m.Digest()
	require.NoError(t, err)
	m.Apps[0].Actions[0].Call.Procedure = "/models.v1.Profiles/GetProfile"
	after, err := m.Digest()
	require.NoError(t, err)
	require.NotEqual(t, before, after)
	carrier.Document, err = solutionhost.SignedPayload(m)
	require.NoError(t, err)
	_, err = solutionhost.VerifyDelivered(t.Context(), carrier, testVerifier(t))
	require.ErrorIs(t, err, solutionhost.ErrUnsigned)
}

func TestSolutionAppsCanonicalOrder(t *testing.T) {
	m := appManifest(t)
	other := appManifest(t).Apps[0]
	other.Name = "browse"
	m.Apps = append(m.Apps, other)
	m.Authority.Bindings[0].Operations["invoke"] = append(m.Authority.Bindings[0].Operations["invoke"], "items:list")
	for _, app := range m.Apps {
		c := app.Actions[0].Call
		c.Scopes = append(c.Scopes, "items:list")
	}
	before, err := m.Digest()
	require.NoError(t, err)
	require.Equal(t, "reader", m.Apps[0].Name)
	require.Equal(t, "items:list", m.Apps[0].Actions[0].Call.Scopes[1])
	m.Apps[0], m.Apps[1] = m.Apps[1], m.Apps[0]
	scopes := m.Apps[0].Actions[0].Call.Scopes
	scopes[0], scopes[1] = scopes[1], scopes[0]
	after, err := m.Digest()
	require.NoError(t, err)
	require.Equal(t, before, after)
	actions := m.Apps[0].Actions
	actions[0], actions[1] = actions[1], actions[0]
	after, err = m.Digest()
	require.NoError(t, err)
	require.NotEqual(t, before, after)
}
