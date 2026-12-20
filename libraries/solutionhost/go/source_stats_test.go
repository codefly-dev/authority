package solutionhost_test

import (
	"math"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"github.com/codefly-dev/core/sourcestats"
	"github.com/stretchr/testify/require"
)

func TestSourceStatsRoundTripRequiresMeasuredTree(t *testing.T) {
	m := valid(t)
	stats := &sourcestats.Stats{Schema: sourcestats.SchemaV1}
	m.SetSourceStatistics(stats)
	require.ErrorIs(t, m.Validate(), solutionhost.ErrInvalid)
	stats.Languages = []sourcestats.Language{}
	raw, err := m.CanonicalBytes()
	require.NoError(t, err)
	parsed, err := solutionhost.Parse(raw)
	require.NoError(t, err)
	require.Equal(t, stats, parsed.SourceStatistics())
	stats.Languages = []sourcestats.Language{{Language: "go", Handwritten: math.MaxInt}, {Language: "rust", Tests: 1}}
	require.ErrorIs(t, m.Validate(), solutionhost.ErrInvalid)
}

func TestSourceStatsAreSignedAndOptional(t *testing.T) {
	m := valid(t)
	legacy, err := m.CanonicalBytes()
	require.NoError(t, err)
	require.NotContains(t, string(legacy), "source_stats")
	legacyYAML, err := solutionhost.Marshal(m)
	require.NoError(t, err)
	for _, block := range []string{"null", "{schema: codefly/source-stats/v1}", "{schema: codefly/source-stats/v1, languages: [{language: go, handwritten: 2, generated: 0}]}", "{schema: codefly/source-stats/v1, languages: [{language: go, handwritten: 2, generated: 0, tests: null}]}"} {
		_, err := solutionhost.Parse([]byte(strings.TrimSpace(string(legacyYAML)) + "\nsource_stats: " + block + "\n"))
		require.ErrorIs(t, err, solutionhost.ErrInvalid)
	}
	m.SetSourceStatistics(&sourcestats.Stats{Schema: sourcestats.SchemaV1, Languages: []sourcestats.Language{{Language: "go", Handwritten: 16, Tests: 5, Generated: 21}}})
	raw, err := m.CanonicalBytes()
	require.NoError(t, err)
	parsed, err := solutionhost.Parse(raw)
	require.NoError(t, err)
	require.Equal(t, m.SourceStatistics(), parsed.SourceStatistics())
	parsed.SourceStats.Languages[0].Tests++
	changed, err := parsed.CanonicalBytes()
	require.NoError(t, err)
	require.NotEqual(t, raw, changed)
	parsed.SourceStats.Languages[0].Tests = -1
	require.ErrorIs(t, parsed.Validate(), solutionhost.ErrInvalid)
	m.Removed = true
	m.Workloads = nil
	m.Endpoints = nil
	m.Authority = nil
	m.Frontend = nil
	m.Group = nil
	require.ErrorContains(t, m.Validate(), "source_stats")
}
