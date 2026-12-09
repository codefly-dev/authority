package packagegate

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// No file of the repository carries a line an unresolved merge left behind.
// It is run with the policy gate (make policy-gate) and with this module's
// tests in CI.
func TestNoCommittedConflictMarkers(t *testing.T) {
	found, err := ConflictMarkers(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if len(found) > 0 {
		t.Fatalf("unresolved merge conflict markers:\n  %s", strings.Join(found, "\n  "))
	}
}

// The check finds each of the four markers at the start of a line, and
// nothing else: a marker inside a line, a longer run, a binary file and what
// git ignores are left alone.
func TestConflictMarkersAreFoundAtTheStartOfALineOnly(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("docs/merged.md", "# title\n"+markerOurs+" HEAD\nours\n"+markerBase+" base\nbase\n"+markerSplit+"\ntheirs\n"+markerTheirs+" branch\nend\n")
	write("crlf.txt", "a\r\n"+markerSplit+"\r\n"+markerTheirs+"\r\n")
	write("clean.md", "Title\n"+markerSplit+"=\n\ncode "+markerOurs+" inline\n  "+markerTheirs+" indented\n"+markerOurs+"x\n"+strings.Repeat("x", 100000)+markerSplit+"\n")
	write("image.bin", "\x00\n"+markerOurs+" HEAD\n")
	write("node_modules/dep/readme.md", markerOurs+" HEAD\n")
	write(".git/MERGE_MSG", markerOurs+" HEAD\n")
	found, err := ConflictMarkers(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"crlf.txt:2: " + markerSplit, "crlf.txt:3: " + markerTheirs,
		"docs/merged.md:2: " + markerOurs, "docs/merged.md:4: " + markerBase, "docs/merged.md:6: " + markerSplit, "docs/merged.md:8: " + markerTheirs,
	}
	slices.Sort(found)
	if !slices.Equal(found, want) {
		t.Fatalf("found %v\nwant  %v", found, want)
	}
}
