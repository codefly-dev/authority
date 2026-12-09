package packagegate

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// No file git tracks carries a line an unresolved merge left behind. It is
// run with the policy gate (make policy-gate) and with this module's tests in
// CI. The files are the ones git tracks, whatever their directory is called.
func TestNoCommittedConflictMarkers(t *testing.T) {
	root := filepath.Join("..", "..")
	found, err := ConflictMarkers(root, tracked(t, root))
	if err != nil {
		t.Fatal(err)
	}
	if len(found) > 0 {
		t.Fatalf("unresolved merge conflict markers:\n  %s", strings.Join(found, "\n  "))
	}
}

// tracked is every path git tracks under root, relative to it.
func tracked(t *testing.T, root string) []string {
	t.Helper()
	out, err := exec.Command("git", "-C", root, "ls-files", "-z").Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	files := strings.Split(strings.TrimRight(string(out), "\x00"), "\x00")
	if len(files) < 100 {
		t.Fatalf("git ls-files names %d files: this is not the repository", len(files))
	}
	return files
}

// The check reads exactly the files it is given, in any directory, and finds
// each marker at the start of a line: seven '=' only inside a conflict, so a
// heading underlined with seven '=' passes; a marker inside a line, a longer
// run, and a binary file are left alone.
func TestConflictMarkersAreFoundInTheFilesNamed(t *testing.T) {
	dir := t.TempDir()
	var files []string
	write := func(name, content string) {
		t.Helper()
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		files = append(files, name)
	}
	write("docs/merged.md", "# title\n"+markerOurs+" HEAD\nours\n"+markerBase+" base\nbase\n"+markerSplit+"\ntheirs\n"+markerTheirs+" branch\nend\n")
	// A directory a walk would skip by name is read when git tracks it.
	write("docs/build/x.md", markerOurs+" HEAD\na\n"+markerSplit+"\nb\n"+markerTheirs+" other\n")
	write("crlf.txt", "a\r\n"+markerOurs+"\r\n"+markerSplit+"\r\n"+markerTheirs+"\r\n")
	// A half-cleaned conflict: the opening marker and the split are left.
	write("half.txt", markerOurs+" HEAD\nours\n"+markerSplit+"\ntheirs\n")
	// A setext or RST heading, before any conflict and after one is closed.
	write("heading.rst", "Title\n"+markerSplit+"\n\ntext\n")
	write("after.md", markerOurs+" HEAD\n"+markerTheirs+" x\nTitle\n"+markerSplit+"\n")
	write("clean.md", "Title\n"+markerSplit+"=\n\ncode "+markerOurs+" inline\n  "+markerTheirs+" indented\n"+markerOurs+"x\n"+strings.Repeat("x", 100000)+markerSplit+"\n")
	write("image.bin", "\x00\n"+markerOurs+" HEAD\n")
	// What the caller does not name is not read; a name with no file is passed over.
	if err := os.WriteFile(filepath.Join(dir, "untracked.md"), []byte(markerOurs+" HEAD\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	files = append(files, "deleted.md")
	found, err := ConflictMarkers(dir, files)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"after.md:1: " + markerOurs, "after.md:2: " + markerTheirs,
		"crlf.txt:2: " + markerOurs, "crlf.txt:3: " + markerSplit, "crlf.txt:4: " + markerTheirs,
		"docs/build/x.md:1: " + markerOurs, "docs/build/x.md:3: " + markerSplit, "docs/build/x.md:5: " + markerTheirs,
		"docs/merged.md:2: " + markerOurs, "docs/merged.md:4: " + markerBase, "docs/merged.md:6: " + markerSplit, "docs/merged.md:8: " + markerTheirs,
		"half.txt:1: " + markerOurs, "half.txt:3: " + markerSplit,
	}
	slices.Sort(found)
	if !slices.Equal(found, want) {
		t.Fatalf("found %v\nwant  %v", found, want)
	}
}
