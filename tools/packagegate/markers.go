package packagegate

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// The four lines a merge leaves in a file it could not resolve. They are
// built, not written, so this file passes its own check.
var (
	markerOurs   = strings.Repeat("<", 7)
	markerBase   = strings.Repeat("|", 7)
	markerSplit  = strings.Repeat("=", 7)
	markerTheirs = strings.Repeat(">", 7)
)

// unread are the directories ConflictMarkers does not enter: git's own, and
// what .gitignore keeps out of a commit (dependencies, builds, a run's state).
var unread = map[string]bool{".git": true, "node_modules": true, ".venv": true, "__pycache__": true, ".pytest_cache": true,
	"dist": true, "build": true, ".cache": true, ".codefly": true, ".idea": true, ".vscode": true}

// ConflictMarkers reports every line under root that an unresolved merge
// left behind, as "<path>:<line>: <marker>": a line that begins with seven
// '<', '|' or '>' followed by a space or the end of the line, or that is
// exactly seven '='. Binary files are not read. A document that needs such a
// line (a heading underlined with exactly seven '=') says it another way.
func ConflictMarkers(root string) ([]string, error) {
	var found []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if unread[d.Name()] && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		lines, err := markedLines(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		for _, line := range lines {
			found = append(found, filepath.ToSlash(rel)+":"+line)
		}
		return nil
	})
	return found, err
}

func markedLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	if head, _ := r.Peek(8000); bytes.IndexByte(head, 0) >= 0 {
		return nil, nil // binary
	}
	var out []string
	for n := 1; ; n++ {
		// Only a line's first bytes say whether it is a marker: the rest of
		// a long line is read and dropped.
		head, err := r.ReadSlice('\n')
		line := string(head) // the slice is the reader's, gone at the next read
		for errors.Is(err, bufio.ErrBufferFull) {
			_, err = r.ReadSlice('\n')
		}
		if marker := markerOf(strings.TrimRight(line, "\r\n")); marker != "" {
			out = append(out, fmt.Sprintf("%d: %s", n, marker))
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return nil, err
		}
	}
}

// markerOf is the conflict marker line is, or empty.
func markerOf(line string) string {
	if line == markerSplit {
		return markerSplit
	}
	for _, marker := range []string{markerOurs, markerBase, markerTheirs} {
		if line == marker || strings.HasPrefix(line, marker+" ") {
			return marker
		}
	}
	return ""
}
