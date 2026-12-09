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

// ConflictMarkers reports every line an unresolved merge left in files,
// paths relative to root, as "<path>:<line>: <marker>". The caller names the
// files: the repository's check names what git tracks (git ls-files), so
// nothing committed is skipped for the name of its directory, and nothing
// untracked is read.
//
// A marker is a line that begins with seven '<', '|' or '>' followed by a
// space or the end of the line. A line of exactly seven '=' is one only after
// a line of seven '<' in the same file with no closing seven '>' since: by
// itself it is a heading's underline, which a document may carry. Binary
// files are not read, and a path that is no regular file (a submodule, a
// symbolic link, a file deleted and not yet committed) is passed over.
func ConflictMarkers(root string, files []string) ([]string, error) {
	var found []string
	for _, file := range files {
		path := filepath.Join(root, filepath.FromSlash(file))
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		lines, err := markedLines(path)
		if err != nil {
			return nil, err
		}
		for _, line := range lines {
			found = append(found, filepath.ToSlash(file)+":"+line)
		}
	}
	return found, nil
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
	open := false // inside a conflict: after seven '<', before seven '>'
	for n := 1; ; n++ {
		// Only a line's first bytes say whether it is a marker: the rest of
		// a long line is read and dropped.
		head, err := r.ReadSlice('\n')
		line := string(head) // the slice is the reader's, gone at the next read
		for errors.Is(err, bufio.ErrBufferFull) {
			_, err = r.ReadSlice('\n')
		}
		marker := markerOf(strings.TrimRight(line, "\r\n"))
		switch marker {
		case markerOurs:
			open = true
		case markerTheirs:
			open = false
		case markerSplit:
			if !open {
				marker = ""
			}
		}
		if marker != "" {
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

// markerOf is the marker line begins with, or empty. Seven '=' is one only
// as the whole line.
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
