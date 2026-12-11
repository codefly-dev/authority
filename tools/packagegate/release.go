package packagegate

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/semver"
)

// ReleaseOrderFile is every Go module of the repository that another builds
// from the checkout, in the order their versions come to exist, relative to
// the repository's root.
const ReleaseOrderFile = "docs/release-order.json"

// Library is one Go module of the repository that another module builds from
// the checkout (a replace to its directory).
type Library struct {
	// Module is its module path, and Directory where it lives.
	Module    string `json:"module"`
	Directory string `json:"directory"`
	// Released is the last version that exists: a tag, or for a module that
	// is not tagged the pseudo-version of a commit on main.
	Released string `json:"released"`
	// Next is the version that carries the tree as it stands. It is Released
	// when the tree is the one Released carries, which Tree proves; otherwise
	// the tag to come.
	Next string `json:"next"`
	// Tree is the digest of the module's tree at Released (TreeDigest),
	// recorded when Next is Released: the checkout's tree must still be it.
	Tree string `json:"tree,omitempty"`
	// Carries says, in a few words, what the version to come carries that
	// Released does not: what the README tells the person who pushes it.
	// Set while Next is after Released, and only then.
	Carries string `json:"carries,omitempty"`
}

type releaseOrder struct {
	Libraries []Library `json:"libraries"`
}

// ReadReleaseOrder reads the release order under root.
func ReadReleaseOrder(root string) ([]Library, error) {
	raw, err := os.ReadFile(filepath.Join(root, ReleaseOrderFile))
	if err != nil {
		return nil, err
	}
	var order releaseOrder
	if err := json.Unmarshal(raw, &order); err != nil {
		return nil, fmt.Errorf("%s: %w", ReleaseOrderFile, err)
	}
	if len(order.Libraries) == 0 {
		return nil, fmt.Errorf("%s names no library", ReleaseOrderFile)
	}
	return order.Libraries, nil
}

// ReleaseOrder holds every go.mod under root to the release order
// (ReleaseOrderFile) and answers each way one breaks it, sorted; none is a
// repository whose versions, made to exist in the file's order, leave no
// consumer with a module that lacks what the module requiring it builds
// against.
//
// A replace is read by this repository's builds and by nobody else's: a
// consumer resolves a module's require alone. So, for every module of the
// repository, tagged or not:
//
//   - a module built from the checkout by another (a replace to its
//     directory) is listed. One nobody listed is one nobody checked;
//   - the module that builds it from the checkout requires the version that
//     carries what it builds against: Next. Left on an older one, it builds
//     here and breaks wherever it is consumed, the moment it uses what the
//     tree added since;
//   - Next is Released only while the checkout's tree is the one Released
//     carries (Tree). A tree that moved needs a version to come, since no
//     commit on main carries it before the merge;
//   - a module that does not replace it resolves it from what exists today,
//     and requires at most Released;
//   - a listed module that requires another is listed after it, which is the
//     order the versions come to exist in.
func ReleaseOrder(root string) ([]string, error) {
	libraries, err := ReadReleaseOrder(root)
	if err != nil {
		return nil, err
	}
	position := map[string]int{}
	directories := map[string]bool{}
	var broken []string
	for i, l := range libraries {
		// One entry a library: a second one would be held to nothing, since
		// every check below reads the last entry of a module.
		if _, twice := position[l.Module]; twice || directories[l.Directory] {
			broken = append(broken, fmt.Sprintf("%s: %s (%s) is listed twice; a library has one entry, and one place in the order", ReleaseOrderFile, l.Module, l.Directory))
		}
		directories[l.Directory] = true
		position[l.Module] = i
		if !semver.IsValid(l.Released) || !semver.IsValid(l.Next) || semver.Compare(l.Next, l.Released) < 0 {
			broken = append(broken, fmt.Sprintf("%s: %s is released at %q and next %q; both are versions and next is not before released", ReleaseOrderFile, l.Module, l.Released, l.Next))
		}
		declared, err := readModule(filepath.Join(root, l.Directory, "go.mod"))
		if err != nil || declared.Module == nil || declared.Module.Mod.Path != l.Module {
			broken = append(broken, fmt.Sprintf("%s: %s is not the module at %s", ReleaseOrderFile, l.Module, l.Directory))
			continue
		}
		if l.Next != l.Released {
			if strings.TrimSpace(l.Carries) == "" {
				broken = append(broken, fmt.Sprintf("%s: %s names %s to come and does not say, in carries, what it carries that %s does not: the README tells the person who pushes the tag", ReleaseOrderFile, l.Module, l.Next, l.Released))
			} else if why := notPlainText(l.Carries); why != "" {
				broken = append(broken, fmt.Sprintf("%s: what %s says %s carries is written into the README as it stands, so it is one line of plain text: %s", ReleaseOrderFile, l.Module, l.Next, why))
			}
			continue
		}
		if l.Carries != "" {
			broken = append(broken, fmt.Sprintf("%s: %s names no version to come and still says what one carries (%q): remove it when next is recorded as released", ReleaseOrderFile, l.Module, l.Carries))
		}
		// Nothing to come: the tree must be the one the released version
		// carries.
		tree, err := TreeDigest(filepath.Join(root, l.Directory))
		if err != nil {
			return nil, err
		}
		switch {
		case l.Tree == "":
			broken = append(broken, fmt.Sprintf("%s: %s names no version to come and records no tree for %s; record it (%s) once that version is known to carry this tree", ReleaseOrderFile, l.Module, l.Released, tree))
		case l.Tree != tree:
			broken = append(broken, fmt.Sprintf("%s changed since %s (its tree is %s, the release order records %s): %s does not carry what the checkout builds against, so name the version to come as next and require it", l.Directory, l.Released, tree, l.Tree, l.Released))
		}
	}
	files, err := moduleFiles(root)
	if err != nil {
		return nil, err
	}
	// Every module of the repository, by path: what a local replace may name.
	local := map[string]string{}
	parsed := map[string]*modfile.File{}
	for _, path := range files {
		mod, err := readModule(path)
		if err != nil {
			return nil, err
		}
		parsed[path] = mod
		if mod.Module != nil {
			local[mod.Module.Mod.Path] = filepath.Dir(path)
		}
	}
	for _, path := range files {
		mod := parsed[path]
		name, _ := filepath.Rel(root, path)
		replaced := map[string]bool{}
		for _, r := range mod.Replace {
			if r.New.Version == "" {
				replaced[r.Old.Path] = true
			}
		}
		for _, r := range mod.Require {
			at, listed := position[r.Mod.Path]
			if !listed {
				if _, ours := local[r.Mod.Path]; ours && replaced[r.Mod.Path] {
					broken = append(broken, fmt.Sprintf("%s builds %s from this checkout, and %s does not list it: nothing holds the required %s to what the checkout builds against", name, r.Mod.Path, ReleaseOrderFile, r.Mod.Version))
				}
				continue
			}
			l := libraries[at]
			switch {
			case replaced[l.Module] && r.Mod.Version != l.Next:
				broken = append(broken, fmt.Sprintf("%s builds %s from this checkout and requires %s; the version that carries what it builds against is %s, and a consumer reads the require alone", name, l.Module, r.Mod.Version, l.Next))
			case !replaced[l.Module] && semver.Compare(r.Mod.Version, l.Released) > 0:
				broken = append(broken, fmt.Sprintf("%s requires %s %s with no replace; the last version that exists is %s, so nothing resolves it", name, l.Module, r.Mod.Version, l.Released))
			}
			if mine, isLibrary := position[mod.Module.Mod.Path]; isLibrary {
				if mine < at {
					broken = append(broken, fmt.Sprintf("%s: %s requires %s and is listed before it; a version comes to exist after every version it requires", ReleaseOrderFile, mod.Module.Mod.Path, l.Module))
				}
				// Released means the version exists, and a version exists
				// only after every version it requires: a library recorded
				// as released whose tree requires another's version to come
				// was recorded too soon, or the other was not recorded.
				if me := libraries[mine]; me.Next == me.Released && l.Next != l.Released && semver.Compare(r.Mod.Version, l.Released) > 0 {
					broken = append(broken, fmt.Sprintf("%s: %s is recorded as released at %s, and its tree requires %s %s, which is still to come (released at %s): a version is released only after every version it requires", ReleaseOrderFile, me.Module, me.Released, l.Module, r.Mod.Version, l.Released))
				}
			}
		}
	}
	sort.Strings(broken)
	return broken, nil
}

// carriesMax is the longest a library's "carries" may be: a line of a table.
const carriesMax = 240

// notPlainText says why text is not one line of plain text, fit to stand in
// a table of the README as it is; empty when it is. The README renders
// Markdown and HTML, and what is written into it is not escaped: no control
// character (a line break among them), no HTML (angle brackets, an entity's
// ampersand), no table bar and no code mark, and not too long.
func notPlainText(text string) string {
	if len(text) > carriesMax {
		return fmt.Sprintf("it is %d bytes, more than %d", len(text), carriesMax)
	}
	for _, r := range text {
		switch {
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == '\u2028' || r == '\u2029':
			return fmt.Sprintf("it holds the control character %U", r)
		case strings.ContainsRune("<>&|`", r):
			return fmt.Sprintf("it holds %q, which a table of Markdown and HTML reads as its own", r)
		}
	}
	return ""
}

// TreeDigest is the digest of the module rooted at directory: every file it
// holds, by path and content, apart from the modules nested in it, hidden
// files and node_modules. Two trees with one digest build the same.
func TreeDigest(directory string) (string, error) {
	var lines []string
	err := filepath.WalkDir(directory, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path == directory {
				return nil
			}
			if strings.HasPrefix(d.Name(), ".") || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil {
				return filepath.SkipDir // another module
			}
			return nil
		}
		if strings.HasPrefix(d.Name(), ".") || !d.Type().IsRegular() {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		relative, _ := filepath.Rel(directory, path)
		lines = append(lines, fmt.Sprintf("%s %x", filepath.ToSlash(relative), sha256.Sum256(content)))
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(lines)
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(strings.Join(lines, "\n")))), nil
}

// moduleFiles is every go.mod under root.
func moduleFiles(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && path != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if !d.IsDir() && d.Name() == "go.mod" {
			files = append(files, path)
		}
		return nil
	})
	return files, err
}

func readModule(path string) (*modfile.File, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return modfile.Parse(path, raw, nil)
}
