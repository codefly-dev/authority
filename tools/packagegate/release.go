package packagegate

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/semver"
)

// ReleaseOrderFile is the tagged libraries of the repository in the order
// their tags are pushed, relative to the repository's root.
const ReleaseOrderFile = "docs/release-order.json"

// Library is one tagged Go library of the repository.
type Library struct {
	// Module is its module path, and Directory where it lives.
	Module    string `json:"module"`
	Directory string `json:"directory"`
	// Released is the last tag pushed, and Next the tag that will carry the
	// tree as it stands: equal to Released when nothing changed since.
	Released string `json:"released"`
	Next     string `json:"next"`
}

type releaseOrder struct {
	Libraries []Library `json:"libraries"`
}

// ReleaseOrder holds every go.mod under root to the release order
// (ReleaseOrderFile) and answers each way one breaks it, sorted; none is a
// repository whose tags, pushed in the file's order, leave no consumer with a
// library that lacks what the module requiring it imports.
//
// A replace is read by this repository's builds and by nobody else's: a
// consumer resolves a module's require alone. So:
//
//   - a module that replaces a tagged library with this checkout's builds
//     against the library's tree, and must require the tag that will carry it
//     (Next). Left on the last tag, the module builds here and breaks wherever
//     it is consumed, the moment it imports what the tree added;
//   - a module that does not replace it resolves the library from its tags,
//     today, and must require one that exists (at most Released);
//   - a tagged library that requires another is listed after it, which is the
//     order the tags are pushed in.
func ReleaseOrder(root string) ([]string, error) {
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
	position := map[string]int{}
	var broken []string
	for i, l := range order.Libraries {
		if !semver.IsValid(l.Released) || !semver.IsValid(l.Next) || semver.Compare(l.Next, l.Released) < 0 {
			broken = append(broken, fmt.Sprintf("%s: %s is released at %q and next tagged %q; both are versions and next is not before released", ReleaseOrderFile, l.Module, l.Released, l.Next))
		}
		declared, err := readModule(filepath.Join(root, l.Directory, "go.mod"))
		if err != nil || declared.Module == nil || declared.Module.Mod.Path != l.Module {
			broken = append(broken, fmt.Sprintf("%s: %s is not the module at %s", ReleaseOrderFile, l.Module, l.Directory))
		}
		position[l.Module] = i
	}
	var files []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if !d.IsDir() && d.Name() == "go.mod" {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, path := range files {
		mod, err := readModule(path)
		if err != nil {
			return nil, err
		}
		name, _ := filepath.Rel(root, path)
		local := map[string]bool{}
		for _, r := range mod.Replace {
			if r.New.Version == "" {
				local[r.Old.Path] = true
			}
		}
		for _, r := range mod.Require {
			at, tagged := position[r.Mod.Path]
			if !tagged {
				continue
			}
			l := order.Libraries[at]
			switch {
			case local[l.Module] && r.Mod.Version != l.Next:
				broken = append(broken, fmt.Sprintf("%s builds %s from this checkout and requires %s; the tag that will carry what it builds against is %s, and a consumer reads the require alone", name, l.Module, r.Mod.Version, l.Next))
			case !local[l.Module] && semver.Compare(r.Mod.Version, l.Released) > 0:
				broken = append(broken, fmt.Sprintf("%s requires %s %s with no replace; the last tag pushed is %s, so nothing resolves it", name, l.Module, r.Mod.Version, l.Released))
			}
			if mine, isLibrary := position[mod.Module.Mod.Path]; isLibrary && mine < at {
				broken = append(broken, fmt.Sprintf("%s: %s requires %s and is listed before it; a tag is pushed after every tag it requires", ReleaseOrderFile, mod.Module.Mod.Path, l.Module))
			}
		}
	}
	sort.Strings(broken)
	return broken, nil
}

func readModule(path string) (*modfile.File, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return modfile.Parse(path, raw, nil)
}
