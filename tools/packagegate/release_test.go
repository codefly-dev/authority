package packagegate

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/mod/module"
)

// Every go.mod of the repository requires, of each library the repository
// tags, the tag that carries what the module builds against: the tag to come
// where it builds the library from this checkout, a tag already pushed where
// it does not. A module left requiring the last tag of a library it builds
// from the checkout passes every build here and breaks its consumers, who
// read the require and never the replace.
func TestEveryModuleNamesTheReleaseThatCarriesWhatItBuildsAgainst(t *testing.T) {
	broken, err := ReleaseOrder(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range broken {
		t.Error(b)
	}
}

func TestTheReleaseOrderRefuses(t *testing.T) {
	const client, hop = "example.test/libraries/client/go", "example.test/libraries/hop/go"
	order := func(libraries ...string) string {
		return `{"libraries":[` + strings.Join(libraries, ",") + `]}`
	}
	library := func(module, directory, released, next string, tree ...string) string {
		recorded := ""
		if len(tree) > 0 {
			recorded = `,"tree":"` + tree[0] + `"`
		}
		if next != released && !strings.HasPrefix(directory, "uncarried:") {
			recorded += `,"carries":"what it adds"`
		}
		return `{"module":"` + module + `","directory":"` + strings.TrimPrefix(directory, "uncarried:") + `","released":"` + released + `","next":"` + next + `"` + recorded + `}`
	}
	clientLibrary, hopLibrary := library(client, "libraries/client/go", "v0.4.0", "v0.5.0"), library(hop, "libraries/hop/go", "v0.4.0", "v0.5.0")
	for name, tc := range map[string]struct {
		order     string
		hopMod    string
		consumer  string
		want      string
		wantClean bool
	}{
		"a module built against the checkout that requires the tag to come": {
			order:     order(clientLibrary, hopLibrary),
			hopMod:    "module " + hop + "\nrequire " + client + " v0.5.0\nreplace " + client + " => ../../client/go\n",
			consumer:  "module example.test/consumer\nrequire " + hop + " v0.4.0\n",
			wantClean: true,
		},
		"a module built against the checkout that still requires the last tag": {
			order:  order(clientLibrary, hopLibrary),
			hopMod: "module " + hop + "\nrequire " + client + " v0.4.0\nreplace " + client + " => ../../client/go\n",
			want:   "libraries/hop/go/go.mod builds " + client + " from this checkout and requires v0.4.0; the version that carries what it builds against is v0.5.0",
		},
		"a module that requires a tag nobody pushed, with no replace": {
			order:    order(clientLibrary, hopLibrary),
			hopMod:   "module " + hop + "\nrequire " + client + " v0.5.0\nreplace " + client + " => ../../client/go\n",
			consumer: "module example.test/consumer\nrequire " + hop + " v0.5.0\n",
			want:     "consumer/go.mod requires " + hop + " v0.5.0 with no replace; the last version that exists is v0.4.0",
		},
		"a library listed before one it requires": {
			order:  order(hopLibrary, clientLibrary),
			hopMod: "module " + hop + "\nrequire " + client + " v0.5.0\nreplace " + client + " => ../../client/go\n",
			want:   hop + " requires " + client + " and is listed before it",
		},
		"a module built from the checkout that the order does not list": {
			order:    order(clientLibrary, hopLibrary),
			hopMod:   "module " + hop + "\nrequire " + client + " v0.5.0\nreplace " + client + " => ../../client/go\n",
			consumer: "module example.test/consumer\nrequire example.test/libraries/extra/go v0.0.0-20260101000000-000000000000\nreplace example.test/libraries/extra/go => ../libraries/extra/go\n",
			want:     "consumer/go.mod builds example.test/libraries/extra/go from this checkout, and docs/release-order.json does not list it",
		},
		"a module that changed since the version every require of it names": {
			order:  order(library(client, "libraries/client/go", "v0.4.0", "v0.4.0", "sha256:0000"), hopLibrary),
			hopMod: "module " + hop + "\nrequire " + client + " v0.4.0\nreplace " + client + " => ../../client/go\n",
			want:   "libraries/client/go changed since v0.4.0",
		},
		"a module with nothing to come and no tree recorded": {
			order:  order(library(client, "libraries/client/go", "v0.4.0", "v0.4.0"), hopLibrary),
			hopMod: "module " + hop + "\nrequire " + client + " v0.4.0\nreplace " + client + " => ../../client/go\n",
			want:   "names no version to come and records no tree for v0.4.0",
		},
		"a version to come that does not say what it carries": {
			order:  order(library(client, "uncarried:libraries/client/go", "v0.4.0", "v0.5.0"), hopLibrary),
			hopMod: "module " + hop + "\nrequire " + client + " v0.5.0\nreplace " + client + " => ../../client/go\n",
			want:   "names v0.5.0 to come and does not say, in carries, what it carries that v0.4.0 does not",
		},
		"a library with nothing to come that still says what one carries": {
			order:  order(strings.Replace(library(client, "libraries/client/go", "v0.4.0", "v0.4.0", "sha256:0000"), `}`, `,"carries":"left behind"}`, 1), hopLibrary),
			hopMod: "module " + hop + "\nrequire " + client + " v0.4.0\nreplace " + client + " => ../../client/go\n",
			want:   "names no version to come and still says what one carries",
		},
		"a next tag before the last one pushed": {
			order:  order(library(client, "libraries/client/go", "v0.4.0", "v0.3.0"), hopLibrary),
			hopMod: "module " + hop + "\nrequire " + client + " v0.3.0\nreplace " + client + " => ../../client/go\n",
			want:   "next is not before released",
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			write := func(path, content string) {
				t.Helper()
				full := filepath.Join(root, path)
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			write(ReleaseOrderFile, tc.order)
			write("libraries/client/go/go.mod", "module "+client+"\n")
			write("libraries/extra/go/go.mod", "module example.test/libraries/extra/go\n")
			write("libraries/hop/go/go.mod", tc.hopMod)
			if tc.consumer != "" {
				write("consumer/go.mod", tc.consumer)
			}
			broken, err := ReleaseOrder(root)
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantClean {
				if len(broken) != 0 {
					t.Fatalf("a repository in release order was refused: %v", broken)
				}
				return
			}
			if !strings.Contains(strings.Join(broken, "\n"), tc.want) {
				t.Fatalf("want a refusal naming %q, got %v", tc.want, broken)
			}
		})
	}
}

// A module whose tree is unchanged since the version its requirers name is
// held to that tree: the digest the release order records, and so the commit
// its pseudo-version names, builds what the checkout builds. A module nobody
// changed passes; one file changed and the same pin is refused.
func TestAnUnchangedModuleIsHeldToTheTreeItsVersionCarries(t *testing.T) {
	const client = "example.test/libraries/client/go"
	root := t.TempDir()
	write := func(path, content string) {
		t.Helper()
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const pin = "v0.0.0-20260101000000-0123456789ab"
	write("libraries/client/go/go.mod", "module "+client+"\n")
	write("libraries/client/go/client.go", "package client\n")
	write("consumer/go.mod", "module example.test/consumer\nrequire "+client+" "+pin+"\nreplace "+client+" => ../libraries/client/go\n")
	tree, err := TreeDigest(filepath.Join(root, "libraries/client/go"))
	if err != nil {
		t.Fatal(err)
	}
	write(ReleaseOrderFile, `{"libraries":[{"module":"`+client+`","directory":"libraries/client/go","released":"`+pin+`","next":"`+pin+`","tree":"`+tree+`"}]}`)
	if broken, err := ReleaseOrder(root); err != nil || len(broken) != 0 {
		t.Fatalf("a module unchanged since its pinned commit was refused: %v %v", broken, err)
	}
	// What a consumer of the pinned commit does not have.
	write("libraries/client/go/client.go", "package client\n\ntype ServiceDependency struct{}\n")
	broken, err := ReleaseOrder(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(broken) != 1 || !strings.Contains(broken[0], "libraries/client/go changed since "+pin) || !strings.Contains(broken[0], "does not carry what the checkout builds against") {
		t.Fatalf("a module changed behind an old pin was not refused by name: %v", broken)
	}
}

// Each tree the release order records is the tree of the commit its
// pseudo-version names, read from the repository's history: the record is
// never taken on trust in CI, where an edited record would otherwise satisfy
// the gate. CI gives this job the history (go.yml), and a commit missing
// there fails the test. A developer's shallow checkout has nothing to read it
// from, and says so.
func TestARecordedTreeIsTheOneItsCommitCarries(t *testing.T) {
	root := filepath.Join("..", "..")
	libraries, err := ReadReleaseOrder(root)
	if err != nil {
		t.Fatal(err)
	}
	read, recorded := 0, 0
	for _, l := range libraries {
		if l.Tree == "" {
			continue
		}
		commit := l.Released[strings.LastIndex(l.Released, "-")+1:]
		if !module.IsPseudoVersion(l.Released) {
			commit = strings.TrimPrefix(l.Module, "github.com/codefly-dev/authority/") + "/" + l.Released // its tag
		}
		recorded++
		if err := exec.Command("git", "-C", root, "cat-file", "-e", commit+"^{commit}").Run(); err != nil {
			if os.Getenv("CI") != "" {
				t.Errorf("%s: commit %s is not in this checkout's history, so its recorded tree %s cannot be read from it: in CI the record is never taken on trust (the job needs the history: fetch-depth 0)", l.Module, commit, l.Tree)
				continue
			}
			t.Logf("%s: commit %s is not in this checkout's history; its recorded tree is not read here", l.Module, commit)
			continue
		}
		at := t.TempDir()
		archive := exec.Command("git", "-C", root, "archive", commit, l.Directory)
		extract := exec.Command("tar", "-x", "-C", at)
		pipe, err := archive.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		extract.Stdin = pipe
		if err := extract.Start(); err != nil {
			t.Fatal(err)
		}
		if err := archive.Run(); err != nil {
			t.Fatalf("archive %s at %s: %v", l.Directory, commit, err)
		}
		if err := extract.Wait(); err != nil {
			t.Fatal(err)
		}
		tree, err := TreeDigest(filepath.Join(at, l.Directory))
		if err != nil {
			t.Fatal(err)
		}
		if tree != l.Tree {
			t.Errorf("%s: the release order records tree %s for %s, and commit %s carries %s", l.Module, l.Tree, l.Released, commit, tree)
		}
		read++
	}
	t.Logf("%d of %d recorded tree(s) read from their commits", read, recorded)
}

// Every version the release order records as released, of a library that is
// tagged, is a tag of this repository: the record is not taken on its word
// that a version exists. The README's account is written from the record, so
// a tag that was never cut cannot reach a reader through either. Read from
// the repository's tags, which CI gives this job (go.yml, fetch-depth 0); a
// checkout without them says so and checks nothing.
func TestEveryReleasedTagExists(t *testing.T) {
	root := filepath.Join("..", "..")
	libraries, err := ReadReleaseOrder(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, missing := range unreleased(root, libraries) {
		if os.Getenv("CI") != "" {
			t.Errorf("%s: the release order records it as released, and this repository has no such tag", missing)
			continue
		}
		t.Logf("%s is recorded as released and is not a tag of this checkout (its tags may not be fetched); CI fails on it", missing)
	}
}

// unreleased is every tag the record calls released that root does not have.
func unreleased(root string, libraries []Library) []string {
	var missing []string
	for _, l := range libraries {
		if module.IsPseudoVersion(l.Released) {
			continue
		}
		tag := l.Directory + "/" + l.Released
		if err := exec.Command("git", "-C", root, "cat-file", "-e", "refs/tags/"+tag+"^{commit}").Run(); err != nil {
			missing = append(missing, tag)
		}
	}
	return missing
}

func TestAReleasedVersionThatWasNeverTaggedIsFound(t *testing.T) {
	root := filepath.Join("..", "..")
	if err := exec.Command("git", "-C", root, "cat-file", "-e", "refs/tags/libraries/authority-client/go/v0.5.0^{commit}").Run(); err != nil {
		t.Skip("this checkout has no tags to read")
	}
	got := unreleased(root, []Library{
		{Directory: "libraries/authority-client/go", Released: "v0.5.0"},
		{Directory: "libraries/authority-client/go", Released: "v0.4.7"},
		{Directory: "libraries/resources/go", Released: "v0.0.0-20261209223401-7d5e322fb126"},
	})
	if len(got) != 1 || got[0] != "libraries/authority-client/go/v0.4.7" {
		t.Fatalf("of a tag that exists, one that never did and an untagged library, the missing are %v", got)
	}
}
