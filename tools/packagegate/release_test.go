package packagegate

import (
	"fmt"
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
		"a library listed twice": {
			order:  order(clientLibrary, hopLibrary, library(client, "libraries/client/go", "v0.4.0", "v0.6.0")),
			hopMod: "module " + hop + "\nrequire " + client + " v0.6.0\nreplace " + client + " => ../../client/go\n",
			want:   client + " (libraries/client/go) is listed twice",
		},
		"a library recorded as released whose tree requires a version to come": {
			order:  order(clientLibrary, library(hop, "libraries/hop/go", "v0.5.0", "v0.5.0", "sha256:0000")),
			hopMod: "module " + hop + "\nrequire " + client + " v0.5.0\nreplace " + client + " => ../../client/go\n",
			want:   hop + " is recorded as released at v0.5.0, and its tree requires " + client + " v0.5.0, which is still to come (released at v0.4.0)",
		},
		"what a version carries, on two lines": {
			order:  order(strings.Replace(clientLibrary, "what it adds", `a fix\nand a second line`, 1), hopLibrary),
			hopMod: "module " + hop + "\nrequire " + client + " v0.5.0\nreplace " + client + " => ../../client/go\n",
			want:   "it is one line of plain text: it holds the control character U+000A",
		},
		"what a version carries, with HTML in it": {
			order:  order(strings.Replace(clientLibrary, "what it adds", `a fix <img src=x onerror=alert(1)>`, 1), hopLibrary),
			hopMod: "module " + hop + "\nrequire " + client + " v0.5.0\nreplace " + client + " => ../../client/go\n",
			want:   `it holds '<', which a table of Markdown and HTML reads as its own`,
		},
		"what a version carries, with a table bar in it": {
			order:  order(strings.Replace(clientLibrary, "what it adds", `a fix | libraries/hop/go/v9.9.9`, 1), hopLibrary),
			hopMod: "module " + hop + "\nrequire " + client + " v0.5.0\nreplace " + client + " => ../../client/go\n",
			want:   `it holds '|'`,
		},
		"what a version carries, with a control character in it": {
			order:  order(strings.Replace(clientLibrary, "what it adds", `a fix\u001b[2K`, 1), hopLibrary),
			hopMod: "module " + hop + "\nrequire " + client + " v0.5.0\nreplace " + client + " => ../../client/go\n",
			want:   "it holds the control character U+001B",
		},
		"what a version carries, at length": {
			order:  order(strings.Replace(clientLibrary, "what it adds", strings.Repeat("and more ", 40), 1), hopLibrary),
			hopMod: "module " + hop + "\nrequire " + client + " v0.5.0\nreplace " + client + " => ../../client/go\n",
			want:   "more than 240",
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

// RequireHistoryEnvironment, when set, makes a check of the release order
// that this checkout cannot make (it has no history, or no tags) a failure,
// as it is in CI: `make verify` sets it. Unset, such a check is skipped,
// never passed, and says so on standard error.
const RequireHistoryEnvironment = "PACKAGEGATE_REQUIRE_HISTORY"

// historyRequired is whether a check this checkout cannot make must fail.
func historyRequired(getenv func(string) string) bool {
	return getenv("CI") != "" || getenv(RequireHistoryEnvironment) != ""
}

// unchecked ends a test that could not check the release order against the
// repository: failed where the history is required, and otherwise skipped,
// with a line on standard error that a run's last lines show. It is never
// passed: a check that read nothing held nothing.
func unchecked(t *testing.T, format string, args ...any) {
	t.Helper()
	what := fmt.Sprintf(format, args...)
	if historyRequired(os.Getenv) {
		t.Fatalf("%s: the release order is never taken on trust here (CI, or %s set); the checkout needs the repository's history and tags (git fetch --tags --unshallow; in CI, fetch-depth 0)", what, RequireHistoryEnvironment)
	}
	fmt.Fprintf(os.Stderr, "packagegate: release order NOT checked against the repository: %s (%s; set %s=1, as `make verify` does, to fail here)\n", what, t.Name(), RequireHistoryEnvironment)
	t.Skipf("NOT checked: %s", what)
}

// tagged is whether this checkout has any of the repository's tags.
func tagged(root string) bool {
	out, err := exec.Command("git", "-C", root, "tag", "--list", "libraries/*").Output()
	return err == nil && len(strings.TrimSpace(string(out))) > 0
}

func TestAnUncheckedReleaseOrderFailsWhereTheHistoryIsRequired(t *testing.T) {
	for name, tc := range map[string]struct {
		environment map[string]string
		required    bool
	}{
		"in CI":                          {map[string]string{"CI": "true"}, true},
		"where make verify asks for it":  {map[string]string{RequireHistoryEnvironment: "1"}, true},
		"on a developer's plain go test": {nil, false},
	} {
		if got := historyRequired(func(key string) string { return tc.environment[key] }); got != tc.required {
			t.Errorf("%s: an unchecked release order must fail = %v, want %v", name, got, tc.required)
		}
	}
}

// Each tree the release order records is the tree of the commit its
// pseudo-version names, read from the repository's history: the record is
// never taken on trust in CI, where an edited record would otherwise satisfy
// the gate. CI gives this job the history (go.yml), and a commit missing
// there fails the test, as it does under `make verify`. A developer's
// shallow checkout has nothing to read it from: the test is skipped there,
// never passed, and says so on standard error.
func TestARecordedTreeIsTheOneItsCommitCarries(t *testing.T) {
	root := filepath.Join("..", "..")
	libraries, err := ReadReleaseOrder(root)
	if err != nil {
		t.Fatal(err)
	}
	read, recorded := 0, 0
	var unread []string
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
			unread = append(unread, fmt.Sprintf("%s at %s", l.Directory, commit))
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
	if len(unread) > 0 {
		unchecked(t, "%d of %d recorded trees could not be read from their commits, which this checkout does not have: %s", len(unread), recorded, strings.Join(unread, ", "))
	}
}

// The versions the release order names are held to the repository's tags:
// every version recorded as released, of a library that is tagged, is a tag
// (the record is not taken on its word that a version exists), and no
// version recorded as to come is one already (a tag that exists is never
// pushed again: the name is taken, or the record was not brought up to date
// after the tags were cut). The README's account is written from the
// record, so a tag that was never cut, or one that was, reaches a reader
// through neither. Read from the repository's tags; a checkout that has
// none is skipped, never passed, and says so.
func TestTheVersionsTheReleaseOrderNamesAreHeldToTheRepositorysTags(t *testing.T) {
	root := filepath.Join("..", "..")
	libraries, err := ReadReleaseOrder(root)
	if err != nil {
		t.Fatal(err)
	}
	if !tagged(root) {
		unchecked(t, "this checkout has none of the repository's tags, so no released version was held to a tag and no version to come was checked for one")
	}
	for _, missing := range unreleased(root, libraries) {
		t.Errorf("%s: the release order records it as released, and this checkout has no such tag (fetch the repository's tags if it was cut since)", missing)
	}
	for _, exists := range taken(root, libraries) {
		t.Errorf("%s: the release order records it as to come, and it is a tag already: record it as released, or name another version", exists)
	}
}

// unreleased is every tag the record calls released that root does not have.
func unreleased(root string, libraries []Library) []string {
	var missing []string
	for _, l := range libraries {
		if module.IsPseudoVersion(l.Released) {
			continue
		}
		if tag := l.Directory + "/" + l.Released; !isTag(root, tag) {
			missing = append(missing, tag)
		}
	}
	return missing
}

// taken is every tag the record calls to come that root already has.
func taken(root string, libraries []Library) []string {
	var exists []string
	for _, l := range libraries {
		if l.Next == l.Released {
			continue
		}
		if tag := l.Directory + "/" + l.Next; isTag(root, tag) {
			exists = append(exists, tag)
		}
	}
	return exists
}

func isTag(root, tag string) bool {
	return exec.Command("git", "-C", root, "cat-file", "-e", "refs/tags/"+tag+"^{commit}").Run() == nil
}

func TestAVersionThatWasNeverTaggedAndOneThatAlreadyIsAreFound(t *testing.T) {
	root := filepath.Join("..", "..")
	if !isTag(root, "libraries/authority-client/go/v0.5.0") {
		unchecked(t, "this checkout has none of the repository's tags to tell a tag from none")
	}
	got := unreleased(root, []Library{
		{Directory: "libraries/authority-client/go", Released: "v0.5.0"},
		{Directory: "libraries/authority-client/go", Released: "v0.4.7"},
		{Directory: "libraries/resources/go", Released: "v0.0.0-20261209223401-7d5e322fb126"},
	})
	if len(got) != 1 || got[0] != "libraries/authority-client/go/v0.4.7" {
		t.Fatalf("of a tag that exists, one that never did and an untagged library, the missing are %v", got)
	}
	got = taken(root, []Library{
		{Directory: "libraries/authority-client/go", Released: "v0.4.0", Next: "v0.5.0"},
		{Directory: "libraries/authority-client/go", Released: "v0.5.0", Next: "v0.5.0"},
		{Directory: "libraries/authority-client/go", Released: "v0.5.0", Next: "v99.0.0"},
	})
	if len(got) != 1 || got[0] != "libraries/authority-client/go/v0.5.0" {
		t.Fatalf("of a version to come that is a tag already, one released and one nobody cut, those taken are %v", got)
	}
}
