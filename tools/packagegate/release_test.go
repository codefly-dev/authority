package packagegate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	library := func(module, directory, released, next string) string {
		return `{"module":"` + module + `","directory":"` + directory + `","released":"` + released + `","next":"` + next + `"}`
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
			want:   "libraries/hop/go/go.mod builds " + client + " from this checkout and requires v0.4.0; the tag that will carry what it builds against is v0.5.0",
		},
		"a module that requires a tag nobody pushed, with no replace": {
			order:    order(clientLibrary, hopLibrary),
			hopMod:   "module " + hop + "\nrequire " + client + " v0.5.0\nreplace " + client + " => ../../client/go\n",
			consumer: "module example.test/consumer\nrequire " + hop + " v0.5.0\n",
			want:     "consumer/go.mod requires " + hop + " v0.5.0 with no replace; the last tag pushed is v0.4.0",
		},
		"a library listed before one it requires": {
			order:  order(hopLibrary, clientLibrary),
			hopMod: "module " + hop + "\nrequire " + client + " v0.5.0\nreplace " + client + " => ../../client/go\n",
			want:   hop + " requires " + client + " and is listed before it",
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
