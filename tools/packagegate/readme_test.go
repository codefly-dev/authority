package packagegate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The README's account of the release order is docs/release-order.json,
// rendered: the block between its markers is RenderReleaseOrder of the
// record byte for byte, and nothing else in the account names a version.
// The record is what the build is held to and the README is what the person
// pushing tags after a merge reads; the account, written by hand, once named
// a tagged library at a pseudo-version and five pushed tags as to come, and
// nothing failed.
func TestTheReadmeStatesTheRecordedReleaseOrder(t *testing.T) {
	broken, err := ReadmeReleaseOrder(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range broken {
		t.Error(b)
	}
}

func TestTheReadmeReleaseOrderRefuses(t *testing.T) {
	const pin = "v0.0.0-20260101000000-0123456789ab"
	const order = `{"libraries":[
		{"module":"example.test/libraries/resources/go","directory":"libraries/resources/go","released":"` + pin + `","next":"` + pin + `","tree":"sha256:00"},
		{"module":"example.test/libraries/host/go","directory":"libraries/host/go","released":"v0.1.0","next":"v0.1.0","tree":"sha256:00"},
		{"module":"example.test/libraries/client/go","directory":"libraries/client/go","released":"v0.5.0","next":"v0.5.1","carries":"a comment"},
		{"module":"example.test/libraries/hop/go","directory":"libraries/hop/go","released":"v0.5.0","next":"v0.6.0","carries":"new API"}
	]}`
	const block = `
| Order | Library | Released | To come |
| --- | --- | --- | --- |
| 1 | ` + "`libraries/resources/go`" + ` | not tagged; required at ` + "`" + pin + "`" + ` | nothing: its tree is the one the released version carries |
| 2 | ` + "`libraries/host/go`" + ` | ` + "`libraries/host/go/v0.1.0`" + ` | nothing: its tree is the one the released version carries |
| 3 | ` + "`libraries/client/go`" + ` | ` + "`libraries/client/go/v0.5.0`" + ` | ` + "`libraries/client/go/v0.5.1`" + `: a comment |
| 4 | ` + "`libraries/hop/go`" + ` | ` + "`libraries/hop/go/v0.5.0`" + ` | ` + "`libraries/hop/go/v0.6.0`" + `: new API |

Tags to push after the merge, in this order, each only once every one above it exists:

1. ` + "`libraries/client/go/v0.5.1`" + `
2. ` + "`libraries/hop/go/v0.6.0`" + `

Then the record, at once and before any other pull request merges: in ` + "`docs/release-order.json`" + ` each of these becomes ` + "`released`" + ` (with ` + "`next`" + ` equal to it, its ` + "`carries`" + ` removed and its ` + "`tree`" + ` recorded), and this account is written again from it (` + "`go run ./cmd/releaseorder -write`" + ` in ` + "`tools/packagegate`" + `). From the first tag pushed until that pull request lands, the package gate fails every pull request, on purpose: a version recorded as to come is a tag already (` + "`TestTheVersionsTheReleaseOrderNamesAreHeldToTheRepositorysTags`" + `). So the tags are pushed when nothing else is waiting to merge, and the record is the next thing merged; a pull request open meanwhile is rebased on it.
`
	readme := func(before, block, after string) string {
		return "# a repository\n\n`libraries/hop/go/v9.9.9` was a tag long ago, and is no part of the account.\n\n" +
			"**Release order.** The file lists the libraries in the order their\nversions come to exist. " + before + "\n\n" +
			ReleaseOrderBegin + block + ReleaseOrderEnd + "\n\n" + after + "\n\n" +
			"## The next section\n\n`libraries/hop/go/v9.9.9` is no part of the account either.\n"
	}
	for name, tc := range map[string]struct {
		readme string
		want   string
	}{
		"a README that says what the record says": {
			readme: readme("What it records now:", block, "The gate holds the block to the file."),
		},
		// The four a reader of prose let through.
		"a tag to come claimed as existing, without code marks": {
			readme: readme("The tag libraries/client/go/v0.5.1 exists already.", block, ""),
			want:   "the account names the version v0.5.1 outside the generated block",
		},
		"a tag that never existed, older than the one released": {
			readme: readme("The tags that exist: `libraries/client/go/v0.4.7`.", block, ""),
			want:   "the account names the version v0.4.7 outside the generated block",
		},
		"prose that reverses the order around a correct list": {
			readme: readme("", strings.Replace(block, "in this order, each only once every one above it exists", "in the reverse of this order, the last first", 1), ""),
			want:   "the block between the markers is not what docs/release-order.json records",
		},
		"a library claimed at a version, outside the block": {
			readme: readme("", block, "`host` stays at `v0.0.9`, and resources is at v1.2.3-rc.1."),
			want:   "the account names the version v0.0.9 outside the generated block",
		},
		// And the block itself, wherever it differs from the record.
		"a tag to come left out of the block": {
			readme: readme("", strings.Replace(block, "2. `libraries/hop/go/v0.6.0`\n", "", 1), ""),
			want:   "the block between the markers is not what docs/release-order.json records",
		},
		"the tags to come in another order": {
			readme: readme("", strings.Replace(strings.Replace(block, "1. `libraries/client/go/v0.5.1`", "1. `libraries/hop/go/v0.6.0`", 1), "2. `libraries/hop/go/v0.6.0`", "2. `libraries/client/go/v0.5.1`", 1), ""),
			want:   "the block between the markers is not what docs/release-order.json records",
		},
		"a released version that is not the record's": {
			readme: readme("", strings.Replace(block, "`libraries/host/go/v0.1.0`", "`libraries/host/go/v0.2.0`", 1), ""),
			want:   "the block between the markers is not what docs/release-order.json records",
		},
		"a tagged library written as untagged": {
			readme: readme("", strings.Replace(block, "| `libraries/host/go/v0.1.0` |", "| not tagged; required at `"+pin+"` |", 1), ""),
			want:   "the block between the markers is not what docs/release-order.json records",
		},
		"a line added to the block": {
			readme: readme("", block+"3. `libraries/host/go/v0.2.0`\n", ""),
			want:   "the block between the markers is not what docs/release-order.json records",
		},
		"an empty block": {
			readme: readme("", "\n", ""),
			want:   "the block between the markers is not what docs/release-order.json records",
		},
		"no markers": {
			readme: "# a repository\n\n**Release order.** As the file says.\n\n" + block + "\n## The next section\n",
			want:   "the account does not hold the generated block between these two lines",
		},
		"the markers twice": {
			readme: readme("", block+ReleaseOrderEnd+"\n"+ReleaseOrderBegin+block, ""),
			want:   "the account does not hold the generated block between these two lines",
		},
		"no account of the release order": {
			readme: "# a repository\n\nNothing about releases.\n",
			want:   `has no paragraph opening with "**Release order.**"`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			for path, content := range map[string]string{ReleaseOrderFile: order, ReleaseOrderReadme: tc.readme} {
				full := filepath.Join(root, path)
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			broken, err := ReadmeReleaseOrder(root)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if len(broken) != 0 {
					t.Fatalf("a README that says what the record says was refused: %v", broken)
				}
				return
			}
			if !strings.Contains(strings.Join(broken, "\n"), tc.want) {
				t.Fatalf("want a refusal naming %q, got %v", tc.want, broken)
			}
		})
	}
}

// The block is written from the record, and writing it is what makes a
// wrong README right: an account whose block is stale is refused, written,
// and passes; written again, nothing changes. A record with nothing to come
// says so.
func TestTheReleaseOrderIsWrittenIntoTheReadmeFromTheRecord(t *testing.T) {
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
	write(ReleaseOrderFile, `{"libraries":[{"module":"example.test/libraries/client/go","directory":"libraries/client/go","released":"v0.5.0","next":"v0.6.0","carries":"new API"}]}`)
	write(ReleaseOrderReadme, "# a repository\n\n**Release order.** As the file says:\n\n"+ReleaseOrderBegin+"\nsomething stale\n"+ReleaseOrderEnd+"\n\nThe gate holds it.\n\n## Next\n")
	if broken, err := ReadmeReleaseOrder(root); err != nil || len(broken) != 1 {
		t.Fatalf("a stale block: %v %v", broken, err)
	}
	if changed, err := WriteReadmeReleaseOrder(root); err != nil || !changed {
		t.Fatalf("writing the block: changed %v, %v", changed, err)
	}
	if broken, err := ReadmeReleaseOrder(root); err != nil || len(broken) != 0 {
		t.Fatalf("the block as written is refused: %v %v", broken, err)
	}
	written, _ := os.ReadFile(filepath.Join(root, ReleaseOrderReadme))
	for _, want := range []string{"1. `libraries/client/go/v0.6.0`\n", "| `libraries/client/go/v0.5.0` | `libraries/client/go/v0.6.0`: new API |", "\n\nThe gate holds it.\n\n## Next\n", "**Release order.** As the file says:\n\n"} {
		if !strings.Contains(string(written), want) {
			t.Fatalf("the README as written lacks %q:\n%s", want, written)
		}
	}
	if changed, err := WriteReadmeReleaseOrder(root); err != nil || changed {
		t.Fatalf("writing the block again: changed %v, %v", changed, err)
	}
	// The tag is pushed and recorded: nothing is to come.
	write(ReleaseOrderFile, `{"libraries":[{"module":"example.test/libraries/client/go","directory":"libraries/client/go","released":"v0.6.0","next":"v0.6.0","tree":"sha256:00"}]}`)
	if broken, _ := ReadmeReleaseOrder(root); len(broken) != 1 {
		t.Fatalf("a tag recorded as released, and a README that still calls it to come: %v", broken)
	}
	if _, err := WriteReadmeReleaseOrder(root); err != nil {
		t.Fatal(err)
	}
	written, _ = os.ReadFile(filepath.Join(root, ReleaseOrderReadme))
	if !strings.Contains(string(written), "No tag is to come") || strings.Contains(string(written), "Tags to push") {
		t.Fatalf("with nothing to come the README reads:\n%s", written)
	}
}
