package packagegate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The README's release-order paragraph says what docs/release-order.json
// records: the same libraries untagged, the same ones at their newest tag,
// the same tags as existing and the same tags to come, in the record's
// order. The record is what the build is held to and the README is what the
// person pushing tags after a merge reads; the paragraph once named a tagged
// library at a pseudo-version and five pushed tags as to come, and nothing
// failed.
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
		{"module":"example.test/libraries/client/go","directory":"libraries/client/go","released":"v0.5.0","next":"v0.5.1"},
		{"module":"example.test/libraries/hop/go","directory":"libraries/hop/go","released":"v0.5.0","next":"v0.5.1"}
	]}`
	readme := func(untagged, atTag, exist, toCome string) string {
		return "# a repository\n\n" +
			"**Release order.** The file lists them in the order their versions\ncome to exist:\n\n" +
			"- a module that is not tagged (" + untagged + ") is required at the\n  pseudo-version of a commit on main;\n" +
			"- a module whose tree is the one its newest tag carries is required at\n  that tag: " + atTag + ";\n" +
			"- a module this change moves is required at the tag to come (`next`\n  after `released` in the file).\n\n" +
			"The tags that exist: " + exist + ". " + toCome + "\n\n" +
			"## The next section\n\n`libraries/hop/go/v9.9.9` is not part of the account.\n"
	}
	const (
		untagged = "`resources`"
		atTag    = "`host` at\n  `v0.1.0`"
		exist    = "`libraries/client/go/v0.4.0`, `libraries/client/go/v0.5.0`,\n`libraries/hop/go/v0.5.0` and `libraries/host/go/v0.1.0`"
		toCome   = "The tags to come, in this\norder: `libraries/client/go/v0.5.1` (a comment) and\n`libraries/hop/go/v0.5.1`."
	)
	for name, tc := range map[string]struct {
		readme string
		want   string
	}{
		"a README that says what the record says": {
			readme: readme(untagged, atTag, exist, toCome),
		},
		"a tagged library named among the untagged": {
			readme: readme("`resources`, `host`", atTag, exist, toCome),
			want:   `the bullet that says a module "is not tagged" names resources, host`,
		},
		"an untagged library left out": {
			readme: readme("`host`", atTag, exist, toCome),
			want:   `the bullet that says a module "is not tagged" names host`,
		},
		"a library at its tag named at another version": {
			readme: readme(untagged, "`host` at `v0.0.9`", exist, toCome),
			want:   `the bullet that says a module "its newest tag carries" names host at v0.0.9`,
		},
		"a library with a tag to come named as at its tag": {
			readme: readme(untagged, atTag+" and `client` at `v0.5.0`", exist, toCome),
			want:   `names host at v0.1.0, client at v0.5.0`,
		},
		"a tag to come named as one that exists": {
			readme: readme(untagged, atTag, exist+", then `libraries/client/go/v0.5.1`", "The tags to come: `libraries/hop/go/v0.5.1`."),
			want:   "it names the tag libraries/client/go/v0.5.1 as one that exists, and the last version",
		},
		"a released tag named as to come": {
			readme: readme(untagged, atTag, "`libraries/client/go/v0.5.0` and `libraries/hop/go/v0.5.0`", "The tags to come: `libraries/host/go/v0.1.0`, `libraries/client/go/v0.5.1` and `libraries/hop/go/v0.5.1`."),
			want:   `after "The tags to come" it names libraries/host/go/v0.1.0, libraries/client/go/v0.5.1, libraries/hop/go/v0.5.1`,
		},
		"a released tag the README does not name": {
			readme: readme(untagged, atTag, "`libraries/client/go/v0.5.0` and `libraries/hop/go/v0.5.0`", toCome),
			want:   "it does not name libraries/host/go/v0.1.0 among the tags that exist",
		},
		"the tags to come out of the record's order": {
			readme: readme(untagged, atTag, exist, "The tags to come: `libraries/hop/go/v0.5.1` and `libraries/client/go/v0.5.1`."),
			want:   `after "The tags to come" it names libraries/hop/go/v0.5.1, libraries/client/go/v0.5.1`,
		},
		"a tag to come left out": {
			readme: readme(untagged, atTag, exist, "The tags to come: `libraries/client/go/v0.5.1`."),
			want:   "are libraries/client/go/v0.5.1, libraries/hop/go/v0.5.1",
		},
		"no tags to come named at all": {
			readme: readme(untagged, atTag, exist, ""),
			want:   `after "The tags to come" it names none`,
		},
		"a tag of an untagged library": {
			readme: readme(untagged, atTag, exist+" and `libraries/resources/go/v0.1.0`", toCome),
			want:   "records example.test/libraries/resources/go as not tagged",
		},
		"a tag of a library the record does not list": {
			readme: readme(untagged, atTag, exist+" and `libraries/extra/go/v0.1.0`", toCome),
			want:   "lists no library at libraries/extra/go",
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
