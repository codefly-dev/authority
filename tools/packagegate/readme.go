package packagegate

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/mod/module"
)

// ReleaseOrderReadme is the document that tells a person the release order,
// relative to the repository's root. Its account opens with
// releaseOrderOpening and runs to the next heading; inside it, everything
// that names a library, a version or an order stands between the two
// markers, and is RenderReleaseOrder of the record, byte for byte.
const (
	ReleaseOrderReadme  = "README.md"
	releaseOrderOpening = "**Release order.**"
	ReleaseOrderBegin   = "<!-- release-order:begin: generated from docs/release-order.json by `go run ./cmd/releaseorder -write` in tools/packagegate; do not edit between these markers -->"
	ReleaseOrderEnd     = "<!-- release-order:end -->"
)

// A version as a go.mod or a tag writes one, with or without code marks.
var versionShaped = regexp.MustCompile(`\bv[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]*`)

// RenderReleaseOrder is the release order as the README states it: every
// library of the record in the record's order, what is released of it and
// what is to come, then the tags to push after a merge, in order. It says
// nothing the record does not: a tag named here is a library's released or
// next version, and the order is the record's.
func RenderReleaseOrder(libraries []Library) string {
	var b strings.Builder
	b.WriteString("| Order | Library | Released | To come |\n| --- | --- | --- | --- |\n")
	var toCome []Library
	for i, l := range libraries {
		released := "`" + l.Directory + "/" + l.Released + "`"
		if module.IsPseudoVersion(l.Released) {
			released = "not tagged; required at `" + l.Released + "`"
		}
		next := "nothing: its tree is the one the released version carries"
		if l.Next != l.Released {
			toCome = append(toCome, l)
			next = "`" + l.Directory + "/" + l.Next + "`"
			if l.Carries != "" {
				next += ": " + l.Carries
			}
		}
		fmt.Fprintf(&b, "| %d | `%s` | %s | %s |\n", i+1, l.Directory, released, next)
	}
	b.WriteString("\n")
	if len(toCome) == 0 {
		b.WriteString("No tag is to come: every library's tree is the one its released version carries.\n")
		return b.String()
	}
	b.WriteString("Tags to push after the merge, in this order, each only once every one above it exists:\n\n")
	for i, l := range toCome {
		fmt.Fprintf(&b, "%d. `%s/%s`\n", i+1, l.Directory, l.Next)
	}
	// What follows the last tag, said where the tags are listed: the gate
	// fails every checkout from the moment a version recorded as to come is
	// a tag, and nothing but the record ends that.
	b.WriteString("\nThen the record, at once and before any other pull request merges: in `" + ReleaseOrderFile + "` each of these becomes `released` (with `next` equal to it, its `carries` removed and its `tree` recorded), and this account is written again from it (`go run ./cmd/releaseorder -write` in `tools/packagegate`). From the first tag pushed until that pull request lands, the package gate fails every pull request, on purpose: a version recorded as to come is a tag already (`TestTheVersionsTheReleaseOrderNamesAreHeldToTheRepositorysTags`). So the tags are pushed when nothing else is waiting to merge, and the record is the next thing merged; a pull request open meanwhile is rebased on it.\n")
	return b.String()
}

// releaseOrderBlock is the README text with RenderReleaseOrder between the
// markers, and where the account of the release order starts and ends in
// it. An account that is missing, or has no markers in order, is an error
// that says what to write.
func releaseOrderBlock(text string) (start, begin, end, stop int, err error) {
	start = strings.Index(text, releaseOrderOpening)
	if start < 0 {
		return 0, 0, 0, 0, fmt.Errorf("%s has no paragraph opening with %q: nothing tells a person the order %s records", ReleaseOrderReadme, releaseOrderOpening, ReleaseOrderFile)
	}
	stop = len(text)
	if next := strings.Index(text[start:], "\n## "); next >= 0 {
		stop = start + next
	}
	section := text[start:stop]
	b, e := strings.Index(section, ReleaseOrderBegin), strings.Index(section, ReleaseOrderEnd)
	if b < 0 || e < b || strings.Count(section, ReleaseOrderBegin) != 1 || strings.Count(section, ReleaseOrderEnd) != 1 {
		return 0, 0, 0, 0, fmt.Errorf("%s, release order: the account does not hold the generated block between these two lines, once and in order:\n%s\n%s", ReleaseOrderReadme, ReleaseOrderBegin, ReleaseOrderEnd)
	}
	return start, start + b + len(ReleaseOrderBegin), start + e, stop, nil
}

// WriteReadmeReleaseOrder writes RenderReleaseOrder of the record under root
// between the README's markers, and reports whether the README changed.
func WriteReadmeReleaseOrder(root string) (bool, error) {
	libraries, err := ReadReleaseOrder(root)
	if err != nil {
		return false, err
	}
	path := filepath.Join(root, ReleaseOrderReadme)
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	text := string(raw)
	_, begin, end, _, err := releaseOrderBlock(text)
	if err != nil {
		return false, err
	}
	written := text[:begin] + "\n" + RenderReleaseOrder(libraries) + text[end:]
	if written == text {
		return false, nil
	}
	return true, os.WriteFile(path, []byte(written), 0o644)
}

// ReadmeReleaseOrder holds the README's account of the release order to the
// record (ReleaseOrderFile) and answers each way the two differ; none is a
// README that tells a person what the record tells the build. The record is
// what the gate holds every go.mod to, and the README is what a person
// cutting tags after a merge reads: one that names a tag that exists as to
// come, or the tags in another order, has them push the wrong thing.
//
// The account is not read as prose, which can say a wrong thing in more
// ways than a reader of prose can list (a tag without its code marks, a tag
// that never existed, a sentence that reverses the order of a correct
// list). Instead:
//
//   - what stands between the markers is RenderReleaseOrder of the record,
//     byte for byte: the libraries, what is released, what is to come, and
//     the order;
//   - outside the markers the account names no version at all, in code
//     marks or out of them, so nothing beside the block can contradict it.
func ReadmeReleaseOrder(root string) ([]string, error) {
	libraries, err := ReadReleaseOrder(root)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(root, ReleaseOrderReadme))
	if err != nil {
		return nil, err
	}
	text := string(raw)
	start, begin, end, stop, err := releaseOrderBlock(text)
	if err != nil {
		return []string{err.Error()}, nil
	}
	var broken []string
	if want, got := "\n"+RenderReleaseOrder(libraries), text[begin:end]; got != want {
		broken = append(broken, fmt.Sprintf("%s, release order: the block between the markers is not what %s records; run `go run ./cmd/releaseorder -write` in tools/packagegate. It reads:\n%s\nand the record renders as:\n%s", ReleaseOrderReadme, ReleaseOrderFile, got, want))
	}
	prose := text[start:begin-len(ReleaseOrderBegin)] + text[end+len(ReleaseOrderEnd):stop]
	for _, version := range versionShaped.FindAllString(prose, -1) {
		broken = append(broken, fmt.Sprintf("%s, release order: the account names the version %s outside the generated block; only the block, which is the record's, says which versions exist and which are to come", ReleaseOrderReadme, version))
	}
	return broken, nil
}
