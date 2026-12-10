package packagegate

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

// ReleaseOrderReadme is the document that tells a person the release order,
// relative to the repository's root, and the words its account of it is
// found by: the paragraph that opens the account, the two bullets that name
// the libraries with nothing to come, and the sentence the tags to come
// follow.
const (
	ReleaseOrderReadme       = "README.md"
	releaseOrderOpening      = "**Release order.**"
	releaseOrderUntagged     = "is not tagged"
	releaseOrderAtItsTag     = "its newest tag carries"
	releaseOrderTagsToCome   = "The tags to come"
	releaseOrderSectionClose = "\n## "
)

var (
	// A tag of a library, as the README writes one: its directory and version.
	readmeTag = regexp.MustCompile("`(libraries/[a-z0-9-]+/go)/(v[0-9]+\\.[0-9]+\\.[0-9]+)`")
	// A library named by its short name, alone or at a version.
	readmeLibrary = regexp.MustCompile("`([a-z][a-z0-9-]*)`(?:\\s+at\\s+`(v[0-9]+\\.[0-9]+\\.[0-9]+)`)?")
)

// ReadmeReleaseOrder holds the README's account of the release order to the
// record (ReleaseOrderFile) and answers each way the two differ, sorted; none
// is a README that tells a person what the record tells the build. The record
// is what the gate holds every go.mod to, and the README is what a person
// cutting tags after a merge reads: one that names a tag that exists as to
// come, or a tagged library as untagged, has them push the wrong thing.
//
// The account runs from the paragraph that opens with "**Release order.**" to
// the next heading, and says, of the record's libraries:
//
//   - which are not tagged (released at a pseudo-version, nothing to come),
//     in the bullet that says a module "is not tagged", each by its short
//     name, and no other;
//   - which are at their newest tag (released at a tag, nothing to come), in
//     the bullet that says "its newest tag carries", each as its short name
//     at that tag, and no other;
//   - every tag to come (next after released), after the words "The tags to
//     come", each once and in the record's order, and no other;
//   - before those words, no tag the record does not say exists (none after
//     a library's released), and the released tag of every tagged library.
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
	start := strings.Index(text, releaseOrderOpening)
	if start < 0 {
		return []string{fmt.Sprintf("%s has no paragraph opening with %q: nothing tells a person the order %s records", ReleaseOrderReadme, releaseOrderOpening, ReleaseOrderFile)}, nil
	}
	section := text[start:]
	if end := strings.Index(section, releaseOrderSectionClose); end >= 0 {
		section = section[:end]
	}

	byDirectory := map[string]Library{}
	var untagged, atTag, toCome []string
	for _, l := range libraries {
		byDirectory[l.Directory] = l
		short := shortName(l.Directory)
		switch {
		case l.Next != l.Released:
			toCome = append(toCome, l.Directory+"/"+l.Next)
		case module.IsPseudoVersion(l.Released):
			untagged = append(untagged, short)
		default:
			atTag = append(atTag, short+" at "+l.Released)
		}
	}

	var broken []string
	refuse := func(format string, args ...any) {
		broken = append(broken, fmt.Sprintf("%s, release order: ", ReleaseOrderReadme)+fmt.Sprintf(format, args...))
	}

	// The two bullets that name the libraries with nothing to come.
	named := func(marker string, withVersion bool) ([]string, bool) {
		bullet, found := bulletSaying(section, marker)
		if !found {
			return nil, false
		}
		var names []string
		for _, m := range readmeLibrary.FindAllStringSubmatch(bullet, -1) {
			switch {
			case withVersion && m[2] != "":
				names = append(names, m[1]+" at "+m[2])
			case withVersion:
				// A word in code that is not a library at a version
				// (`next`, `released`) is not a claim about one.
				if _, isLibrary := byDirectory["libraries/"+m[1]+"/go"]; isLibrary {
					names = append(names, m[1])
				}
			default:
				names = append(names, m[1])
			}
		}
		return names, true
	}
	for _, bullet := range []struct {
		marker      string
		withVersion bool
		want        []string
		what        string
	}{
		{releaseOrderUntagged, false, untagged, "the libraries that are not tagged (released at a pseudo-version, nothing to come)"},
		{releaseOrderAtItsTag, true, atTag, "the libraries at their newest tag (released at a tag, nothing to come)"},
	} {
		got, found := named(bullet.marker, bullet.withVersion)
		if !found {
			if len(bullet.want) > 0 {
				refuse("no bullet says a module %q, and %s records %s: %s", bullet.marker, ReleaseOrderFile, bullet.what, strings.Join(bullet.want, ", "))
			}
			continue
		}
		if !sameSet(got, bullet.want) {
			refuse("the bullet that says a module %q names %s; %s records, as %s: %s", bullet.marker, listed(got), ReleaseOrderFile, bullet.what, listed(bullet.want))
		}
	}

	// The tags: those that exist, then those to come.
	existing, coming := section, ""
	if at := strings.Index(section, releaseOrderTagsToCome); at >= 0 {
		existing, coming = section[:at], section[at:]
	}
	var comingTags []string
	for _, m := range readmeTag.FindAllStringSubmatch(coming, -1) {
		comingTags = append(comingTags, m[1]+"/"+m[2])
	}
	if !slices.Equal(comingTags, toCome) {
		refuse("after %q it names %s; the tags %s records as to come (next after released), in its order, are %s", releaseOrderTagsToCome, listed(comingTags), ReleaseOrderFile, listed(toCome))
	}
	said := map[string]bool{}
	for _, m := range readmeTag.FindAllStringSubmatch(existing, -1) {
		directory, version := m[1], m[2]
		said[directory+"/"+version] = true
		l, isLibrary := byDirectory[directory]
		switch {
		case !isLibrary:
			refuse("it names the tag %s/%s as one that exists, and %s lists no library at %s", directory, version, ReleaseOrderFile, directory)
		case module.IsPseudoVersion(l.Released):
			refuse("it names the tag %s/%s as one that exists, and %s records %s as not tagged (released at %s)", directory, version, ReleaseOrderFile, l.Module, l.Released)
		case semver.Compare(version, l.Released) > 0:
			refuse("it names the tag %s/%s as one that exists, and the last version of %s that %s records as released is %s", directory, version, l.Module, ReleaseOrderFile, l.Released)
		}
	}
	for _, l := range libraries {
		if module.IsPseudoVersion(l.Released) || !semver.IsValid(l.Released) {
			continue
		}
		if tag := l.Directory + "/" + l.Released; !said[tag] {
			refuse("it does not name %s among the tags that exist (before %q), and %s records it as released", tag, releaseOrderTagsToCome, ReleaseOrderFile)
		}
	}
	sort.Strings(broken)
	return broken, nil
}

// shortName is how the README names a library in prose: the directory under
// libraries/ (libraries/hop/go is hop).
func shortName(directory string) string {
	return strings.TrimSuffix(strings.TrimPrefix(directory, "libraries/"), "/go")
}

// bulletSaying is the list item of section that contains marker: from its
// "- " to the next item or the blank line that ends the list.
func bulletSaying(section, marker string) (string, bool) {
	var bullet []string
	inside := false
	flush := func() (string, bool) {
		joined := strings.Join(bullet, " ")
		return joined, inside && strings.Contains(joined, marker)
	}
	for _, line := range strings.Split(section, "\n") {
		starts := strings.HasPrefix(line, "- ")
		if starts || strings.TrimSpace(line) == "" {
			if joined, ok := flush(); ok {
				return joined, true
			}
			bullet, inside = nil, starts
		}
		if inside {
			bullet = append(bullet, strings.TrimSpace(line))
		}
	}
	return flush()
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	sort.Strings(a)
	sort.Strings(b)
	return slices.Equal(a, b)
}

func listed(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}
