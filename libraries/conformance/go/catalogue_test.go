package conformance

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The invariant catalogue (docs/invariants.md) names, for each security
// property the contract promises, the conformance case or test that holds
// it. This test reads the catalogue and fails when a citation no longer
// names something that exists, when a row marked held cites nothing that can
// be checked, or when the count the catalogue states is not its rows'.
func TestTheInvariantCatalogueCitesWhatExists(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	rows, stated, err := readCatalogue(filepath.Join(root, "docs", "invariants.md"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("the catalogue lists no invariant")
	}
	for _, problem := range catalogueProblems(rows, stated, sourceIndex{root: root}) {
		t.Error(problem)
	}
}

// The check itself is held to what it promises: a citation of a case, a
// subtest or a test that does not exist is named; a held row needs a checked
// citation; an unknown status and a wrong count are refused.
func TestACatalogueCitationThatWentStaleIsNamed(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	held := "`case: keys name one Ed25519 key and an issuer`"
	for name, tc := range map[string]struct {
		rows   []catalogueRow
		stated string
		want   string
	}{
		"a case that was renamed":           {[]catalogueRow{{"INV-1", "held", "`case: keys name two keys`"}}, "1 invariants: 1 held, 0 partly, 0 open", `INV-1 cites the case "keys name two keys", which is registered in no profile`},
		"a test that was deleted":           {[]catalogueRow{{"INV-1", "held", "`test: conformance/profiles_test.go#TestGone`"}}, "1 invariants: 1 held, 0 partly, 0 open", "INV-1 cites TestGone, which libraries/conformance/go/profiles_test.go does not define"},
		"a test file that moved":            {[]catalogueRow{{"INV-1", "held", "`test: conformance/gone_test.go#TestGone`"}}, "1 invariants: 1 held, 0 partly, 0 open", "INV-1 cites libraries/conformance/go/gone_test.go"},
		"a subtest that was renamed":        {[]catalogueRow{{"INV-1", "held", "`subtest: conformance/access_cases.go#H99 nothing`"}}, "1 invariants: 1 held, 0 partly, 0 open", `INV-1 cites the subtest "H99 nothing", which libraries/conformance/go/access_cases.go does not name`},
		"held on a promise":                 {[]catalogueRow{{"INV-1", "held", "`pending: later`"}}, "1 invariants: 1 held, 0 partly, 0 open", "INV-1 is held and cites what is pending"},
		"held by nothing":                   {[]catalogueRow{{"INV-1", "held", "the suite"}}, "1 invariants: 1 held, 0 partly, 0 open", "INV-1 is held and cites no case, subtest or test"},
		"partly, with nothing holding part": {[]catalogueRow{{"INV-1", "partly", "`pending: later`"}}, "1 invariants: 0 held, 1 partly, 0 open", "INV-1 is partly held and cites no case, subtest or test"},
		"an unknown status":                 {[]catalogueRow{{"INV-1", "mostly", held}}, "0 invariants: 0 held, 0 partly, 0 open", `INV-1 has status "mostly"`},
		"an unknown citation form":          {[]catalogueRow{{"INV-1", "held", held + " `file: README.md`"}}, "1 invariants: 1 held, 0 partly, 0 open", `INV-1 cites "file: README.md"`},
		"an id used twice":                  {[]catalogueRow{{"INV-1", "held", held}, {"INV-1", "held", held}}, "1 invariants: 1 held, 0 partly, 0 open", "INV-1 is listed twice"},
		"a count that is not the rows'":     {[]catalogueRow{{"INV-1", "held", held}}, "2 invariants: 2 held, 0 partly, 0 open", "the catalogue states"},
	} {
		t.Run(name, func(t *testing.T) {
			problems := catalogueProblems(tc.rows, tc.stated, sourceIndex{root: root})
			if len(problems) != 1 || !strings.Contains(problems[0], tc.want) {
				t.Fatalf("problems = %q, want one containing %q", problems, tc.want)
			}
		})
	}
	// A subtest is a t.Run name: a string that is only a message of the file
	// is not one.
	message := []catalogueRow{{"INV-1", "held", "`subtest: conformance/access.go#conformance: %v`"}}
	if problems := catalogueProblems(message, "1 invariants: 1 held, 0 partly, 0 open", sourceIndex{root: root}); len(problems) != 1 || !strings.Contains(problems[0], "does not name") {
		t.Fatalf("a string that names no t.Run: problems = %q", problems)
	}
	// A table row that does not read is an error, never a row left out.
	for name, text := range map[string]string{
		"a row with no status cell":        "| ID | Property | Status | Held by |\n| --- | --- | --- | --- |\n| INV-1 | a property | `case: x` |\n",
		"a row whose id is not an id":      "| ID | Property | Status | Held by |\n| --- | --- | --- | --- |\n| INV-one | a property | held | `case: x` |\n",
		"a row written without its spaces": "|INV-1|a property|held|`case: x`|\n",
	} {
		if rows, _, err := parseCatalogue(text); err == nil {
			t.Fatalf("%s was read as %v", name, rows)
		}
	}
	if rows, _, err := parseCatalogue("| Status | Meaning |\n| --- | --- |\n| `held` | a table of something else |\n\n| ID | Property | Status | Held by |\n| --- | --- | --- | --- |\n| INV-1 | a property | held | `case: x` |\n"); err != nil || len(rows) != 1 {
		t.Fatalf("a catalogue with another table beside its rows: %v, %v", rows, err)
	}
	// An open row may cite nothing checked, and a test that exists and does
	// not pass yet.
	open := []catalogueRow{{"INV-1", "open", "`pending: later`"}, {"INV-2", "open", "`test: conformance/profiles_test.go#TestAClaimIsHeldToEveryCaseOfItsProfiles`"}, {"INV-3", "held", held}}
	if problems := catalogueProblems(open, "3 invariants: 1 held, 0 partly, 2 open", sourceIndex{root: root}); len(problems) != 0 {
		t.Fatalf("problems = %q", problems)
	}
}

type catalogueRow struct{ id, status, heldBy string }

var (
	headerPattern    = regexp.MustCompile(`^\|\s*ID\s*\|\s*Property\s*\|\s*Status\s*\|\s*Held by\s*\|$`)
	separatorPattern = regexp.MustCompile(`^\|[\s:|-]+\|$`)
	rowPattern       = regexp.MustCompile(`^\| (INV-\d+) \| .* \| (\S+) \| (.*) \|$`)
	countPattern     = regexp.MustCompile(`\*\*(\d+ invariants: \d+ held, \d+ partly, \d+ open)\.\*\*`)
	citationPattern  = regexp.MustCompile("`([^`]*)`")
)

// shorthands are the path prefixes the catalogue writes citations with.
var shorthands = map[string]string{
	"conformance/": "libraries/conformance/go/",
	"core/":        "libraries/authority-core/go/",
	"hop/":         "libraries/hop/go/",
	"local/":       "modules/authority/services/local/code/",
}

func readCatalogue(path string) ([]catalogueRow, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	rows, stated, err := parseCatalogue(string(data))
	if err != nil {
		return nil, "", fmt.Errorf("%s: %w", path, err)
	}
	return rows, stated, nil
}

// parseCatalogue reads every row of every invariant table. A table is the
// rows under a header "| ID | Property | Status | Held by |"; a row of one
// that does not read, and a line anywhere that names an invariant in a table
// row and does not read, is an error: a row is never dropped from the count.
func parseCatalogue(text string) ([]catalogueRow, string, error) {
	var rows []catalogueRow
	stated := ""
	inTable := false
	for _, line := range strings.Split(text, "\n") {
		if m := countPattern.FindStringSubmatch(line); m != nil {
			stated = m[1]
		}
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "|") {
			inTable = false
			continue
		}
		if headerPattern.MatchString(trimmed) {
			inTable = true
			continue
		}
		if !inTable && !strings.Contains(trimmed, "INV-") {
			continue // a table of something else
		}
		if separatorPattern.MatchString(trimmed) {
			continue
		}
		m := rowPattern.FindStringSubmatch(line)
		if m == nil {
			return nil, "", fmt.Errorf("a row does not read as | INV-n | property | status | held by |: %.80s", line)
		}
		rows = append(rows, catalogueRow{id: m[1], status: m[2], heldBy: m[3]})
	}
	return rows, stated, nil
}

// catalogueProblems is everything wrong with the rows, in order.
func catalogueProblems(rows []catalogueRow, stated string, index sourceIndex) []string {
	var problems []string
	seen := map[string]bool{}
	counts := map[string]int{}
	for _, row := range rows {
		if seen[row.id] {
			problems = append(problems, row.id+" is listed twice")
			continue
		}
		seen[row.id] = true
		if row.status != "held" && row.status != "partly" && row.status != "open" {
			problems = append(problems, fmt.Sprintf("%s has status %q; it is held, partly or open", row.id, row.status))
			continue
		}
		counts[row.status]++
		checked, pending := 0, 0
		for _, m := range citationPattern.FindAllStringSubmatch(row.heldBy, -1) {
			form, what, _ := strings.Cut(m[1], ": ")
			switch form {
			case "case":
				checked++
				_, host := hostCases[what]
				if _, principal := principalCases[what]; !host && !principal {
					problems = append(problems, fmt.Sprintf("%s cites the case %q, which is registered in no profile", row.id, what))
				}
			case "test", "subtest":
				checked++
				file, name, ok := strings.Cut(what, "#")
				if !ok {
					problems = append(problems, fmt.Sprintf("%s cites %q, which names no <file>#<name>", row.id, m[1]))
					continue
				}
				if problem := index.problem(form, expand(file), name); problem != "" {
					problems = append(problems, row.id+" cites "+problem)
				}
			case "pending":
				pending++
			default:
				problems = append(problems, fmt.Sprintf("%s cites %q; a citation is case, subtest, test or pending", row.id, m[1]))
			}
		}
		switch {
		case row.status == "held" && pending > 0:
			problems = append(problems, row.id+" is held and cites what is pending: it is partly held, or the citation is stale")
		case row.status == "held" && checked == 0:
			problems = append(problems, row.id+" is held and cites no case, subtest or test")
		case row.status == "partly" && checked == 0:
			problems = append(problems, row.id+" is partly held and cites no case, subtest or test that holds the part")
		}
	}
	if want := fmt.Sprintf("%d invariants: %d held, %d partly, %d open", counts["held"]+counts["partly"]+counts["open"], counts["held"], counts["partly"], counts["open"]); stated != want {
		problems = append(problems, fmt.Sprintf("the catalogue states %q and its rows are %q", stated, want))
	}
	return problems
}

func expand(file string) string {
	for short, long := range shorthands {
		if strings.HasPrefix(file, short) {
			return long + strings.TrimPrefix(file, short)
		}
	}
	return file
}

// sourceIndex answers what a Go file of the repository defines. It parses
// without resolving build tags, so a test behind a tag is found: that it
// exists is what a citation claims.
type sourceIndex struct{ root string }

func (s sourceIndex) problem(form, file, name string) string {
	parsed, err := parser.ParseFile(token.NewFileSet(), filepath.Join(s.root, filepath.FromSlash(file)), nil, parser.SkipObjectResolution)
	if err != nil {
		return fmt.Sprintf("%s, which does not read: %v", file, err)
	}
	found := false
	ast.Inspect(parsed, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncDecl:
			if form == "test" && n.Recv == nil && n.Name.Name == name && strings.HasPrefix(name, "Test") {
				found = true
			}
		case *ast.CallExpr:
			// A subtest is a t.Run given exactly that name, not any string
			// of the file.
			sel, ok := n.Fun.(*ast.SelectorExpr)
			if form != "subtest" || !ok || sel.Sel.Name != "Run" || len(n.Args) != 2 {
				return true
			}
			if lit, ok := n.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if s, err := strconv.Unquote(lit.Value); err == nil && s == name {
					found = true
				}
			}
		}
		return !found
	})
	switch {
	case found:
		return ""
	case form == "test":
		return fmt.Sprintf("%s, which %s does not define", name, file)
	}
	return fmt.Sprintf("the subtest %q, which %s does not name", name, file)
}
