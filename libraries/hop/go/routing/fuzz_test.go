package routing

import (
	"encoding/json"
	"flag"
	"math/rand/v2"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// Generated-input tests of the route matcher and the routing snapshot reader.
// The request path is whatever a caller sends; the snapshot is what a
// composition published. `go test` runs the seeds; a long run is
//
//	go test ./routing -run '^$' -fuzz '^FuzzRouteMatches$' -fuzztime 10m

// reference is what a route template means, written from the documented
// grammar (see template in routes.go) and nothing else:
//
//	template = "/" | segment { segment } [ verb ]
//	segment  = "/" literal | "/" "{" name "}"
//	last     = "/" "{" name "=**}"
//	verb     = ":" literal, after a last segment that is a variable
//
// It answers ok=false for a template outside the grammar, which CheckTemplate
// must then refuse and RouteMatches must match against nothing.
//
// It is two regular expressions, one that says whether the text is a
// template and one built from it that says which paths are its instances, so
// it shares no code and no search order with the matcher. Templates and paths
// are bytes to the matcher ("one or more characters" is one or more bytes),
// so both are compiled over, and matched against, wide(s): each byte as its
// own rune.
func reference(template string) (*regexp.Regexp, bool) {
	if len(template) > MaxTemplateLength {
		return nil, false
	}
	template = wide(template)
	const (
		literal = `[^/{}%\\]+`
		name    = `[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*`
	)
	if template == "/" {
		return regexp.MustCompile(`^/$`), true
	}
	grammar := regexp.MustCompile(`(?s)^(?:/(?:` + literal + `|\{` + name + `\}))*/(?:` + literal + `|\{` + name + `(=\*\*)?\}(:` + literal + `)?)$`)
	if !grammar.MatchString(template) {
		return nil, false
	}
	segments := strings.Split(template, "/")[1:]
	var out strings.Builder
	out.WriteString("(?s)^")
	for n, segment := range segments {
		out.WriteString("/")
		switch {
		case segment == "." || segment == "..":
			return nil, false
		case !strings.HasPrefix(segment, "{"):
			out.WriteString(regexp.QuoteMeta(segment))
		default:
			_, verb, _ := strings.Cut(segment, "}")
			if n == len(segments)-1 && strings.Contains(segment, "=**}") {
				out.WriteString(`.+`)
			} else {
				out.WriteString(`[^/]+`)
			}
			if verb == ":." || verb == ":.." {
				return nil, false
			}
			out.WriteString(regexp.QuoteMeta(verb))
		}
	}
	out.WriteString("$")
	compiled, err := regexp.Compile(out.String())
	return compiled, err == nil
}

// wide is s with each byte as one rune, so a regular expression counts bytes.
func wide(s string) string {
	runes := make([]rune, len(s))
	for n := range len(s) {
		runes[n] = rune(s[n])
	}
	return string(runes)
}

func checkRoute(t *testing.T, template, path string) {
	t.Helper()
	got := RouteMatches(template, path)
	if got && CanonicalPath(path, "") != nil {
		t.Fatalf("a non-canonical path matches: template %q path %q", template, path)
	}
	meaning, ok := reference(template)
	if err := CheckTemplate(template); (err == nil) != ok {
		t.Fatalf("CheckTemplate(%q) = %v, and the grammar says a template is %v", template, err, ok)
	}
	if !ok {
		// Outside the grammar: refused at load, and it matches nothing.
		if got {
			t.Fatalf("a template outside the grammar matches: template %q path %q", template, path)
		}
		return
	}
	if !strings.ContainsAny(template, "{}") && got != (template == path && CanonicalPath(path, "") == nil) {
		t.Fatalf("a template naming no variable matches only itself: template %q path %q matched=%v", template, path, got)
	}
	if want := CanonicalPath(path, "") == nil && meaning.MatchString(wide(path)); got != want {
		t.Fatalf("RouteMatches(%q, %q) = %v, the template's meaning (%s) says %v", template, path, got, meaning, want)
	}
	if CheckRoute("GET "+template) != nil || CheckRoute("get "+template) == nil {
		t.Fatalf("CheckRoute does not read %q as CheckTemplate does", template)
	}
}

var routeSeeds = [][2]string{
	{"/items/{id}", "/items/7"},
	{"/items/{id}:publish", "/items/7:publish"},
	{"/items/{id}:publish", "/items/:publish"},
	{"/files/{name=**}:read", "/files/a/b/c:read"},
	{"/files/{name=**}:read", "/files/:read"},
	{"/files/{name=**}", "/files/"},
	{"/files/{name=**}", "/files/a/../b"},
	{"/first.Service/Call", "/first.Service/Call"},
	{"/", "/"},
	{"", ""},
	// Outside the grammar, each once matched something: two variables in a
	// segment, a literal before a variable, {name=**} not last or with
	// literals around it, a brace that is no variable's.
	{"/v1/{a}-{b}/x", "/v1/p-q/x"},
	{"/v1/{a}{b}", "/v1/p"},
	{"/v1/{a}{b}", "/v1/pq"},
	{"/items/{id", "/items/7"},
	{"/items/}{", "/items/}{"},
	{"/a/{x=**}/b", "/a/q/b"},
	{"/a/pre{x=**}post", "/a/prepost"},
	{"/a/pre{x=**}post", "/a/pre/q/post"},
	// The two minimised inputs of the defects the old matcher had: a
	// variable before a spanning one was ignored, and a segment of many
	// variables took exponential time.
	{"/a/{x}-{rest=**}", "/a/zzz"},
	{"/" + strings.Repeat("{v}", 12) + "x", "/" + strings.Repeat("a", 40)},
	{"/items/{id}.json", "/items/7.json"},
	{"/items/{id=*}", "/items/7"},
	{"/items/{}", "/items/7"},
	{"/items/{id}/", "/items/7/"},
	{"/items//{id}", "/items//7"},
	{"/items/../{id}", "/items/../7"},
	{"/items/%41", "/items/%41"},
}

func FuzzRouteMatches(f *testing.F) {
	for _, seed := range routeSeeds {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(checkRoute)
}

// The same differential on generated templates, most inside the grammar and
// some just outside it, and paths drawn to sit on both sides of each: an
// instance of the template, and that instance with one edit.
func TestRouteMatchesAgreesWithTheTemplatesMeaningOnGeneratedRoutes(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	pick := func(from []string) string { return from[rng.IntN(len(from))] }
	literals := []string{"items", "v1", "a", ":publish", "x.y", "-", "é", "a b", "a:b"}
	// Each is outside the grammar as a segment.
	outside := []string{"", "..", ".", "%41", "a\\b", "{v}{w}", "{v}-{w}", "x{v}", "{v}x", "{v=*}", "{}", "{v", "v}", "{v}:", "{1v}", "{v.}", "{rest=**}x", "x{rest=**}"}
	values := []string{"7", "p", "p-q", "a:b", "x.y", "", "é", "q/r", "..", "%2f", "a\\b"}
	matched, unmatched, refused := 0, 0, 0
	for range 20000 {
		var template, instance []string
		broken := rng.IntN(8) == 0
		for n, segments := 0, 1+rng.IntN(4); n < segments; n++ {
			last := n == segments-1
			var tpl, inst string
			switch choice := rng.IntN(8); {
			case choice < 3:
				tpl = pick(literals)
				inst = tpl
			case last && choice == 3:
				tpl, inst = "{rest=**}", pick(values)
			case last && choice == 4:
				verb := pick([]string{":publish", ":x.y", ":a:b"})
				tpl, inst = "{v}"+verb, pick(values)+verb
			case last && choice == 5:
				tpl, inst = "{rest.path=**}:read", pick(values)+":read"
			default:
				tpl, inst = "{v_1.w}", pick(values)
			}
			if broken && rng.IntN(2) == 0 {
				tpl = pick(outside)
				inst = tpl
			}
			template, instance = append(template, tpl), append(instance, inst)
		}
		tpl, path := "/"+strings.Join(template, "/"), "/"+strings.Join(instance, "/")
		if rng.IntN(3) == 0 && len(path) > 1 {
			at := 1 + rng.IntN(len(path)-1)
			path = [](string){path[:at] + path[at+1:], path[:at] + "/" + path[at:], path[:at] + "z" + path[at:]}[rng.IntN(3)]
		}
		_, ok := reference(tpl)
		if !ok && !broken {
			t.Fatalf("the generator left the grammar: %q", tpl)
		}
		checkRoute(t, tpl, path)
		switch {
		case !ok:
			refused++
		case RouteMatches(tpl, path):
			matched++
		default:
			unmatched++
		}
	}
	// Every side of the law was exercised.
	if matched < 1000 || unmatched < 1000 || refused < 500 {
		t.Fatalf("the generator is lopsided: %d matched, %d did not, %d templates outside the grammar", matched, unmatched, refused)
	}
}

// Every shape the grammar leaves out is refused at load, by name, and matches
// nothing, the paths the old matcher took them to describe included.
func TestATemplateOutsideTheGrammarIsRefusedAndMatchesNothing(t *testing.T) {
	for template, cases := range map[string]struct {
		want  string
		paths []string
	}{
		"/v1/{a}{b}":         {"nothing follows a variable", []string{"/v1/pq", "/v1/p"}},
		"/v1/{a}-{b}/x":      {"nothing follows a variable", []string{"/v1/p-q/x"}},
		"/a/{x}-{rest=**}":   {"nothing follows a variable", []string{"/a/zzz", "/a/q-zzz/b"}},
		"/v1/files/f-{p=**}": {"a variable is a whole segment", []string{"/v1/files/f-a/b", "/v1/files/f-"}},
		"/v1/v{id}":          {"a variable is a whole segment", []string{"/v1/v7"}},
		"/items/{id}.json":   {"nothing follows a variable", []string{"/items/7.json"}},
		"/items/{id}:a/b":    {"nothing follows a variable", []string{"/items/7:a/b"}},
		"/a/{x=**}/b":        {"{name=**} is the last segment", []string{"/a/q/b"}},
		"/a/{x=*}":           {"no other pattern is read", []string{"/a/q"}},
		"/a/{x=b/*}":         {"a variable is a whole segment", []string{"/a/b/q"}},
		"/a/{}":              {"no other pattern is read", []string{"/a/q"}},
		"/a/{1x}":            {"no other pattern is read", []string{"/a/q"}},
		"/a/{x":              {"a variable is a whole segment", []string{"/a/q", "/a/{x"}},
		"/a/x}":              {"a variable is a whole segment", []string{"/a/x}"}},
		"/a/{x}:":            {"an empty segment", []string{"/a/q:"}},
		"/a/{x}:{y}":         {"a segment holds one variable", []string{"/a/q:r"}},
		"/a/{x}/":            {"an empty segment", []string{"/a/q/", "/a/q"}},
		"/a//b":              {"an empty segment", []string{"/a//b", "/a/b"}},
		"/a/./b":             {"a dot segment", []string{"/a/b", "/a/./b"}},
		"/a/../b":            {"a dot segment", []string{"/b", "/a/../b"}},
		"/a/%41":             {"an escape or a backslash", []string{"/a/%41", "/a/A"}},
		"/a/b\\c":            {"an escape or a backslash", []string{"/a/b\\c"}},
		"a/b":                {"begins with", []string{"a/b", "/a/b"}},
		"":                   {"begins with", []string{"", "/"}},
		"/" + strings.Repeat("a", MaxTemplateLength): {"at most", []string{"/" + strings.Repeat("a", MaxTemplateLength)}},
	} {
		err := CheckTemplate(template)
		if err == nil || !strings.Contains(err.Error(), cases.want) {
			t.Errorf("CheckTemplate(%q) = %v, want a refusal naming %q", template, err, cases.want)
		}
		if err := CheckRoute("GET " + template); err == nil {
			t.Errorf("CheckRoute admits GET %q", template)
		}
		for _, path := range cases.paths {
			if RouteMatches(template, path) {
				t.Errorf("RouteMatches(%q, %q) is true for a template outside the grammar", template, path)
			}
		}
	}
	// What the grammar holds, and a procedure, which is no route.
	for _, route := range []string{"GET /", "GET /items/{id}", "POST /items/{id}:publish", "GET /files/{name=**}", "GET /files/{name=**}:read",
		"GET /v1/{resource.name}/x", "DELETE /a/b:c", "/package.Service/Method", "CUSTOM /x"} {
		if err := CheckRoute(route); err != nil {
			t.Errorf("CheckRoute(%q) = %v", route, err)
		}
	}
	for _, route := range []string{"get /items/{id}", " /items/{id}", "GET items", "GET /items/{id} extra", "GE-T /items/{id}", "ß /items/{id}", "G3T /items/{id}"} {
		if err := CheckRoute(route); err == nil {
			t.Errorf("CheckRoute admits %q", route)
		}
	}
}

// The defect this replaced: a last segment naming an ordinary variable before
// its {name=**} lost everything before the first "{", so "/a/{x}-{rest=**}"
// matched "/a/zzz", which has no "-", and the route's declared policy covered
// paths the template does not describe. Such a template is no template now.
func TestAVariableBeforeASpanningVariableIsNoTemplate(t *testing.T) {
	const template = "/a/{x}-{rest=**}"
	if err := CheckTemplate(template); err == nil {
		t.Fatalf("CheckTemplate admits %q", template)
	}
	for _, path := range []string{"/a/zzz", "/a/q-zzz/b", "/a/q-z"} {
		if RouteMatches(template, path) {
			t.Fatalf("RouteMatches(%q, %q) is true", template, path)
		}
	}
}

// Matching costs time linear in the template and the path. The old matcher
// tried every way to split a segment among the variables it named: one
// 40-character segment against n variables cost about seven times more for
// each variable added, and twelve did not return. The timing guard holds
// both ends: the input that hung returns at once, and a hundred times more
// input costs about a hundred times more, never its square.
func TestRouteMatchingIsLinearInItsInput(t *testing.T) {
	best := func(run func()) time.Duration {
		fastest := time.Hour
		for range 7 {
			start := time.Now()
			run()
			fastest = min(fastest, time.Since(start))
		}
		return fastest
	}
	// The input that did not return, and wider ones: each is outside the
	// grammar now, and refusing it reads the template once.
	for _, variables := range []int{6, 12, 300} {
		template := "/" + strings.Repeat("{v}", variables) + "x"
		path := "/" + strings.Repeat("a", 40)
		if took := best(func() {
			if RouteMatches(template, path) {
				t.Fatal("a path with no x matches")
			}
		}); took > 50*time.Millisecond {
			t.Fatalf("%d variables in one segment took %v", variables, took)
		}
	}
	// Inside the grammar, at the largest size a template may have and paths
	// far beyond it: the worst shapes for a matcher that backtracks (many
	// variable segments, a verb that almost matches, a spanning variable
	// over a path full of the verb's text).
	cost := func(segments int) time.Duration {
		template := strings.Repeat("/{v}", segments) + "/{rest=**}:end"
		path := strings.Repeat("/a", segments) + strings.Repeat("/:end:en", 50*segments) + ":enx"
		if len(template) > MaxTemplateLength {
			t.Fatalf("the template is %d bytes", len(template))
		}
		return best(func() {
			for range 20 {
				if RouteMatches(template, path) {
					t.Fatal("a path that does not end in the verb matches")
				}
			}
		})
	}
	small, large := cost(2), cost(200)
	// A hundred times the input. Linear is about 100; quadratic would be
	// 10000. The bound leaves a wide margin for a loaded machine.
	if large > 1000*small+10*time.Millisecond {
		t.Fatalf("a hundred times the input cost %v against %v: matching is not linear", large, small)
	}
	if large > 200*time.Millisecond {
		t.Fatalf("20 matches of a %d-byte path took %v", 2*200+8*50*200, large)
	}
}

func FuzzCanonicalPath(f *testing.F) {
	for _, seed := range [][2]string{{"/a/b", "/a/b"}, {"/a/../b", ""}, {"/a//b", ""}, {"/a/", ""}, {"a", ""}, {"/a", "/%2e%2E/a"}, {"/a%", ""}, {"/a\\b", ""}, {"/", "/"}, {"", ""}, {"/a/.", ""}, {"/a", "/%252f"}} {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, decoded, escaped string) {
		if CanonicalPath(decoded, escaped) != nil {
			return
		}
		// Stated apart from the code: what "canonical" promises a later proxy.
		if !strings.HasPrefix(decoded, "/") || strings.Contains(decoded, "//") || strings.ContainsAny(decoded, "\\%") ||
			(len(decoded) > 1 && strings.HasSuffix(decoded, "/")) {
			t.Fatalf("accepted as canonical: %q", decoded)
		}
		for _, segment := range strings.Split(decoded, "/") {
			if segment == "." || segment == ".." {
				t.Fatalf("accepted with a dot segment: %q", decoded)
			}
		}
		lower := strings.ToLower(escaped)
		for _, escape := range []string{"%2e", "%2f", "%5c", "%25"} {
			if strings.Contains(lower, escape) {
				t.Fatalf("accepted with an encoded separator or escape: %q", escaped)
			}
		}
	})
}

func routingSeed(t testing.TB) string {
	t.Helper()
	raw, err := json.Marshal(Routing{Schema: RoutingSchema, Endpoints: []RouteEndpoint{
		endpoint("second", "grpc", "/second.Service/Call"),
		endpoint("first", "connect", "/first.Service/Call"),
		endpoint("web", "http", "GET /first.Service/Call", "POST /items/{id}:publish", "GET /files/{name=**}:read"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// A snapshot that decodes is valid, is written back and read again as the
// same snapshot, and resolves a call only to an endpoint of the audience that
// was asked for, publishing a route the call matches.
func FuzzDecodeRouting(f *testing.F) {
	seed := routingSeed(f)
	if _, err := DecodeRouting(seed); err != nil {
		f.Fatalf("the seed snapshot is refused: %v", err)
	}
	f.Add(seed, "module", "http", "POST /items/7:publish")
	f.Add(seed, "module", "grpc", "/first.Service/Call")
	f.Add(seed, "module", "http", "POST /first.Service/Call")
	f.Add(seed, "module", "http", "GET /files/a/../b:read")
	f.Add(seed, "another", "grpc", "/second.Service/Call")
	f.Add(seed, "another", "http", "POST /items/7:publish")
	f.Add(seed, "", "http", "POST /first.Service/Call")
	f.Add(seed+"{}", "module", "grpc", "/second.Service/Call")
	f.Add(strings.Replace(seed, `"schema"`, `"extra":1,"schema"`, 1), "module", "grpc", "/second.Service/Call")
	f.Add(`{"schema":"`+RoutingSchema+`","endpoints":[]}`, "", "", "")
	f.Fuzz(func(t *testing.T, raw, audience, transport, method string) {
		routes, err := DecodeRouting(raw)
		if err != nil {
			if routes != nil {
				t.Fatal("a refusal hands back a snapshot")
			}
			return
		}
		if err := routes.Validate(); err != nil {
			t.Fatalf("a decoded snapshot is not valid: %v", err)
		}
		// What decodes holds only routes inside the grammar.
		for _, e := range routes.Endpoints {
			for _, declared := range e.Methods {
				if e.Transport == "http" && CheckRoute(declared) != nil {
					t.Fatalf("a decoded snapshot publishes %q, which is no route", declared)
				}
			}
		}
		written, err := json.Marshal(routes)
		if err != nil {
			t.Fatal(err)
		}
		again, err := DecodeRouting(string(written))
		if err != nil {
			t.Fatalf("a decoded snapshot is refused once written back: %v\n%s", err, written)
		}
		if rewritten, _ := json.Marshal(again); string(rewritten) != string(written) {
			t.Fatalf("a snapshot does not round trip:\n%s\n%s", written, rewritten)
		}
		found, policy, err := routes.Resolve(audience, transport, method)
		if err != nil {
			return
		}
		if found.Audience != audience || policy == "" {
			t.Fatalf("%s %s %q resolved to %s/%s with policy %q", audience, transport, method, found.Audience, found.Service, policy)
		}
		// The endpoint it resolved to publishes a route this call matches.
		published := false
		for _, declared := range found.Methods {
			spelled := declared
			if found.Transport == "connect" && transport == "http" {
				spelled = "POST " + declared
			}
			verb, path, _ := strings.Cut(method, " ")
			wantVerb, template, _ := strings.Cut(spelled, " ")
			published = published || spelled == method || (found.Transport == "http" && verb == wantVerb && RouteMatches(template, path))
		}
		if !published {
			t.Fatalf("%s %s %q resolved to an endpoint publishing no such route: %v", audience, transport, method, found.Methods)
		}
		if transport == "http" {
			_, path, _ := strings.Cut(method, " ")
			if CanonicalPath(path, "") != nil {
				t.Fatalf("an HTTP call with a non-canonical path resolved: %q", method)
			}
		}
	})
}

var updateTemplates = flag.Bool("update-templates", false, "rewrite ../../../authority-client/testdata/templates.json")

// templatesPath is the route grammar as shared vectors: templates, whether
// each is one, and paths with whether each is an instance. Go writes it here;
// the in-process enforcer's copy of the matcher (authority-client/go/enforce)
// and the Python and TypeScript clients' replay it, so the four matchers
// reach one verdict on every row. It is regenerated, never edited:
//
//	go test ./routing -run TestTheSharedTemplateVectorsAreThisMatchersVerdicts -args -update-templates
const templatesPath = "../../../authority-client/testdata/templates.json"

type templateVector struct {
	Template string `json:"template"`
	// Valid is whether the template is inside the grammar: what a loader
	// admits. One that is not matches none of its paths.
	Valid bool           `json:"valid"`
	Paths []templatePath `json:"paths"`
}

type templatePath struct {
	Path    string `json:"path"`
	Matches bool   `json:"matches"`
}

func templateVectors() []templateVector {
	paths := map[string][]string{}
	var order []string
	add := func(template, path string) {
		// The file is JSON read by three languages: keep to text every one
		// of them reads back as the same bytes.
		if !utf8.ValidString(template) || !utf8.ValidString(path) {
			return
		}
		if _, seen := paths[template]; !seen {
			order = append(order, template)
		}
		if !slices.Contains(paths[template], path) {
			paths[template] = append(paths[template], path)
		}
	}
	for _, seed := range routeSeeds {
		add(seed[0], seed[1])
	}
	rng := rand.New(rand.NewPCG(5, 6))
	pick := func(from []string) string { return from[rng.IntN(len(from))] }
	literals := []string{"items", "v1", "a", ":publish", "x.y", "-", "é", "a b", "a:b"}
	outside := []string{"", "..", ".", "%41", "a\\b", "{v}{w}", "{v}-{w}", "x{v}", "{v}x", "{v=*}", "{}", "{v", "v}", "{v}:", "{1v}", "{v.}", "{rest=**}x", "x{rest=**}", "{é}"}
	values := []string{"7", "p", "p-q", "a:b", "x.y", "", "é", "q/r", "..", "%2f", "a\\b", "7:publish"}
	for n := range 500 {
		var template, instance []string
		broken := n%3 == 0
		for n, segments := 0, 1+rng.IntN(4); n < segments; n++ {
			last := n == segments-1
			var tpl, inst string
			switch choice := rng.IntN(8); {
			case choice < 3:
				tpl = pick(literals)
				inst = tpl
			case last && choice == 3:
				tpl, inst = "{rest=**}", pick(values)
			case last && choice == 4:
				verb := pick([]string{":publish", ":x.y", ":a:b"})
				tpl, inst = "{v}"+verb, pick(values)+verb
			case last && choice == 5:
				tpl, inst = "{rest.path=**}:read", pick(values)+":read"
			default:
				tpl, inst = "{v_1.w}", pick(values)
			}
			if broken && rng.IntN(2) == 0 {
				tpl = pick(outside)
				inst = tpl
			}
			template, instance = append(template, tpl), append(instance, inst)
		}
		tpl, path := "/"+strings.Join(template, "/"), "/"+strings.Join(instance, "/")
		add(tpl, path)
		if len(path) > 1 {
			at := 1 + rng.IntN(len(path)-1)
			add(tpl, [](string){path[:at] + path[at+1:], path[:at] + "/" + path[at:], path[:at] + "z" + path[at:]}[rng.IntN(3)])
		}
	}
	out := make([]templateVector, 0, len(order))
	for _, template := range order {
		v := templateVector{Template: template, Valid: CheckTemplate(template) == nil}
		for _, path := range paths[template] {
			v.Paths = append(v.Paths, templatePath{Path: path, Matches: RouteMatches(template, path)})
		}
		out = append(out, v)
	}
	return out
}

func TestTheSharedTemplateVectorsAreThisMatchersVerdicts(t *testing.T) {
	vectors := templateVectors()
	want, err := json.MarshalIndent(vectors, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if *updateTemplates {
		if err := os.WriteFile(templatesPath, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := os.ReadFile(templatesPath); err != nil || string(got) != string(want) {
		t.Fatalf("%s is not what these cases produce; regenerate with -update-templates: %v", templatesPath, err)
	}
	valid, matched, unmatched := 0, 0, 0
	for _, v := range vectors {
		// Each row is the reference's verdict too, not only this matcher's.
		for _, p := range v.Paths {
			checkRoute(t, v.Template, p.Path)
			switch {
			case p.Matches:
				matched++
			case v.Valid:
				unmatched++
			}
		}
		if v.Valid {
			valid++
		}
	}
	if valid < 50 || len(vectors)-valid < 50 || matched < 50 || unmatched < 50 {
		t.Fatalf("the vectors are lopsided: %d of %d templates valid, %d paths match, %d do not", valid, len(vectors), matched, unmatched)
	}
}
