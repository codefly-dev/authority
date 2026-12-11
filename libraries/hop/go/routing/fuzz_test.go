package routing

import (
	"encoding/json"
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Generated-input tests of the route matcher and the routing snapshot reader.
// The request path is whatever a caller sends; the snapshot is what a
// composition published. `go test` runs the seeds; a long run is
//
//	go test ./routing -run '^$' -fuzz '^FuzzRouteMatches$' -fuzztime 10m

// reference is what a route template means, written from the documented
// grammar and nothing else: a template is "/"-separated segments of literals
// and {name} variables, a variable spans one or more characters of ONE
// segment, and the last segment may instead be literal{name=**}literal, whose
// variable spans one or more characters including "/". It answers ok=false for
// a template outside that grammar, which the differential test then leaves to
// the never-panics property alone.
//
// It is a regular expression, so it shares no code and no search order with
// RouteMatches. Templates and paths are bytes to the matcher ("one or more
// characters" is one or more bytes: two variables may share a multi-byte
// rune), so the expression is compiled over, and matched against, wide(s):
// each byte as its own rune.
func reference(template string) (*regexp.Regexp, bool) {
	template = wide(template)
	const name = `[A-Za-z_][A-Za-z0-9_.]*`
	variable := regexp.MustCompile(`\{` + name + `\}`)
	spanning := regexp.MustCompile(`^([^{}]*)\{` + name + `=\*\*\}([^{}]*)$`)
	segments := strings.Split(template, "/")
	var out strings.Builder
	out.WriteString("^")
	for n, segment := range segments {
		if n > 0 {
			out.WriteString("/")
		}
		if parts := spanning.FindStringSubmatch(segment); parts != nil {
			if n != len(segments)-1 {
				return nil, false
			}
			out.WriteString(regexp.QuoteMeta(parts[1]) + `.+` + regexp.QuoteMeta(parts[2]))
			continue
		}
		rest := segment
		for {
			at := variable.FindStringIndex(rest)
			if at == nil {
				break
			}
			if strings.ContainsAny(rest[:at[0]], "{}") {
				return nil, false
			}
			out.WriteString(regexp.QuoteMeta(rest[:at[0]]) + `[^/]+`)
			rest = rest[at[1]:]
		}
		if strings.ContainsAny(rest, "{}") {
			return nil, false
		}
		out.WriteString(regexp.QuoteMeta(rest))
	}
	out.WriteString("$")
	// (?s): a path may carry a newline, and "." must span it as a byte does.
	compiled, err := regexp.Compile("(?s)" + out.String())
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

// maxVariables bounds the variables one segment of a fuzzed template names.
// Beyond a handful, RouteMatches takes time exponential in their number
// (TestKnownDefectRouteMatchingIsExponentialInASegmentsVariables), and a
// fuzzer that reaches such a template reports a hang, not a law broken. The
// bound is removed with that defect.
const maxVariables = 3

func tractable(template string) bool {
	for _, segment := range strings.Split(template, "/") {
		if strings.Count(segment, "{") > maxVariables {
			return false
		}
	}
	return true
}

func checkRoute(t *testing.T, template, path string) {
	t.Helper()
	if !tractable(template) || len(path) > 512 {
		return
	}
	got := RouteMatches(template, path)
	if got && CanonicalPath(path, "") != nil {
		t.Fatalf("a non-canonical path matches: template %q path %q", template, path)
	}
	if !strings.ContainsAny(template, "{}") && got != (template == path && CanonicalPath(path, "") == nil) {
		t.Fatalf("a template naming no variable matches only itself: template %q path %q matched=%v", template, path, got)
	}
	meaning, ok := reference(template)
	if !ok {
		return
	}
	if want := CanonicalPath(path, "") == nil && meaning.MatchString(wide(path)); got != want {
		t.Fatalf("RouteMatches(%q, %q) = %v, the template's meaning (%s) says %v", template, path, got, meaning, want)
	}
}

var routeSeeds = [][2]string{
	{"/items/{id}", "/items/7"},
	{"/items/{id}:publish", "/items/7:publish"},
	{"/items/{id}:publish", "/items/:publish"},
	{"/files/{name=**}:read", "/files/a/b/c:read"},
	{"/files/{name=**}", "/files/"},
	{"/files/{name=**}", "/files/a/../b"},
	{"/v1/{a}-{b}/x", "/v1/p-q/x"},
	{"/v1/{a}{b}", "/v1/p"},
	{"/v1/{a}{b}", "/v1/pq"},
	{"/first.Service/Call", "/first.Service/Call"},
	{"/items/{id", "/items/7"},
	{"/items/}{", "/items/}{"},
	{"/", "/"},
	{"", ""},
	{"/a/{x=**}/b", "/a/q/b"},
	{"/a/pre{x=**}post", "/a/prepost"},
	{"/a/pre{x=**}post", "/a/pre/q/post"},
}

func FuzzRouteMatches(f *testing.F) {
	for _, seed := range routeSeeds {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(checkRoute)
}

// The same differential on templates drawn from the grammar and paths drawn
// to sit on both sides of each: an instance of the template, and that instance
// with one edit.
func TestRouteMatchesAgreesWithTheTemplatesMeaningOnGeneratedRoutes(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	pick := func(from []string) string { return from[rng.IntN(len(from))] }
	literals := []string{"items", "v1", "a", ":publish", "x.y", "-", "", "é", "a b", "%41", "..", "."}
	values := []string{"7", "p", "p-q", "a:b", "x.y", "", "é", "q/r", "..", "%2f", "a\\b"}
	matched, unmatched := 0, 0
	for range 20000 {
		var template, instance []string
		for n, segments := 0, 1+rng.IntN(4); n < segments; n++ {
			tpl, inst := "", ""
			for part, parts := 0, 1+rng.IntN(3); part < parts; part++ {
				if rng.IntN(2) == 0 {
					literal := pick(literals)
					tpl, inst = tpl+literal, inst+literal
				} else {
					tpl, inst = tpl+"{v}", inst+pick(values)
				}
			}
			if n == segments-1 && rng.IntN(4) == 0 {
				prefix, suffix := pick(literals), pick(literals)
				tpl, inst = prefix+"{rest=**}"+suffix, prefix+pick(values)+suffix
			}
			template, instance = append(template, tpl), append(instance, inst)
		}
		tpl, path := "/"+strings.Join(template, "/"), "/"+strings.Join(instance, "/")
		if rng.IntN(3) == 0 && len(path) > 1 {
			at := 1 + rng.IntN(len(path)-1)
			path = [](string){path[:at] + path[at+1:], path[:at] + "/" + path[at:], path[:at] + "z" + path[at:]}[rng.IntN(3)]
		}
		if _, ok := reference(tpl); !ok {
			t.Fatalf("the generator left the grammar: %q", tpl)
		}
		checkRoute(t, tpl, path)
		if RouteMatches(tpl, path) {
			matched++
		} else {
			unmatched++
		}
	}
	// Both sides of the law were exercised.
	if matched < 1000 || unmatched < 1000 {
		t.Fatalf("the generator is lopsided: %d matched, %d did not", matched, unmatched)
	}
}

// KNOWN DEFECT, found while writing the differential above and not fixed
// here: a last segment that names an ordinary variable before its {name=**}
// variable loses everything before the first "{", so "/a/{x}-{rest=**}"
// matches "/a/zzz", which has no "-". The route's declared policy then covers
// paths the template does not describe. The grammar the reference reads does
// not allow that shape (a spanning segment is literal{name=**}literal), which
// is why the differential cannot see it; Validate accepts it.
//
// This asserts the defect IS PRESENT and fails the day it is closed.
func TestKnownDefectAVariableBeforeASpanningVariableIsIgnored(t *testing.T) {
	const template = "/a/{x}-{rest=**}"
	if !RouteMatches(template, "/a/q-zzz/b") {
		t.Fatal("the template no longer matches a path it describes")
	}
	if !RouteMatches(template, "/a/zzz") {
		t.Fatalf("RouteMatches(%q, \"/a/zzz\") is now false: the known defect is closed; delete this test", template)
	}
	t.Logf("KNOWN DEFECT (not fixed here): RouteMatches(%q, \"/a/zzz\") = true", template)
}

// KNOWN DEFECT, found by FuzzRouteMatches as a hang and not fixed here:
// matching one segment against a template segment naming n variables tries
// every way to split the segment, so the time grows by the segment's length
// for each variable added. A request path is the caller's; the template is
// the publisher's. Each added variable here costs about seven times the last
// at 40 characters, so twelve of them do not return.
//
// This asserts the growth IS PRESENT (the step from 3 to 6 variables costs
// more than 20 times, where a matcher linear in the template would cost about
// twice) and fails the day it is closed; maxVariables goes with it.
func TestKnownDefectRouteMatchingIsExponentialInASegmentsVariables(t *testing.T) {
	path := "/" + strings.Repeat("a", 40)
	cost := func(variables int) time.Duration {
		template := "/" + strings.Repeat("{v}", variables) + "x"
		best := time.Hour
		for range 5 {
			start := time.Now()
			if RouteMatches(template, path) {
				t.Fatal("a path with no x matches")
			}
			best = min(best, time.Since(start))
		}
		return best
	}
	few, many := cost(3), cost(6)
	if many < 20*few {
		t.Fatalf("6 variables cost %v and 3 cost %v: the known defect is closed; delete this test and maxVariables", many, few)
	}
	t.Logf("KNOWN DEFECT (not fixed here): one 40-character segment against 3 variables takes %v, against 6 takes %v", few, many)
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
		for _, e := range routes.Endpoints {
			for _, declared := range e.Methods {
				if !tractable(declared) {
					return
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
		if len(method) > 512 {
			return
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
