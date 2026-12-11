package routing

import (
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-client/go/enforce"
)

// The hop and the in-process check hold a request path to one rule, with one
// reason, and match a route template the same way. The hop reads its own
// (this package, which the shared core links); the in-process check reads
// enforce's. A path one refuses and the other serves is a call one profile
// admits and the other does not.
func TestBothProfilesReadAPathTheSameWay(t *testing.T) {
	for _, path := range [][2]string{
		{"/v1/documents", ""}, {"/v1/documents/42", "/v1/documents/42"}, {"", ""}, {"v1/documents", ""},
		{"/v1/documents/../admin", ""}, {"/v1//documents", ""}, {"/v1/documents/", ""}, {"/v1/./documents", ""},
		{"/v1/a\\b", ""}, {"/v1/a%b", ""}, {"/v1/a/b", "/v1/a%2Fb"}, {"/v1/a/b", "/v1/a%2fb"}, {"/v1/..", "/v1/%2e%2e"},
		{"/v1/a", "/v1/%5Ca"}, {"/v1/a", "/v1/%25a"}, {"/", ""},
	} {
		hop, inProcess := CanonicalPath(path[0], path[1]), enforce.CanonicalPath(path[0], path[1])
		if (hop == nil) != (inProcess == nil) || (hop != nil && hop.Error() != inProcess.Error()) {
			t.Fatalf("the profiles read %q (escaped %q) differently:\n  hop:        %v\n  in-process: %v", path[0], path[1], hop, inProcess)
		}
	}
	for _, match := range [][2]string{
		{"/v1/documents/{id}", "/v1/documents/42"}, {"/v1/documents/{id}", "/v1/documents/42/versions"}, {"/v1/documents/{id}", "/v1/documents"},
		{"/v1/files/{path=**}", "/v1/files/a/b/c"}, {"/v1/files/{path=**}", "/v1/files/"}, {"/v1/files/{path=**}", "/v1/files"},
		{"/v1/documents/{id}:publish", "/v1/documents/42:publish"}, {"/v1/documents/{id}:publish", "/v1/documents/42:archive"},
		{"/v1/documents", "/v1/documents"}, {"/v1/documents", "/v1/Documents"}, {"/v1/{a}/{b}", "/v1/x/y"}, {"/v1/{a}/{b}", "/v1/x/../y"},
		{"/v1/pre{id}post", "/v1/pre42post"}, {"/v1/pre{id}post", "/v1/prepost"},
	} {
		if hop, inProcess := RouteMatches(match[0], match[1]), enforce.RouteMatches(match[0], match[1]); hop != inProcess {
			t.Fatalf("the profiles match %q against %q differently: hop %v, in-process %v", match[1], match[0], hop, inProcess)
		}
	}
}

// The route grammar and its matcher are one text in two modules (the hop's
// requires the client's, so the client's cannot import the hop's). They are
// held equal here on every seed of the route fuzz target and on generated
// templates and paths, inside the grammar and outside it: the same verdict on
// a template, in the same words, and the same answer on a path.
func TestBothProfilesReadARouteTemplateTheSameWay(t *testing.T) {
	same := func(template, path string) {
		t.Helper()
		hop, inProcess := CheckTemplate(template), enforce.CheckTemplate(template)
		if (hop == nil) != (inProcess == nil) || (hop != nil && hop.Error() != inProcess.Error()) {
			t.Fatalf("the profiles read template %q differently:\n  hop:        %v\n  in-process: %v", template, hop, inProcess)
		}
		if a, b := CheckRoute("GET "+template), enforce.CheckRoute("GET "+template); (a == nil) != (b == nil) || (a != nil && a.Error() != b.Error()) {
			t.Fatalf("the profiles read route GET %q differently: %v / %v", template, a, b)
		}
		if a, b := RouteMatches(template, path), enforce.RouteMatches(template, path); a != b {
			t.Fatalf("the profiles match %q against %q differently: hop %v, in-process %v", path, template, a, b)
		}
	}
	for _, seed := range routeSeeds {
		same(seed[0], seed[1])
	}
	if MaxTemplateLength != enforce.MaxTemplateLength {
		t.Fatalf("the profiles bound a template differently: %d and %d", MaxTemplateLength, enforce.MaxTemplateLength)
	}
	rng := rand.New(rand.NewPCG(3, 4))
	pieces := []string{"/", "/", "items", "v1", "{v}", "{rest=**}", ":publish", "{a.b}", "{", "}", "..", ".", "%41", "\\", "-", "=**", "{v=*}", "x", ""}
	values := []string{"/", "/", "items", "v1", "7", "a:b", ":publish", "..", "x", "%2f", "q"}
	for range 50000 {
		var template, path strings.Builder
		for n, count := 0, 1+rng.IntN(8); n < count; n++ {
			piece := pieces[rng.IntN(len(pieces))]
			template.WriteString(piece)
			if strings.HasPrefix(piece, "{") && rng.IntN(4) != 0 {
				piece = values[rng.IntN(len(values))]
			}
			path.WriteString(piece)
		}
		same(template.String(), path.String())
	}
}
