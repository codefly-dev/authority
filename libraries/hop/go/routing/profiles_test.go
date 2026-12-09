package routing

import (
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
