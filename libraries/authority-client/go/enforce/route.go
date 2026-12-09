package enforce

import (
	"errors"
	"path"
	"strings"
)

// CanonicalPath rejects paths whose interpretation can change at a later
// proxy or router. Escaped separators, dot segments and nested escapes are
// never normalized here. It is the rule both profiles hold an HTTP request to
// before the authority is asked, with the same reason. The hop reads it from
// its own module (routing.CanonicalPath, which the shared core also links);
// the two are held equal by a test that links both
// (libraries/hop/go: TestBothProfilesReadAPathTheSameWay).
func CanonicalPath(decoded, escaped string) error {
	bad := decoded == "" || !strings.HasPrefix(decoded, "/") || path.Clean(decoded) != decoded || strings.ContainsAny(decoded, "\\%")
	lower := strings.ToLower(escaped)
	for _, escape := range []string{"%2e", "%2f", "%5c", "%25"} {
		bad = bad || strings.Contains(lower, escape)
	}
	if bad {
		return errors.New("non-canonical request path is refused; use a canonical path without dot segments, repeated or encoded separators")
	}
	return nil
}

// RouteMatches is the route-template matcher, as routing.RouteMatches: a
// final {name=**} spans at least one character; ordinary variables span one
// segment.
func RouteMatches(template, path string) bool {
	if CanonicalPath(path, "") != nil {
		return false
	}
	want, got := strings.Split(template, "/"), strings.Split(path, "/")
	if last := want[len(want)-1]; strings.Contains(last, "=**}") {
		if len(got) < len(want) {
			return false
		}
		open := strings.Index(last, "{")
		if open < 0 {
			return false
		}
		prefix, suffix := last[:open], last[strings.Index(last, "=**}")+4:]
		rest := strings.Join(got[len(want)-1:], "/")
		if !strings.HasPrefix(rest, prefix) || !strings.HasSuffix(rest, suffix) || len(rest) <= len(prefix)+len(suffix) {
			return false
		}
		want, got = want[:len(want)-1], got[:len(want)-1]
	}
	if len(want) != len(got) {
		return false
	}
	for i, segment := range want {
		if !segmentMatches(segment, got[i]) {
			return false
		}
	}
	return true
}

func segmentMatches(template, segment string) bool {
	open := strings.IndexByte(template, '{')
	if open < 0 {
		return template == segment
	}
	end := strings.IndexByte(template[open:], '}')
	if end < 0 || !strings.HasPrefix(segment, template[:open]) {
		return false
	}
	rest, tail := segment[open:], template[open+end+1:]
	for i := 1; i <= len(rest); i++ {
		if segmentMatches(tail, rest[i:]) {
			return true
		}
	}
	return false
}
