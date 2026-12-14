package enforce

import (
	"errors"
	"fmt"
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

// MaxTemplateLength bounds a route template. Matching is linear in the
// template and the path, so this bounds no cost; it refuses a declaration no
// route needs.
const MaxTemplateLength = 1024

// A route template, strictly, as libraries/hop/go/routing reads it: the two
// copies are one text (the hop's module requires this one, so this one
// cannot import it) and are held equal on generated templates and paths by
// a test that links both (libraries/hop/go:
// TestBothProfilesReadARouteTemplateTheSameWay).
//
// A route template, strictly. It is the subset of google.api.http's path
// template that the routes of this platform use, and nothing else is read:
//
//	template = "/" | segment { segment } [ verb ]
//	segment  = "/" literal | "/" "{" name "}"
//	last     = "/" "{" name "=**}"            (in place of the last segment)
//	verb     = ":" literal                    (after a last segment that is a variable)
//	name     = ident { "." ident }
//
// A variable is a whole segment and spans one or more characters of exactly
// one path segment; {name=**}, only as the last segment, spans one or more
// characters of the rest of the path, separators included. A literal is one
// or more characters other than "/", "{", "}", "%" and "\\", and is not "."
// or "..": a template is shaped like the canonical paths it is matched
// against (CanonicalPath), so no template is one that can match nothing.
//
// REFUSED, because no route needs it and each was a way to declare a policy
// for paths the template does not describe, or to make matching cost more
// than its input: two variables in one segment ("{a}{b}", "{a}-{b}"), a
// literal before a variable ("f-{path=**}", "v{id}"), a literal after a
// variable other than the verb of the last segment ("{id}.json"), {name=**}
// anywhere but last, any other pattern in braces ("{name=*}"), an unbalanced
// brace, an empty or dot segment, a trailing separator.
//
// Matching is one pass over the path: O(len(template) + len(path)) time and
// no backtracking, because a segment holds at most one variable and its only
// companion is a fixed suffix.
type template struct {
	// segments are the template's segments in order: the literal text, or
	// "" for a variable (variable[n] tells the two apart for the root "/").
	segments []string
	variable []bool
	// spanning is whether the last segment is {name=**}.
	spanning bool
	// verb is the ":literal" after a last segment that is a variable, with
	// its colon; "" for none.
	verb string
}

// CheckTemplate answers nil for a route template inside the grammar, and
// otherwise what puts it outside. Whatever loads a route holds it to this:
// the build gate, the delivery of a module's method declarations, the hop's
// routing snapshot and declaration table, the in-process enforcer. A
// template it refuses matches nothing (RouteMatches).
func CheckTemplate(text string) error {
	_, err := parseTemplate(text)
	return err
}

// CheckRoute is CheckTemplate for a declared HTTP route "<VERB> <template>".
// A method that is not an HTTP route (a full procedure,
// "/package.Service/Method", holds no space) is not one, and answers nil.
func CheckRoute(method string) error {
	verb, text, ok := strings.Cut(method, " ")
	if !ok {
		return nil
	}
	if verb == "" || strings.Trim(verb, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return fmt.Errorf("route %q does not open with an HTTP verb in upper-case letters", method)
	}
	if err := CheckTemplate(text); err != nil {
		return fmt.Errorf("route %q: %w", method, err)
	}
	return nil
}

func parseTemplate(text string) (template, error) {
	var t template
	switch {
	case len(text) > MaxTemplateLength:
		return t, fmt.Errorf("a route template is at most %d bytes", MaxTemplateLength)
	case !strings.HasPrefix(text, "/"):
		return t, errors.New("a route template begins with \"/\"")
	case text == "/":
		return template{segments: []string{""}, variable: []bool{false}}, nil
	}
	parts := strings.Split(text[1:], "/")
	for n, part := range parts {
		last := n == len(parts)-1
		if !strings.ContainsAny(part, "{}") {
			if err := checkLiteral(part); err != nil {
				return t, err
			}
			t.segments, t.variable = append(t.segments, part), append(t.variable, false)
			continue
		}
		closing := strings.IndexByte(part, '}')
		if part[0] != '{' || closing < 0 {
			return t, fmt.Errorf("segment %q: a variable is a whole segment, \"{name}\"; a literal before it, or a brace that is not a variable's, is refused", part)
		}
		name, tail := part[1:closing], part[closing+1:]
		if spanning, isSpanning := strings.CutSuffix(name, "=**"); isSpanning {
			if !last {
				return t, fmt.Errorf("segment %q: {name=**} is the last segment of a template or no part of it", part)
			}
			name, t.spanning = spanning, true
		}
		if !identifierPath(name) {
			return t, fmt.Errorf("segment %q: a variable is {name} or, last, {name=**}, where name is identifiers joined by \".\"; no other pattern is read", part)
		}
		if tail != "" {
			if !last || tail[0] != ':' {
				return t, fmt.Errorf("segment %q: nothing follows a variable in its segment but the \":verb\" that ends a template; a second variable or a literal suffix is refused", part)
			}
			if strings.ContainsAny(tail, "{}") {
				return t, fmt.Errorf("segment %q: a segment holds one variable", part)
			}
			if err := checkLiteral(tail[1:]); err != nil {
				return t, fmt.Errorf("the verb of %q: %w", part, err)
			}
			t.verb = tail
		}
		t.segments, t.variable = append(t.segments, ""), append(t.variable, true)
	}
	return t, nil
}

// checkLiteral holds a literal segment (or verb) to what a canonical path
// can hold: one or more characters, none of them "%" or "\\", and not a
// dot segment.
func checkLiteral(literal string) error {
	switch {
	case literal == "":
		return errors.New("an empty segment: a template has no repeated or trailing separator")
	case literal == "." || literal == "..":
		return errors.New("a dot segment matches no canonical path")
	case strings.ContainsAny(literal, "%\\"):
		return fmt.Errorf("literal %q holds an escape or a backslash, which no canonical path does", literal)
	}
	return nil
}

// identifierPath is whether name is identifiers joined by ".".
func identifierPath(name string) bool {
	for _, ident := range strings.Split(name, ".") {
		if ident == "" {
			return false
		}
		for n := 0; n < len(ident); n++ {
			c := ident[n]
			letter := c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			if !letter && (n == 0 || c < '0' || c > '9') {
				return false
			}
		}
	}
	return true
}

// RouteMatches is the route-template matcher, as routing.RouteMatches: whether
// the canonical path is an instance of the template (see template for the
// grammar). A template outside the grammar matches nothing, and so does a
// path that is not canonical. It is one pass: O(len(template) + len(path)).
func RouteMatches(text, path string) bool {
	if CanonicalPath(path, "") != nil {
		return false
	}
	t, err := parseTemplate(text)
	if err != nil {
		return false
	}
	rest := path[1:]
	for n := range t.segments {
		last := n == len(t.segments)-1
		segment := rest
		if !(last && t.spanning) {
			var more bool
			segment, rest, more = strings.Cut(rest, "/")
			// The path ends exactly where the template does.
			if more == last {
				return false
			}
		}
		switch {
		case !t.variable[n]:
			if segment != t.segments[n] {
				return false
			}
		case last:
			// One or more characters, then the verb.
			if len(segment) <= len(t.verb) || !strings.HasSuffix(segment, t.verb) {
				return false
			}
		case segment == "":
			return false
		}
	}
	return true
}
