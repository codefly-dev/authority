// Package routing shares published route selection between admission and forwarding.
package routing

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"strings"
)

// RoutingSchema identifies the Codefly-generated, resolved hop configuration.
const RoutingSchema = "codefly.dev/hop-routes/v1"

// Routing is one immutable composition snapshot. Codefly derives it from the
// published API catalog and resolves its addresses for this hop's visibility.
// It supplies destinations, never authority or evidence that a service is ready.
type Routing struct {
	Schema    string          `json:"schema"`
	Endpoints []RouteEndpoint `json:"endpoints"`
}

// RouteEndpoint retains the published listener identity and its exact inventory.
// Methods are full protobuf procedures for grpc/connect and "VERB /template"
// for http. REST publication is normalized to http by the producer.
type RouteEndpoint struct {
	Audience  string   `json:"audience"`
	Service   string   `json:"service"`
	Endpoint  string   `json:"endpoint"`
	Transport string   `json:"transport"`
	Address   string   `json:"address"`
	Package   string   `json:"package"`
	Version   string   `json:"version"`
	Digest    string   `json:"digest"`
	Methods   []string `json:"methods"`
}

// DecodeRouting refuses malformed snapshots. A refusal must never select an
// older module-wide upstream as a fallback.
func DecodeRouting(raw string) (*Routing, error) {
	var routes Routing
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&routes); err != nil {
		return nil, fmt.Errorf("hop routes: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("hop routes: trailing JSON")
	}
	if err := routes.Validate(); err != nil {
		return nil, err
	}
	return &routes, nil
}

// Validate checks the carrier independently of endpoint resolution. Unresolved
// references are accepted here for Codefly's plan; the hop rejects them at dial.
func (r *Routing) Validate() error {
	if r.Schema != RoutingSchema || len(r.Endpoints) == 0 {
		return fmt.Errorf("hop routes: expected %s and at least one endpoint", RoutingSchema)
	}
	seen, listeners := map[string]RouteEndpoint{}, map[string]bool{}
	for _, e := range r.Endpoints {
		if e.Audience == "" || e.Service == "" || e.Endpoint == "" || e.Address == "" || e.Package == "" || e.Version == "" || e.Digest == "" || len(e.Methods) == 0 {
			return fmt.Errorf("hop routes: incomplete published endpoint identity")
		}
		listener := e.Audience + "/" + e.Service + "/" + e.Endpoint
		if listeners[listener] {
			return fmt.Errorf("hop routes: duplicate endpoint %s", listener)
		}
		listeners[listener] = true
		for _, method := range e.Methods {
			match := method
			switch e.Transport {
			case "grpc", "connect":
				service, operation, ok := strings.Cut(strings.TrimPrefix(method, "/"), "/")
				if !strings.HasPrefix(method, "/") || !ok || service == "" || operation == "" || strings.Contains(operation, "/") {
					return fmt.Errorf("hop routes: invalid procedure %q", method)
				}
				if e.Transport == "connect" {
					match = "POST " + method
				}
			case "http":
				verb, path, ok := strings.Cut(method, " ")
				if !ok || verb == "" || verb != strings.ToUpper(verb) || !strings.HasPrefix(path, "/") {
					return fmt.Errorf("hop routes: invalid HTTP route %q", method)
				}
				// A published route is a template inside the grammar, or the
				// snapshot is refused: a template outside it would match
				// nothing, and the old matcher read some as covering paths
				// they do not describe.
				if err := CheckRoute(method); err != nil {
					return fmt.Errorf("hop routes: invalid HTTP route: %w", err)
				}
			default:
				return fmt.Errorf("hop routes: unsupported transport %q", e.Transport)
			}
			transport := e.Transport
			if transport == "connect" {
				transport = "http"
			}
			keys := []string{e.Audience + "\x00" + transport + "\x00" + match}
			if e.Transport == "connect" {
				keys = append(keys, e.Audience+"\x00grpc\x00"+method)
			}
			for _, key := range keys {
				if prior, taken := seen[key]; taken {
					if err := sameDestination(prior, e); err != nil {
						return fmt.Errorf("hop routes: ambiguous destination for %s %s: %w", e.Audience, method, err)
					}
					continue
				}
				seen[key] = e
			}
		}
	}
	return r.refuseTranscodedREST()
}

// ErrTranscodedREST is the named refusal for a REST face a module transcodes
// into the listener its admission is checked on. The hop signs an HTTP route as
// "VERB /path", because that is what it decided and all a published http route
// tells it; a transcoded face hands the request to the same gRPC listener,
// whose verifier observes "/package.Service/Procedure". The two can never
// agree, so every REST call behind the hop would be refused as stamp_method
// after the authority had already admitted it.
//
// A module cannot work around it: verifying at the REST layer as well as the
// interceptor would consume the admission nonce twice and refuse as replayed,
// so exactly one layer may verify and the hop cannot tell which one will.
// Signing the procedure instead would need the published route to carry the
// template-to-procedure mapping its producer holds; the hop-routes schema
// carries no such field, so this is refused at startup rather than at every
// call. A module serving HTTP natively, with no gRPC or Connect face on the
// same service, is unaffected.
var ErrTranscodedREST = errors.New("hop routes: a REST face transcoded into a gRPC or Connect listener cannot be admitted behind the hop: the hop signs \"VERB /path\" for an http route while that listener's verifier observes the full procedure. Publish the module's HTTP face as its own service, or reach it through Connect")

// refuseTranscodedREST refuses an http route published beside a gRPC or
// Connect route on the same listener's service: that is a transcoded REST face.
func (r *Routing) refuseTranscodedREST() error {
	procedural := map[string]bool{}
	for _, e := range r.Endpoints {
		if e.Transport == "grpc" || e.Transport == "connect" {
			procedural[e.Audience+"/"+e.Service] = true
		}
	}
	for _, e := range r.Endpoints {
		if e.Transport == "http" && procedural[e.Audience+"/"+e.Service] {
			return fmt.Errorf("%w (%s/%s, endpoint %s)", ErrTranscodedREST, e.Audience, e.Service, e.Endpoint)
		}
	}
	return nil
}

// sameDestination accepts one collision only: a service publishing the same
// contract on its gRPC endpoint and on its Connect endpoint, which also serves
// gRPC. That is one destination with one policy; Resolve prefers Connect.
// Anything else claiming a procedure twice is refused by name.
func sameDestination(a, b RouteEndpoint) error {
	name := func(e RouteEndpoint) string {
		return e.Audience + "/" + e.Service + "/" + e.Endpoint + " (" + e.Transport + ")"
	}
	if a.Audience != b.Audience || a.Service != b.Service || a.Transport == b.Transport ||
		(a.Transport != "grpc" && a.Transport != "connect") || (b.Transport != "grpc" && b.Transport != "connect") {
		return fmt.Errorf("published by %s and %s", name(a), name(b))
	}
	if a.Package != b.Package || a.Version != b.Version || a.Digest != b.Digest {
		return fmt.Errorf("%s and %s publish it under different contracts (%s@%s %s, %s@%s %s), so their policies may differ",
			name(a), name(b), a.Package, a.Version, a.Digest, b.Package, b.Version, b.Digest)
	}
	return nil
}

// Find selects a published route after the caller's audience has been checked.
// HTTP includes Connect POSTs, selected from publication, never path heuristics.
// Exact matches win, as in method admission; overlapping templates are refused.
func (r *Routing) Find(audience, transport, method string) (RouteEndpoint, error) {
	endpoint, _, err := r.Resolve(audience, transport, method)
	return endpoint, err
}

// Resolve selects a destination. HTTP admission always uses the concrete request;
// only a published Connect procedure maps to its protobuf method name.
// A gRPC method's existence never supplies policy for a different HTTP listener.
func (r *Routing) Resolve(audience, transport, method string) (RouteEndpoint, string, error) {
	if r == nil {
		return RouteEndpoint{}, "", fmt.Errorf("hop routes: generated routing snapshot is required")
	}
	if transport == "http" {
		_, requestPath, ok := strings.Cut(method, " ")
		if !ok {
			return RouteEndpoint{}, "", fmt.Errorf("hop routes: HTTP request must name method and path")
		}
		if err := CanonicalPath(requestPath, ""); err != nil {
			return RouteEndpoint{}, "", err
		}
	}

	type match struct {
		endpoint RouteEndpoint
		policy   string
	}
	var matched []match
	var exact *match
	for _, endpoint := range r.Endpoints {
		if endpoint.Audience != audience || (endpoint.Transport != transport && !((transport == "http" || transport == "grpc") && endpoint.Transport == "connect")) {
			continue
		}
		for _, declared := range endpoint.Methods {
			policy := method
			if endpoint.Transport == "connect" && transport == "http" {
				policy = declared
				declared = "POST " + declared
			}
			if declared == method {
				if exact == nil {
					exact = &match{endpoint, policy}
					continue
				}
				// Only one service's gRPC and Connect endpoints may share a
				// procedure; Connect serves gRPC too, so it is the destination.
				if err := sameDestination(exact.endpoint, endpoint); err != nil {
					return RouteEndpoint{}, "", fmt.Errorf("hop routes: ambiguous destination for %s %s: %w", audience, method, err)
				}
				if endpoint.Transport == "connect" {
					exact = &match{endpoint, policy}
				}
				continue
			}
			verb, path, ok := strings.Cut(method, " ")
			wantVerb, template, wantOK := strings.Cut(declared, " ")
			if endpoint.Transport == "http" && ok && wantOK && verb == wantVerb && RouteMatches(template, path) {
				matched = append(matched, match{endpoint, policy})
			}
		}
	}
	if exact != nil {
		return exact.endpoint, exact.policy, nil
	}
	if len(matched) == 1 {
		return matched[0].endpoint, matched[0].policy, nil
	}
	return RouteEndpoint{}, "", fmt.Errorf("hop routes: %s %s has %d matching published destinations", audience, method, len(matched))
}

// ResolvedURL validates a resolved HTTP or Connect destination without allowing
// credentials, query rewriting, or unresolved endpoint references into a proxy.
func (e RouteEndpoint) ResolvedURL() (*url.URL, error) {
	u, err := url.Parse(e.Address)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || strings.Contains(e.Address, "${") {
		return nil, fmt.Errorf("hop routes: %s/%s/%s has no resolved HTTP address", e.Audience, e.Service, e.Endpoint)
	}
	return u, nil
}

// MaxTemplateLength bounds a route template. Matching is linear in the
// template and the path, so this bounds no cost; it refuses a declaration no
// route needs.
const MaxTemplateLength = 1024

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

// RouteMatches is the shared admission/forwarding template matcher: whether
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

// CanonicalPath rejects paths whose interpretation can change at a later proxy.
// Escaped separators, dot segments and nested escapes are never normalized here.
func CanonicalPath(decoded, escaped string) error {
	bad := decoded == "" || !strings.HasPrefix(decoded, "/") || path.Clean(decoded) != decoded || strings.ContainsAny(decoded, "\\%")
	lower := strings.ToLower(escaped)
	for _, escape := range []string{"%2e", "%2f", "%5c", "%25"} {
		bad = bad || strings.Contains(lower, escape)
	}
	if bad {
		// The text both enforcement profiles answer: the in-process check holds
		// a request to the same rule with the same words (enforce.CanonicalPath,
		// held equal to this one by TestBothProfilesReadAPathTheSameWay).
		return errors.New("non-canonical request path is refused; use a canonical path without dot segments, repeated or encoded separators")
	}
	return nil
}
