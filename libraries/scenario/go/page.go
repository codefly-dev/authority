package scenario

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"

	"google.golang.org/protobuf/reflect/protoreflect"
)

// PageClient is the signed-in fixture person's HTTP client and base URL for
// generated Connect clients on one installed page.
type PageClient struct {
	person *Person
	base   *url.URL
}

// Page reads the installation route published by the edge for this person.
func (p *Person) Page(ctx context.Context, target string) (*PageClient, error) {
	if target == "" {
		return nil, errors.New("scenario: empty page target")
	}
	res, err := p.emptyEdgeRequest(ctx, http.MethodGet, "/auth/session")
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("scenario: edge session returned HTTP %d", res.StatusCode)
	}
	var session struct {
		Installations []struct {
			Target        string `json:"target"`
			ModuleAPIBase string `json:"moduleApiBase"`
		} `json:"installations"`
	}
	if err := json.NewDecoder(res.Body).Decode(&session); err != nil {
		return nil, err
	}
	for _, installation := range session.Installations {
		if installation.Target != target {
			continue
		}
		route := strings.TrimSuffix(installation.ModuleAPIBase, "/")
		// A page-scoped client cannot publish credentials to the host's own root,
		// a different origin, or an encoded/traversing path.
		u, err := url.ParseRequestURI(route)
		if err != nil || route == "" || !strings.HasPrefix(route, "/") || strings.HasPrefix(route, "//") || strings.ContainsAny(route, "\\%?#") || path.Clean(route) != route || u.Host != "" || u.Scheme != "" {
			return nil, fmt.Errorf("scenario: invalid edge route for %q", target)
		}
		u, err = url.Parse(p.c.origin + route)
		if err != nil {
			return nil, err
		}
		return &PageClient{person: p, base: u}, nil
	}
	return nil, fmt.Errorf("scenario: no installation of %q in the person's edge session", target)
}

// BaseURL is the base URL argument of a generated Connect client constructor.
func (c *PageClient) BaseURL() string { return c.base.String() }

// Do implements connect.HTTPClient. Only generated procedure paths beneath the
// admitted base receive a bearer; redirects are returned to the caller.
func (c *PageClient) Do(req *http.Request) (*http.Response, error) {
	u := req.URL
	route, admitted := strings.CutPrefix(u.EscapedPath(), c.base.Path+"/")
	service, method, ok := strings.Cut(route, "/")
	if !admitted || !ok || !protoreflect.FullName(service).IsValid() || !protoreflect.Name(method).IsValid() || u.Scheme != c.base.Scheme || u.Host != c.base.Host || u.User != nil || u.Opaque != "" || req.Host != "" && req.Host != c.base.Host {
		return nil, errors.New("scenario: generated RPC falls outside its page route")
	}
	if err := c.person.c.holdSeats(req.Context()); err != nil {
		return nil, err
	}
	return c.person.edgeRequest(req)
}

// Session discovery and app forms both use the fixture edge without a
// request body. Only form submissions carry the browser's Origin header.
func (p *Person) emptyEdgeRequest(ctx context.Context, method, route string) (*http.Response, error) {
	if err := p.c.holdSeats(ctx); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, p.c.origin+route, nil)
	if err != nil {
		return nil, err
	}
	if method == http.MethodPost {
		req.Header.Set("Origin", p.c.origin)
	}
	return p.edgeRequest(req)
}

func (p *Person) edgeRequest(req *http.Request) (*http.Response, error) {
	if err := within(p.c.origin, req); err != nil {
		return nil, fmt.Errorf("%w: the signed-in edge", err)
	}
	signed := req.Clone(req.Context())
	signed.Header.Set("Authorization", "Bearer "+p.bearer)
	return p.c.client.Do(signed)
}

// errOutside is a request that would carry a credential to another
// destination than the one it was issued for.
var errOutside = errors.New("scenario: request falls outside its origin")

// within holds req to origin before a credential is attached to it: the same
// scheme and host, no userinfo, no opaque form and no other Host header. A
// session or a Work Context is sent to the edge or the hop the run resolved,
// whatever a procedure or a route spells.
func within(origin string, req *http.Request) error {
	at, err := url.Parse(origin)
	if err != nil || at.Host == "" || req.URL.Scheme != at.Scheme || req.URL.Host != at.Host || req.URL.User != nil || req.URL.Opaque != "" || (req.Host != "" && req.Host != at.Host) {
		return errOutside
	}
	return nil
}
