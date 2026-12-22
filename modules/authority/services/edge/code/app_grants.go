package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	sessionv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/session/v1"
	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// The operator supplies grants separately from the generated app. Reject
// ambiguous JSON (duplicate keys, case aliases) before serving any request.
func appGrants(raw string) ([]decide.AppGrant, error) {
	d := json.NewDecoder(strings.NewReader(raw))
	if first, err := d.Token(); !utf8.ValidString(raw) || err != nil || first != json.Delim('[') {
		return nil, fmt.Errorf("expected a JSON array of team grants")
	}
	var grants []decide.AppGrant
	seen := make(map[decide.AppGrant]bool)
	for d.More() {
		n := len(grants) + 1
		if open, err := d.Token(); err != nil || open != json.Delim('{') {
			return nil, fmt.Errorf("grant %d must be an object", n)
		}
		var g decide.AppGrant
		fields := map[string]*string{"organization": &g.Organization, "solution": &g.Solution, "app": &g.App, "team": &g.Team, "role": &g.Role}
		for d.More() {
			key, err := d.Token()
			name, _ := key.(string)
			dst := fields[name]
			if err != nil || dst == nil || d.Decode(dst) != nil || *dst == "" || strings.TrimSpace(*dst) != *dst ||
				strings.ContainsAny(*dst, "*\x00\r\n\uFFFD") {
				return nil, fmt.Errorf("grant %d has an invalid, unknown or repeated field %q", n, name)
			}
			delete(fields, name)
		}
		if end, err := d.Token(); err != nil || end != json.Delim('}') || len(fields) != 0 ||
			!pageAlias.MatchString(g.Solution) || !pageAlias.MatchString(g.App) || !domain.IsRole(g.Role) || seen[g] {
			return nil, fmt.Errorf("grant %d must uniquely name organization, solution, app, team and role (user or admin)", n)
		}
		seen[g] = true
		grants = append(grants, g)
	}
	if end, err := d.Token(); err != nil || end != json.Delim(']') {
		return nil, fmt.Errorf("incomplete grant array")
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, fmt.Errorf("unexpected data after grants")
	}
	return grants, nil
}

// Only the trusted local provider's gRPC response can attest that this
// session lists live teams. Never accept a marker from the browser.
func (e *Edge) appSession(ctx context.Context, bearer string) (*sessionv1.Session, error) {
	ctx, cancel := context.WithTimeout(withBearer(ctx, bearer), hostCallTimeout)
	defer cancel()
	var headers metadata.MD
	s, err := e.Sessions.Current(ctx, &sessionv1.CurrentRequest{}, grpc.Header(&headers))
	if err != nil {
		return nil, err
	}
	if v := headers.Get("codefly-local-session-teams"); len(v) != 1 || v[0] != "live/v1" {
		return nil, status.Error(codes.Unavailable, "selected apps require a local session provider with live teams")
	}
	return s, nil
}

func (a *solutionApp) roles(s *sessionv1.Session) decide.AppRoles {
	if s.GetSessionId() == "" || len(s.GetRoleView()) > 0 {
		return decide.AppRoles{}
	}
	return decide.HeldAppRoles(domain.Person{
		ID: s.GetPersonId(), Organization: s.GetOrganizationId(), Teams: s.GetTeamIds(), Cast: s.GetCastTeamId(),
	}, a.Solution, a.Name, a.grants)
}
