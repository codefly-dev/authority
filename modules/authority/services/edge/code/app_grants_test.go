package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	installationv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/installation/v1"
	sessionv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/session/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

func TestAppGrantInput(t *testing.T) {
	const row = `{"organization":"acme","solution":"desk","app":"viewer","team":"staff","role":"user"}`
	for _, raw := range []string{
		"", "null", "{}", "[" + row, "[" + row + "] []", "[" + row + "," + row + "]",
		strings.Replace("["+row+"]", "staff", "*", 1),
		strings.Replace("["+row+"]", "user", "installer", 1),
		strings.Replace("["+row+"]", "viewer", "a/b", 1),
		strings.Replace("["+row+"]", "acme", "", 1),
		strings.Replace("["+row+"]", `"team":"staff",`, "", 1),
		strings.Replace("["+row+"]", `"team":`, `"person":`, 1),
		strings.Replace("["+row+"]", `"role":`, `"role":"admin","role":`, 1),
		strings.Replace("["+row+"]", `"role":`, `"Role":"admin","role":`, 1),
	} {
		if _, err := appGrants(raw); err == nil {
			t.Errorf("accepted grants %q", raw)
		}
	}
	if grants, err := appGrants("[]"); err != nil || len(grants) > 0 {
		t.Fatalf("a deny-all policy must be valid: %v %v", grants, err)
	}
}

// A pre-upgrade local host returns sign-in teams without a freshness guarantee.
func (s *appIssuer) Current(ctx context.Context, in *sessionv1.CurrentRequest, opts ...grpc.CallOption) (*sessionv1.Session, error) {
	for _, opt := range opts {
		if h, ok := opt.(grpc.HeaderCallOption); ok {
			*h.HeaderAddr = metadata.Pairs("codefly-local-session-teams", "live/v1")
		}
	}
	return s.standIn.Current(ctx, in, opts...)
}

// A membership change between the initial session check and the issue can
// leave full installation authority intact. It must still stop dispatch.
type leavingSession struct {
	*appIssuer
	calls atomic.Int32
}

func (s *leavingSession) Current(ctx context.Context, in *sessionv1.CurrentRequest, opts ...grpc.CallOption) (*sessionv1.Session, error) {
	session, err := s.appIssuer.Current(ctx, in, opts...)
	if err == nil && s.calls.Add(1) > 1 {
		session.TeamIds = nil
	}
	return session, err
}

func TestAppTeamGate(t *testing.T) {
	var hits atomic.Int32
	module := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer module.Close()
	const appAdmin = `[{"organization":"acme","solution":"desk","app":"viewer","team":"records-user","role":"admin"},
		{"organization":"acme","solution":"desk","app":"other","team":"records-user","role":"user"}]`
	const appUser = `[{"organization":"acme","solution":"desk","app":"viewer","team":"records-user","role":"user"}]`
	base := appConfig(t, module.URL, "desk/viewer")
	conf := func(raw string) func(string) string {
		return func(key string) string {
			if key == "SOLUTION_APP_GRANTS" {
				return raw
			}
			return base(key)
		}
	}
	if _, _, err := mount(conf(""), appRoutes); err == nil {
		t.Fatal("selected app started without an explicit grant policy")
	}
	for _, test := range []struct {
		name, raw string
		shell     int
		asks      int32
	}{
		{"no team access", "[]", 403, 0},
		{"old session service", appUser, 503, 0},
		{"app admin with sibling user", appAdmin, 200, 0},
		{"lost team during issue", appUser, 0, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			modules, app, err := mount(conf(test.raw), appRoutes)
			if err != nil {
				t.Fatal(err)
			}
			issuer := &appIssuer{standIn: &standIn{}, t: t}
			inst := &installationv1.Installation{Id: recordsInstallation, OrganizationId: "acme", Target: "desk", PrincipalId: "desk-owner", Status: installationv1.Installation_STATUS_ACTIVE}
			e := &Edge{Modules: modules, app: app, Sessions: issuer, Authority: issuer, Credential: func() (string, error) { return "edge-credential", nil },
				Installer: holdings{held: []*installationv1.HeldInstallation{{Installation: inst, Roles: []string{"admin", "user"}}}}}
			if test.asks == 1 {
				e.Sessions = &leavingSession{appIssuer: issuer}
			} else if test.shell == 503 {
				e.Sessions = issuer.standIn
			}
			f := fixture{edge: httptest.NewServer(e)}
			defer f.edge.Close()
			header := http.Header{"Origin": {f.edge.URL}, "X-Team": {"records-user"}, "X-App-Role": {"user"}}
			header.Set("Cookie", (&http.Cookie{Name: SessionKey, Value: "remi-session"}).String())
			if test.shell != 0 {
				res, body := f.send(t, "GET", "/", header, "")
				if res.StatusCode != test.shell || strings.Contains(body, "/apps/item.list") ||
					(test.shell == 200 && !strings.Contains(body, "App administrator")) {
					t.Fatalf("unexpected shell %d %s", res.StatusCode, body)
				}
			}
			want := 403
			if test.shell == 503 {
				want = 503
			}
			if res, _ := f.send(t, "POST", "/apps/item.list", header, ""); res.StatusCode != want || issuer.asks.Load() != test.asks || hits.Load() != 0 {
				t.Fatalf("HTTP %d, %d issues, %d module calls", res.StatusCode, issuer.asks.Load(), hits.Load())
			}
		})
	}
}
