package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	authorityv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/authority/v1"
	installationv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/installation/v1"
	"github.com/codefly-dev/sdk-go/receipts"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const appRoutes = `{"schema":"codefly.dev/edge-routes/v1","modules":[
{"audience":"inventory","procedures":["/example.v1.Inventory/ListItems","/example.v1.Inventory/Save"]}],
"appAccess":"team-grants/v1","app":{"solution":"desk","name":"viewer","title":"<Viewer>","actions":[
{"label":"Items","operation":"item.list","call":{"audience":"inventory","binding":"items","procedure":"/example.v1.Inventory/ListItems","input":"organization","scopes":["inventory.item:read"]}},
{"label":"Save","operation":"item.save"}]}}`

func appConfig(t *testing.T, upstream, selected string) func(string) string {
	return composition(map[string]string{"MODULES": "inventory", "INVENTORY_CONNECT": mustURL(t, upstream).Host, "SOLUTION_APP": selected,
		"SOLUTION_APP_GRANTS": `[{"organization":"acme","solution":"desk","app":"viewer","team":"records-user","role":"user"}]`})
}

type appIssuer struct {
	*standIn
	t    *testing.T
	asks atomic.Int32
}

func (s *appIssuer) Issue(ctx context.Context, req *authorityv1.IssueRequest, opts ...grpc.CallOption) (*authorityv1.IssueResponse, error) {
	switch s.asks.Add(1) {
	case 3:
		return nil, status.Error(codes.Unavailable, "private outage")
	case 2:
		return nil, status.Error(codes.PermissionDenied, "private refusal")
	}
	if req.GetPageTarget() != "desk" || req.GetAudience() != "inventory" || req.GetOperationBindingId() != "items" || req.GetOperation() != "invoke" ||
		req.GetOrganizationId() != "acme" || len(req.Scopes) != 1 || req.Scopes[0].GetResourceKind() != "inventory.item" ||
		!slices.Equal(req.Scopes[0].GetActions(), []string{"read"}) || req.Scopes[0].GetResourceOwnerId() != "desk-owner" || len(req.Scopes[0].GetResourceIds()) != 0 {
		s.t.Errorf("unexpected app ask: %v", req)
	}
	out, err := s.standIn.Issue(ctx, req, opts...)
	if err == nil {
		out.Context.Audience = "inventory"
		out.Context.OperationBinding = &authorityv1.WorkOperationBindingV1{BindingId: "acme/desk/items"}
	}
	return out, err
}

func TestAppDispatch(t *testing.T) {
	var hits atomic.Int32
	module := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.URL.RequestURI() != "/example.v1.Inventory/ListItems" || string(body) != `{"organizationId":"acme"}` ||
			r.Header.Get("Connect-Protocol-Version") != "1" || r.Header.Get("Content-Type") != "application/json" ||
			r.Header.Get(WorkContextKey) != "wc-inventory" || r.Header.Get(receipts.EffectIDHeaderName) == "" {
			t.Errorf("upstream %s %s %s %v", r.Method, r.URL, body, r.Header)
		}
		for _, key := range []string{"Authorization", "Cookie", "Origin", "X-Binding", "X-Codefly-Owner", "Idempotency-Key"} {
			if r.Header.Get(key) != "" {
				t.Errorf("forwarded %s", key)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "session=bad")
		_, _ = io.WriteString(w, `{"items":["<script>alert(1)</script>"]}`)
	}))
	defer module.Close()
	modules, app, err := mount(appConfig(t, module.URL, "desk/viewer"), appRoutes)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &appIssuer{standIn: &standIn{}, t: t}
	inst := &installationv1.Installation{Id: recordsInstallation, OrganizationId: "acme", Target: "desk", PrincipalId: "desk-owner", Status: installationv1.Installation_STATUS_ACTIVE}
	e := &Edge{Modules: modules, app: app, Frontend: mustURL(t, module.URL), Sessions: issuer, Authority: issuer, Credential: func() (string, error) { return "edge-credential", nil },
		Installer: holdings{held: []*installationv1.HeldInstallation{{Installation: inst, Roles: []string{"user"}}}}}
	f := fixture{edge: httptest.NewServer(e)}
	defer f.edge.Close()
	if res, _ := f.send(t, "GET", "/", nil, ""); res.StatusCode != 303 || !strings.HasPrefix(res.Header.Get("Location"), "/auth/sign-in") {
		t.Fatal("expected sign-in")
	}
	cookie := f.signIn(t)
	header := http.Header{"Cookie": {cookie.String()}, "Origin": {f.edge.URL}, "Authorization": {"Bearer fake"}, "X-Binding": {"save"}, "X-Codefly-Owner": {"fake"}, "Idempotency-Key": {"fake"}}
	res, html := f.send(t, "GET", "/", header, "")
	if res.StatusCode != 200 || !strings.Contains(html, "&lt;Viewer&gt;") || !strings.Contains(html, `action="/apps/item.list"`) || !strings.Contains(html, "Save (unavailable)") || strings.Contains(html, "inventory") {
		t.Fatalf("app %d: %s", res.StatusCode, html)
	}
	if res, _ := f.send(t, "GET", "/auth/session", header, ""); res.StatusCode != 200 {
		t.Fatalf("session %d", res.StatusCode)
	}
	const path = "/apps/item.list"
	for _, bad := range []string{
		"/apps/item.save", "/apps/other", path + "/more", path + "?binding=save", "/apps/item%2elist",
		"/api/solutions/desk/proxy/_browser/example.v1.Inventory/ListItems", "/example.v1.Inventory/ListItems",
		"/v1/inventory/items", "/auth/setup", "/auth/act-as", "/host.session.v1.SessionService/Current", "/other",
	} {
		if res, _ := f.send(t, "POST", bad, header, ""); res.StatusCode != 404 {
			t.Errorf("%s returned %d", bad, res.StatusCode)
		}
	}
	other := header.Clone()
	other.Set("Origin", strings.Replace(f.edge.URL, "http:", "https:", 1))
	for _, v := range []struct {
		method string
		header http.Header
		body   string
		code   int
	}{
		{"GET", header, "", 405},
		{"POST", other, "", 403},
		{"POST", http.Header{"Origin": {f.edge.URL}}, "", 401},
		{"POST", header, `{"organizationId":"bad"}`, 400},
	} {
		if res, _ := f.send(t, v.method, path, v.header, v.body); res.StatusCode != v.code {
			t.Errorf("got %d want %d", res.StatusCode, v.code)
		}
	}
	if hits.Load() != 0 || issuer.asks.Load() != 0 {
		t.Fatal("denied request reached issuer or upstream")
	}
	res, html = f.send(t, "POST", path, header, "")
	if res.StatusCode != 200 || !strings.Contains(html, "&lt;script&gt;") || strings.Contains(html, "<script>") || strings.Contains(html, "wc-inventory") || res.Header.Get("Set-Cookie") != "" || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("result %d: %s", res.StatusCode, html)
	}
	if res, body := f.send(t, "POST", path, header, ""); res.StatusCode != 403 || strings.Contains(body, "private refusal") {
		t.Fatalf("second ask %d: %s", res.StatusCode, body)
	}
	if res, body := f.send(t, "POST", path, header, ""); res.StatusCode != 502 || strings.Contains(body, "private outage") {
		t.Fatalf("outage %d: %s", res.StatusCode, body)
	}
	if res, _ := f.send(t, "POST", "/auth/sign-out", header, ""); res.StatusCode != 204 {
		t.Fatal("sign-out failed")
	}
	if res, _ := f.send(t, "POST", path, header, ""); res.StatusCode != 401 {
		t.Fatal("ended session was usable")
	}
	if hits.Load() != 1 || issuer.asks.Load() != 3 {
		t.Fatalf("upstream %d asks %d", hits.Load(), issuer.asks.Load())
	}
}

func TestAppRequiresMatchingReadProjection(t *testing.T) {
	module := newUpstream(t)
	const selected = "desk/viewer"
	config := appConfig(t, module.URL, selected)
	for _, wrong := range []string{"", "desk/other", "other/viewer"} {
		if _, _, err := mount(appConfig(t, module.URL, wrong), appRoutes); err == nil {
			t.Errorf("accepted projection for selection %q", wrong)
		}
	}
	replace := func(from, to string) string { return strings.Replace(appRoutes, from, to, 1) }
	for name, raw := range map[string]string{
		"old CLI":        replace(`"appAccess":"team-grants/v1",`, ""),
		"unknown policy": replace("team-grants/v1", "other/v1"),
		"missing":        strings.Split(appRoutes, "],\n")[0] + "]}",
		"no call":        strings.Split(appRoutes, `"actions":`)[0] + `"actions":[{"label":"Save","operation":"item.save"}]}}`,
		"duplicate":      replace("item.save", "item.list"),
		"repeated app":   replace(`"app":`, `"app":{},"app":`),
		"repeated field": replace(`"binding":`, `"binding":"other","binding":`),
		"case alias":     replace(`"operation":`, `"Operation":`),
		"path":           replace("item.list", "item/list"),
		"audience":       replace(`"call":{"audience":"inventory"`, `"call":{"audience":"other"`),
		"unmounted":      replace("ListItems", "ListOther"),
		"write method":   replace(`"procedure":"/example.v1.Inventory/ListItems"`, `"procedure":"/example.v1.Inventory/Save"`),
		"binding":        replace(`"binding":"items"`, `"binding":""`),
		"input":          replace("organization", "form"),
		"scope":          replace(`["inventory.item:read"]`, `[]`),
		"write":          replace(":read", ":write"),
		"wildcard":       replace("inventory.item:read", "*:read"),
		"duplicate kind": replace("inventory.item:read", `inventory.item:read","inventory.item:list`),
		"owner":          replace(`"scopes":`, `"owner":"any","scopes":`),
	} {
		if _, _, err := mount(config, raw); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestAppRequiresOneHeldSolutionOwner(t *testing.T) {
	valid := &installationv1.HeldInstallation{Roles: []string{"user"}, Installation: &installationv1.Installation{
		Id: recordsInstallation, Target: "desk", OrganizationId: "acme", PrincipalId: "desk-owner", Status: installationv1.Installation_STATUS_ACTIVE,
	}}
	e := &Edge{app: &solutionApp{Solution: "desk"}, Credential: func() (string, error) { t.Fatal("attempted issue without a unique owner"); return "", nil }}
	for name, held := range map[string][]*installationv1.HeldInstallation{
		"absent":            nil,
		"ambiguous":         {valid, valid},
		"no role":           {{Installation: valid.Installation}},
		"missing principal": {{Roles: valid.Roles, Installation: &installationv1.Installation{Id: recordsInstallation, Target: "desk", OrganizationId: "acme", Status: installationv1.Installation_STATUS_ACTIVE}}},
		"other org":         {{Roles: valid.Roles, Installation: &installationv1.Installation{Id: recordsInstallation, Target: "desk", OrganizationId: "other", PrincipalId: "another-owner", Status: installationv1.Installation_STATUS_ACTIVE}}},
	} {
		e.Installer = holdings{held: held}
		if _, err := e.appInstallation(t.Context(), "remi-session", "acme"); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestAppEmptyInputAndBoundedResult(t *testing.T) {
	for _, test := range []struct {
		name, media, body string
		code              int
		ok                bool
	}{
		{"object", "application/json; charset=utf-8", `{"value":1}`, 200, true},
		{"precise", "application/json", `{"values":[9007199254740993,null]}`, 200, true},
		{"limit", "application/json", `"` + strings.Repeat("x", appResultLimit-2) + `"`, 200, true},
		{"empty", "application/json", "", 200, false},
		{"invalid", "application/json", "bad", 200, false},
		{"echoed credential", "application/json", `{"header":"wc-inventory"}`, 200, false},
		{"escaped credential", "application/json", `{"data":["prefix wc\u002dinventory"]}`, 200, false},
		{"escaped key", "application/json", `{"wc-\u0069nventory":true}`, 200, false},
		{"html", "text/html", "{}", 200, false},
		{"oversized", "application/json", `"` + strings.Repeat("x", appResultLimit) + `"`, 200, false},
		{"denied", "application/json", `{"error":"private"}`, 403, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			module := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if string(body) != "{}" {
					t.Errorf("empty input = %s", body)
				}
				w.Header().Set("Content-Type", test.media)
				w.WriteHeader(test.code)
				_, _ = io.WriteString(w, test.body)
			}))
			defer module.Close()
			routes := strings.NewReplacer("organization", "empty", "ListItems", "GetItems", ":read", ":list").Replace(appRoutes)
			_, app, err := mount(appConfig(t, module.URL, "desk/viewer"), routes)
			if err != nil {
				t.Fatal(err)
			}
			result, err := app.Actions[0].Call.read(t.Context(), "wc-inventory", "acme")
			if test.code == http.StatusForbidden && status.Code(err) != codes.PermissionDenied {
				t.Errorf("module refusal: %v", err)
			}
			if test.ok && (err != nil || result != test.body) || !test.ok && (err == nil || result != "") {
				t.Errorf("got %d bytes, err %v", len(result), err)
			}
		})
	}
}

func TestAppReadIsOneHop(t *testing.T) {
	var hits atomic.Int32
	module := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/example.v1.Inventory/ListItems" {
			t.Error("followed a module redirect")
		}
		w.Header().Set("Location", "/other")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer module.Close()
	_, app, err := mount(appConfig(t, module.URL, "desk/viewer"), appRoutes)
	if err != nil {
		t.Fatal(err)
	}
	call := app.Actions[0].Call
	if result, err := call.read(t.Context(), "wc-inventory", "acme"); err == nil || result != "" || hits.Load() != 1 {
		t.Fatalf("redirect gave %q, %v after %d calls", result, err, hits.Load())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := call.read(ctx, "wc-inventory", "acme"); err == nil || hits.Load() != 1 {
		t.Fatal("cancelled app call reached the module")
	}
}
