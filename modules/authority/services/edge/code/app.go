package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"connectrpc.com/connect"
	authorityv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/authority/v1"
	installationv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/installation/v1"
	"github.com/codefly-dev/authority/libraries/authority-client/go/host"
	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Only the generated projection names calls. Resolve each against the same
// mounted Connect routes as a normal page before serving any requests.
type solutionApp struct {
	Solution string      `json:"solution"`
	Name     string      `json:"name"`
	Title    string      `json:"title"`
	Actions  []appAction `json:"actions"`
	grants   []decide.AppGrant
}

type appAction struct {
	Label     string   `json:"label"`
	Operation string   `json:"operation"`
	Call      *appCall `json:"call,omitempty"`
}

type appCall struct {
	Audience  string   `json:"audience"`
	Binding   string   `json:"binding"`
	Procedure string   `json:"procedure"`
	Input     string   `json:"input"`
	Scopes    []string `json:"scopes"`
	target    *url.URL
}

var appIdentifier = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)*$`)

func (a *solutionApp) validate(selected string, modules map[string]Module) error {
	if a == nil {
		if selected != "" {
			return fmt.Errorf("%q has no app in edge-routes", selected)
		}
		return nil
	}
	if !pageAlias.MatchString(a.Solution) || !pageAlias.MatchString(a.Name) || selected != a.Solution+"/"+a.Name || strings.TrimSpace(a.Title) == "" {
		return fmt.Errorf("%q does not match a valid app in edge-routes", selected)
	}
	routes := &Edge{Modules: modules}
	seen := map[string]bool{}
	callable := false
	for _, action := range a.Actions {
		op, call := action.Operation, action.Call
		if !appIdentifier.MatchString(op) || seen[op] || strings.TrimSpace(action.Label) == "" {
			return fmt.Errorf("invalid or duplicate action %q", op)
		}
		seen[op] = true
		if call == nil {
			continue
		}
		module, target, ok := routes.route(call.Procedure)
		if !ok || module.Name != call.Audience || target != module.Connect || !pageAlias.MatchString(call.Audience) ||
			!pageAlias.MatchString(call.Binding) || !pageProcedure.MatchString(call.Procedure) ||
			strings.HasPrefix(call.Procedure, "/host.") || strings.HasPrefix(call.Procedure, "/saas.") {
			return fmt.Errorf("%s must name a binding and a mounted Connect procedure of %q", op, call.Audience)
		}
		_, method, _ := strings.Cut(call.Procedure[1:], "/")
		if !(strings.HasPrefix(method, "List") || strings.HasPrefix(method, "Get")) ||
			(call.Input != "organization" && call.Input != "empty") || len(call.Scopes) == 0 {
			return fmt.Errorf("%s requires a scoped List or Get with organization or empty input", op)
		}
		kinds := map[string]bool{}
		for _, scope := range call.Scopes {
			kind, verb, _ := strings.Cut(scope, ":")
			if !appIdentifier.MatchString(kind) || kinds[kind] || (verb != "read" && verb != "list") {
				return fmt.Errorf("%s requires one explicit read or list per kind, got %q", op, scope)
			}
			kinds[kind] = true
		}
		call.target = target
		callable = true
	}
	if !callable {
		return fmt.Errorf("%q has no callable action", selected)
	}
	return nil
}

var appPage = template.Must(template.New("app").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.App.Title}}</title></head><body>
<header>{{.Person}} <form method="post" action="/auth/sign-out"><button>Sign out</button></form></header>
<main><h1>{{.App.Title}}</h1>
{{if .Roles.Admin}}<p>App administrator</p>{{end}}
{{if .Roles.User}}{{range .App.Actions}}{{if .Call}}<form method="post" action="/apps/{{.Operation}}"><button>{{.Label}}</button></form>
{{else}}<button disabled>{{.Label}} (unavailable)</button>{{end}}{{end}}
{{else}}<p>Using this app requires a separate user grant.</p>{{end}}
{{if .Result}}<h2>{{.Label}}</h2><pre>{{.Result}}</pre>{{end}}</main></body></html>`))

func (e *Edge) serveApp(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	forbidFraming(w)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	if r.URL.EscapedPath() != r.URL.Path || r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.NotFound(w, r)
		return
	}
	var action appAction
	if r.URL.Path == "/" {
		if r.Method != http.MethodGet {
			refuse(w, http.StatusMethodNotAllowed, "open the app with GET")
			return
		}
	} else {
		for _, candidate := range e.app.Actions {
			if r.URL.Path == "/apps/"+candidate.Operation {
				action = candidate
				break
			}
		}
		if action.Call == nil {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			refuse(w, http.StatusMethodNotAllowed, "use POST for an app action")
			return
		}
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		if len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != scheme+"://"+r.Host {
			refuse(w, http.StatusForbidden, "an action must come from this origin")
			return
		}
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			refuse(w, http.StatusBadRequest, "app actions take no arguments")
			return
		}
	}
	bearer, _ := bearerOf(r)
	if bearer == "" && action.Call == nil {
		http.Redirect(w, r, "/auth/sign-in?return=/", http.StatusSeeOther)
		return
	}
	if bearer == "" {
		refuse(w, http.StatusUnauthorized, "sign in first")
		return
	}
	sess, err := e.appSession(r.Context(), bearer)
	if status.Code(err) == codes.Unauthenticated {
		e.evict(bearer)
		if action.Call == nil {
			http.Redirect(w, r, "/auth/sign-in?return=/", http.StatusSeeOther)
			return
		}
		refuse(w, http.StatusUnauthorized, "sign in again at /auth/sign-in")
		return
	}
	if err != nil || sess.GetOrganizationId() == "" {
		refuse(w, http.StatusServiceUnavailable, "could not verify the session")
		return
	}
	roles := e.app.roles(sess)
	if !roles.User && (!roles.Admin || action.Call != nil) {
		refuse(w, http.StatusForbidden, "no team grant for this app action")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), hostCallTimeout)
	defer cancel()
	inst, err := e.appInstallation(ctx, bearer, sess.GetOrganizationId())
	if err != nil {
		appRefusal(w, err)
		return
	}
	var result string
	if call := action.Call; call != nil {
		token, err := e.appToken(ctx, bearer, inst, call)
		// The installation role may still be held through another team or a
		// direct grant. Recheck membership after issuance, before dispatch.
		if err == nil {
			current, currentErr := e.appSession(ctx, bearer)
			if currentErr != nil {
				err = currentErr
			} else if current.GetSessionId() != sess.GetSessionId() || current.GetPersonId() != sess.GetPersonId() ||
				current.GetOrganizationId() != sess.GetOrganizationId() || !e.app.roles(current).User {
				err = status.Error(codes.PermissionDenied, "app access changed")
			}
		}
		if err == nil {
			result, err = call.read(ctx, token, sess.GetOrganizationId())
		}
		if err != nil {
			appRefusal(w, err)
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = appPage.Execute(w, struct {
		App                   *solutionApp
		Roles                 decide.AppRoles
		Person, Label, Result string
	}{e.app, roles, sess.GetPersonDisplayName(), action.Label, result})
}

func appRefusal(w http.ResponseWriter, err error) {
	// Never relay a private host or module error.
	switch status.Code(err) {
	case codes.PermissionDenied:
		refuse(w, http.StatusForbidden, "the app action was refused")
	case codes.Unauthenticated:
		refuse(w, http.StatusUnauthorized, "sign in again at /auth/sign-in")
	default:
		refuse(w, http.StatusBadGateway, "the app action could not be completed")
	}
}

func (e *Edge) appInstallation(ctx context.Context, bearer, org string) (*installationv1.Installation, error) {
	ctx = withBearer(ctx, bearer)
	if e.Installer == nil {
		return nil, fmt.Errorf("no installation service")
	}
	held, err := e.Installer.ListHeld(ctx, &installationv1.ListHeldRequest{OrganizationId: org})
	if err != nil {
		return nil, err
	}
	var inst *installationv1.Installation
	for _, h := range held.GetInstallations() {
		i := h.GetInstallation()
		if i.GetOrganizationId() == org && i.GetTarget() == e.app.Solution && i.GetStatus() == installationv1.Installation_STATUS_ACTIVE && len(h.GetRoles()) > 0 {
			if inst != nil {
				return nil, fmt.Errorf("ambiguous solution installation")
			}
			inst = i
		}
	}
	if inst == nil {
		return nil, status.Error(codes.PermissionDenied, "no held solution installation")
	}
	if inst.GetPrincipalId() == "" || inst.GetId() == "" {
		return nil, fmt.Errorf("no held solution installation principal")
	}
	return inst, nil
}

// A solution's owned scopes select its installation principal. The issuer
// removes that selector on shared kinds. Each action asks anew.
func (e *Edge) appToken(ctx context.Context, bearer string, inst *installationv1.Installation, call *appCall) (string, error) {
	ctx = withBearer(ctx, bearer)
	org := inst.GetOrganizationId()
	credential, err := e.credential()
	if err != nil || credential == "" {
		return "", fmt.Errorf("no edge credential")
	}
	req := &authorityv1.IssueRequest{
		As:         &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}},
		Actor:      &authorityv1.WorkloadCredential{Credential: credential},
		PageTarget: e.app.Solution, Audience: call.Audience, OrganizationId: org,
		OperationBindingId: call.Binding, Operation: "invoke",
	}
	for _, scope := range call.Scopes {
		kind, verb, _ := strings.Cut(scope, ":")
		req.Scopes = append(req.Scopes, &authorityv1.WorkScopeV1{ResourceKind: kind, Actions: []string{verb}, ResourceOwnerId: inst.GetPrincipalId()})
	}
	issued, err := e.Authority.Issue(ctx, req)
	if err != nil {
		return "", err
	}
	wc := issued.GetContext()
	if issued.GetToken() == "" || wc.GetAudience() != call.Audience || wc.GetSeal().GetInstallationId() != inst.GetId() ||
		wc.GetOperationBinding().GetBindingId() != org+"/"+e.app.Solution+"/"+call.Binding {
		return "", fmt.Errorf("no matching bound Work Context")
	}
	return issued.GetToken(), nil
}

const appResultLimit = 64 << 10

// Procedures come from the mounted routes. Keep their JSON opaque so the
// edge needs no module-specific message types or numeric conversions.
type appJSON struct{}

func (appJSON) Name() string                       { return "json" }
func (appJSON) Marshal(v any) ([]byte, error)      { return json.Marshal(v) }
func (appJSON) Unmarshal(data []byte, v any) error { return json.Unmarshal(data, v) }

// A Work Context is for one destination. Never follow a redirect or consult
// an environment proxy. Bound the wire body even when Connect drains it.
type appTransport struct{}

func (appTransport) Do(req *http.Request) (*http.Response, error) {
	res, err := host.HTTPTransport().RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if refusedByModule(res) {
		res.Body.Close()
		return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("module refused the app action"))
	}
	res.Body = struct {
		io.Reader
		io.Closer
	}{io.LimitReader(res.Body, appResultLimit+1), res.Body}
	return res, nil
}

func (call *appCall) read(ctx context.Context, token, org string) (string, error) {
	input := map[string]string{}
	if call.Input == "organization" {
		input["organizationId"] = org
	}
	client := connect.NewClient[map[string]string, json.RawMessage](appTransport{},
		call.target.JoinPath(call.Procedure).String(), connect.WithCodec(appJSON{}), connect.WithReadMaxBytes(appResultLimit))
	req := connect.NewRequest(&input)
	setHopHeaders(req.Header(), token, uuid.NewString())
	res, err := client.CallUnary(ctx, req)
	if connect.CodeOf(err) == connect.CodePermissionDenied || connect.CodeOf(err) == connect.CodeUnauthenticated {
		return "", status.Error(codes.PermissionDenied, "module refused the app action")
	}
	if err != nil {
		return "", fmt.Errorf("unexpected module response")
	}
	data := *res.Msg
	if !safeAppResult(data, token) {
		return "", fmt.Errorf("unsafe or oversized JSON")
	}
	return string(data), nil
}

// Scan string values and object keys before rendering the original JSON.
// An upstream can echo the credential using JSON escapes or duplicate keys.
func safeAppResult(data []byte, token string) bool {
	if token == "" || !json.Valid(data) || bytes.Contains(data, []byte(token)) {
		return false
	}
	if !bytes.ContainsRune(data, '\\') {
		return true
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	for {
		value, err := decoder.Token()
		if err != nil {
			return err == io.EOF
		}
		if s, ok := value.(string); ok && strings.Contains(s, token) {
			return false
		}
	}
}
