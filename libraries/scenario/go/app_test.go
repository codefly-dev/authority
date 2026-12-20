package scenario

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAppAction(t *testing.T) {
	const html = "<main>Items</main>"
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer fixture-session" {
			t.Errorf("expected a signed POST, got %s %s", r.Method, r.URL)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if r.URL.RequestURI() == "/ordinary" {
			if string(body) != "{}" || r.Header.Get("Origin") != "" {
				t.Error("ordinary Do request changed")
			}
			return
		}
		if r.Header.Get("Origin") != "http://"+r.Host || len(body) != 0 || r.ContentLength != 0 || r.Header.Get("Connect-Protocol-Version") != "" {
			t.Errorf("expected an empty same-origin form POST at %s", r.URL)
		}
		switch r.URL.RequestURI() {
		case "/apps/item.list":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, html)
		case "/apps/item.private":
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"refused"}`)
		case "/apps/item.save":
			http.NotFound(w, r)
		default:
			t.Errorf("unexpected destination %s", r.URL)
		}
	}))
	t.Cleanup(edge.Close)
	person := &Person{bearer: "fixture-session", c: &Composition{origin: edge.URL, client: newEdgeHTTPClient()}}
	if out := person.AppAction(t, "item.list"); out.Verdict != Allowed || out.Status != 200 || string(out.Body) != html {
		t.Fatalf("read: %+v", out)
	}
	if out := person.AppAction(t, "item.private"); out.Verdict != Denied || out.Reason != "refused" {
		t.Fatalf("denial: %+v", out)
	}
	if out := person.AppAction(t, "item.save"); out.Verdict != Unserved {
		t.Fatalf("unmapped: %+v", out)
	}
	person.Do(t, Call{Procedure: "POST /ordinary"})
}

func TestAppActionRejectsPathEscapesBeforeSeatingOrSigning(t *testing.T) {
	person := &Person{}
	for _, op := range []string{"", ".", "..", "../auth/session", "/item.list", "item/list", "item%2Flist", "%2e%2e", "item.list?binding=save", "item.list#more", `item\list`, "item.list\n"} {
		if _, err := person.appAction(t.Context(), op); err == nil {
			t.Errorf("accepted %q", op)
		}
	}
}
