package scenario

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPageClientUsesThePersonsPublishedRoute(t *testing.T) {
	const page = "/fixture/installations/current"
	var calls int
	var route = page
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-session" {
			t.Error("missing fixture session")
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/auth/session":
			_ = json.NewEncoder(w).Encode(map[string]any{"installations": []map[string]string{{"target": "example", "moduleApiBase": route}}})
		case page + "/example.v1.Read/Get":
			calls++
			w.WriteHeader(204)
		case page + "/example.v1.Read/Redirect":
			http.Redirect(w, r, "/elsewhere", 302)
		default:
			t.Errorf("unexpected destination %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(edge.Close)
	actor := &Person{bearer: "fixture-session", c: &Composition{origin: edge.URL, client: newEdgeHTTPClient()}}
	client, err := actor.Page(t.Context(), "example")
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"Get", "Redirect"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, client.BaseURL()+"/example.v1.Read/"+method, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		want := 204
		if method == "Redirect" {
			want = 302
		}
		if res.StatusCode != want || req.Header.Get("Authorization") != "" {
			t.Fatal("unexpected response or modified caller credential")
		}
	}
	if calls != 1 {
		t.Fatalf("edge observed %d reads", calls)
	}
	for _, destination := range []string{edge.URL + "/auth/session", client.BaseURL() + "/../../auth/session", client.BaseURL() + "/bad.Service/Get%2fOther"} {
		req, err := http.NewRequest(http.MethodPost, destination, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = client.Do(req); err == nil {
			t.Fatal("unscoped destination was admitted")
		}
	}
	for _, route = range []string{"", "/", "//other.example/route", "/valid/../auth", "/auth?next=1"} {
		if _, err = actor.Page(t.Context(), "example"); err == nil {
			t.Fatal("invalid published page route was admitted")
		}
	}
	if _, err = actor.Page(t.Context(), "absent"); err == nil {
		t.Fatal("absent installation was admitted")
	}
}
