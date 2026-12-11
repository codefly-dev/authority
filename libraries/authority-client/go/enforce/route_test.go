package enforce

import (
	"encoding/json"
	"os"
	"testing"
)

// The route grammar and its matcher here are a copy of the hop's
// (libraries/hop/go/routing), which writes ../../testdata/templates.json from
// its own verdicts: this copy, and the Python and TypeScript clients', replay
// the file and must reach the same verdict on every row.
func TestTheSharedTemplateVectorsAreThisMatchersVerdictsToo(t *testing.T) {
	data, err := os.ReadFile("../../testdata/templates.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Template string
		Valid    bool
		Paths    []struct {
			Path    string
			Matches bool
		}
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) < 100 {
		t.Fatalf("only %d template vectors", len(vectors))
	}
	for _, v := range vectors {
		if err := CheckTemplate(v.Template); (err == nil) != v.Valid {
			t.Errorf("CheckTemplate(%q) = %v, the shared verdict is valid=%v", v.Template, err, v.Valid)
		}
		if err := CheckRoute("GET " + v.Template); (err == nil) != v.Valid {
			t.Errorf("CheckRoute(GET %q) = %v, the shared verdict is valid=%v", v.Template, err, v.Valid)
		}
		for _, p := range v.Paths {
			if got := RouteMatches(v.Template, p.Path); got != p.Matches {
				t.Errorf("RouteMatches(%q, %q) = %v, the shared verdict is %v", v.Template, p.Path, got, p.Matches)
			}
		}
	}
}
