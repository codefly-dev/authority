package scenario

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"testing"
)

var appOperation = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)*$`)

// AppAction submits one empty form to the app selected by the edge. A
// successful Outcome.Body contains the rendered HTML, including the result.
func (p *Person) AppAction(t testing.TB, operation string) Outcome {
	t.Helper()
	out, err := p.appAction(t.Context(), operation)
	if err != nil {
		t.Fatalf("scenario: %s calling app action %q: %v", p.ID, operation, err)
	}
	return out
}

func (p *Person) appAction(ctx context.Context, operation string) (Outcome, error) {
	if !appOperation.MatchString(operation) {
		return Outcome{}, fmt.Errorf("invalid app operation %q", operation)
	}
	res, err := p.emptyEdgeRequest(ctx, http.MethodPost, "/apps/"+operation)
	if err != nil {
		return Outcome{}, err
	}
	return Call{}.answered(res)
}
