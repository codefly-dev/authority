package hop_test

import (
	"context"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-client/go/enforce"
	hop "github.com/codefly-dev/authority/libraries/hop/go"
	"github.com/codefly-dev/authority/libraries/hop/go/hoptest"
	"github.com/codefly-dev/authority/libraries/hop/go/inprocess"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	core "github.com/codefly-dev/core/workcontext"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// admitting is an authority that admits what it is asked about, answering
// the context the token carries, or refuses with the error it was given.
type admitting struct{ refuse error }

func (a admitting) Check(_ context.Context, token, _, _ string) (*enforce.Checked, error) {
	if a.refuse != nil {
		return nil, a.refuse
	}
	decoded, err := core.Decode(token)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	return &enforce.Checked{Context: decoded.Context()}, nil
}

// A handler reads who the call is for with hop.FromContext under either
// profile: behind the hop the Verifier's identity, under the in-process
// check the one the authority's Check answered, by the same derivation.
func TestAHandlerReadsTheSameIdentityUnderTheInProcessProfile(t *testing.T) {
	authority := hoptest.New(t)
	token := authority.Issue(t, "documents", &basev1.WorkScopeV1{ResourceKind: "documents", Actions: []string{"read"}, ResourceIds: []string{"doc-1"}},
		&basev1.WorkScopeV1{ResourceKind: "folders", Actions: []string{"read"}})
	keys, err := hop.NewTokenVerifier(context.Background(), authority, "documents")
	if err != nil {
		t.Fatal(err)
	}
	check, err := enforce.New(admitting{}, inprocess.Authenticator(keys), "documents")
	if err != nil {
		t.Fatal(err)
	}
	// What the module's Verifier reads of the same token behind the hop.
	want, err := keys.VerifyToken(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(hop.WorkContextKey, token))
	_, err = check.UnaryServerInterceptor()(ctx, nil, &grpc.UnaryServerInfo{FullMethod: "/documents.v1.Service/Get"}, func(ctx context.Context, _ any) (any, error) {
		id, ok := hop.FromContext(ctx)
		if !ok || id.Owner != want.Owner || id.Tenant != want.Tenant || !id.Has("folders", "read") || id.Context != token || id.Expires != want.Expires {
			t.Fatalf("the handler read %+v, want the identity of the authenticated context %+v", id, want)
		}
		// The resource-exact answer a handler asks its claims, as behind the hop.
		if id.Claims == nil || !id.Claims.Allows("documents", "read", "doc-1") || id.Claims.Allows("documents", "read", "doc-2") {
			t.Fatal("the identity carries no claims, or claims that do not answer a resource-exact question")
		}
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := hop.FromContext(context.Background()); ok {
		t.Fatal("a context no interceptor admitted names an identity")
	}
}
