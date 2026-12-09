// Package checker makes the authority interface's generated client the
// Check an enforcer asks (enforce.Checker). It is apart from enforce so that
// enforce names no generated binding of the contract.
package checker

import (
	"context"
	"fmt"

	"github.com/codefly-dev/authority/libraries/authority-client/go/enforce"
	authorityv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/authority/v1"
	"github.com/codefly-dev/authority/libraries/authority-client/go/keyset"
	"github.com/codefly-dev/authority/libraries/authority-client/go/workcontext"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

// Client is the authority's Check, as the interface's generated client
// serves it (authorityv1.NewAuthorityServiceClient).
type Client interface {
	Check(ctx context.Context, in *authorityv1.CheckRequest, opts ...grpc.CallOption) (*authorityv1.CheckResponse, error)
}

// Of is client as an enforcer asks it.
func Of(client Client) enforce.Checker { return of{client} }

type of struct{ client Client }

func (o of) Check(ctx context.Context, token, audience, method string) (*enforce.Checked, error) {
	out, err := o.client.Check(ctx, &authorityv1.CheckRequest{Token: token, Audience: audience, Method: method})
	if err != nil {
		return nil, err
	}
	return Checked(out)
}

// Checked reads a CheckResponse as an enforcer keeps it: the verified Work
// Context in core's own type, which the contract's is the wire of.
func Checked(out *authorityv1.CheckResponse) (*enforce.Checked, error) {
	if out.GetContext() == nil {
		// No verified context is no answer: the enforcer refuses it
		// (enforce.Answers), and is never handed an empty one to mistake
		// for a context that names nobody.
		return &enforce.Checked{Refusal: out.GetRefusal(), FreshnessSeconds: out.GetFreshnessSeconds(), DecisionID: out.GetDecisionId()}, nil
	}
	wire, err := proto.Marshal(out.GetContext())
	if err != nil {
		return nil, fmt.Errorf("the authority's checked context does not encode: %w", err)
	}
	claims := &basev1.WorkContextV1{}
	if err := proto.Unmarshal(wire, claims); err != nil {
		return nil, fmt.Errorf("the authority's checked context does not read as a Work Context: %w", err)
	}
	return &enforce.Checked{Context: claims, AuthorizationRevision: out.GetAuthorizationRevision(), Refusal: out.GetRefusal(), FreshnessSeconds: out.GetFreshnessSeconds(), DecisionID: out.GetDecisionId()}, nil
}

// KeysClient is the authority's Keys, as the interface's generated client
// serves it.
type KeysClient interface {
	Keys(ctx context.Context, in *authorityv1.KeysRequest, opts ...grpc.CallOption) (*authorityv1.KeysResponse, error)
}

// Trust reads the authority's published Work Context keys through client,
// for enforce.Keys: what the in-process check authenticates every Work
// Context against.
func Trust(client KeysClient) enforce.TrustSource {
	return func(ctx context.Context) (workcontext.Trust, error) {
		published, err := client.Keys(ctx, &authorityv1.KeysRequest{})
		if err != nil {
			return workcontext.Trust{}, err
		}
		return keyset.TrustFromKeys(published)
	}
}
