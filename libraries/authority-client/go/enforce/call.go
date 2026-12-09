package enforce

import (
	"github.com/codefly-dev/core/workcontext"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// WorkContextKey is the metadata key (and HTTP header) a call carries its
// Work Context in.
const WorkContextKey = "x-codefly-work-context"

// CallToken is the one Work Context the call to method carries, or the refusal
// both profiles answer a call that carries none, or several: decided before
// the authority is asked, so the enforcer's own. speaker names the enforcer
// (HopSpeaker, InProcessSpeaker).
func CallToken(md metadata.MD, method, speaker string) (string, error) {
	tokens := md.Get(WorkContextKey)
	switch len(tokens) {
	case 0:
		return "", status.Errorf(codes.Unauthenticated, "the call to %s carries no Work Context; the %s lets through only a call the authority checked", method, speaker)
	case 1:
		return tokens[0], nil
	default:
		return "", status.Errorf(codes.InvalidArgument, "the call to %s carries %d Work Contexts; exactly one says who it is for", method, len(tokens))
	}
}

// AudienceOf reads the module a token is addressed to, unverified: all an
// enforcer needs before the authority checks it.
func AudienceOf(token string) (string, error) {
	decoded, err := workcontext.Decode(token)
	if err != nil {
		return "", err
	}
	return decoded.Context().GetAudience(), nil
}

// Addressed is the module the call's Work Context is addressed to, read by
// audienceOf (nil is AudienceOf), or the refusal both profiles answer a
// token that does not decode, or one addressed to a module the enforcer does
// not stand in front of (fronts reports those it does). A refusal for a
// module it does not front still names that module, for the enforcer's
// record.
func Addressed(token, method, speaker string, audienceOf func(string) (string, error), fronts func(module string) bool) (string, error) {
	if audienceOf == nil {
		audienceOf = AudienceOf
	}
	module, err := audienceOf(token)
	if err != nil {
		return "", status.Errorf(codes.Unauthenticated, "the call to %s carries a Work Context that does not decode: %v", method, err)
	}
	if !fronts(module) {
		return module, status.Errorf(codes.PermissionDenied, "the call to %s is addressed to %q, a module this %s does not stand in front of", method, module, speaker)
	}
	return module, nil
}
