package hop

import (
	"context"

	"github.com/codefly-dev/authority/libraries/authority-client/go/enforce"
)

// inProcessIdentity is who a call under the in-process enforcement profile
// is for: the Work Context the in-process check authenticated against the
// authority's published keys, once the authority's Check admitted the call
// (enforce.Claims), read with the one derivation the hop stamps and the
// Verifier authenticates by (IdentityOf), so a handler reads the same
// identity under either profile, Claims included.
//
// It does not carry Admitted: that is what admitted the call on its method,
// read from the hop's signed admission, and no hop stood in front of this
// call. A handler that reads Admitted behind the hop asks the authority's
// answer instead under this profile (enforce.FromContext).
func inProcessIdentity(ctx context.Context) (Identity, bool) {
	claims, ok := enforce.Claims(ctx)
	if !ok {
		return Identity{}, false
	}
	id := IdentityOf(claims.Context())
	id.Context, _ = enforce.Token(ctx)
	id.Claims = claims
	return id, true
}
