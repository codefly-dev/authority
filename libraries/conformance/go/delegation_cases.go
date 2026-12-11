package conformance

import (
	"context"
	"testing"
)

// delegationCases runs the delegation cases of the host suite, most
// important first: issuing from a delegation, then what bounds it.
func (c *client) delegationCases(t *testing.T, ctx context.Context, f Fixture) {
	c.delegationIssue(t, ctx, f)
	c.delegationChain(t, ctx, f)
	c.delegationRevoked(t, ctx, f)
	c.delegationCeiling(t, ctx, f)
	c.delegationGranting(t, ctx, f)
	c.delegationGrantor(t, ctx, f)
	c.delegationDelegate(t, ctx, f)
	c.delegationIsolation(t, ctx, f)
	c.delegationLifetime(t, ctx, f)
	c.delegationActing(t, ctx, f)
	c.delegationProvenance(t, ctx, f)
}
