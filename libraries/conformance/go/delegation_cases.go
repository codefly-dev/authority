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
}
