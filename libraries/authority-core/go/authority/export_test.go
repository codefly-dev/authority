package authority

import "context"

// IssueSyntheticRootForTest signs a root for a synthetic identity under the
// session given, past IssueForSynthetic's own checks: what a test needs to
// present a capability no mint of this authority's makes.
func (s *Service) IssueSyntheticRootForTest(ctx context.Context, id, organization, session string, r IssueRequest) (Issued, error) {
	return s.issueForPerson(ctx, Person{ID: id, Organization: organization, SessionID: session, synthetic: true}, r)
}
