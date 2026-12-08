package registry_test

import (
	"os"
	"testing"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
)

// storeEnvironment names the Postgres the local authority's own store tests
// run on: an owner login that may create databases.
const storeEnvironment = "AUTHORITY_STORE_TEST_DATABASE_URL"

// claimsProduction is whether this run can hold the local authority to the
// production profile: only with a Postgres to keep its records and its
// replay store in, as host-profile DURABILITY=store does.
func claimsProduction() bool { return os.Getenv(storeEnvironment) != "" }

// The local authority claims the profiles it passes: the authority and session
// interfaces, installations and composition, and access. It claims production
// only when this run has a Postgres to put its durable state in, because that
// is the only local authority that passes it: the default one keeps its state
// in memory and loses it at a restart. Even then the claim is of the
// profile's cases and no more: it still signs fixture people in, which no
// case of the profile holds yet (docs/production-profile.md). A whole run of
// this package fails when an entry point or a case of a claimed profile never
// ran.
func TestMain(m *testing.M) {
	profiles := []conformance.Profile{conformance.Core, conformance.Installations, conformance.Access, conformance.Audit, conformance.Notifications}
	if claimsProduction() {
		profiles = append(profiles, conformance.Production)
	}
	os.Exit(conformance.Main(m, profiles...))
}
