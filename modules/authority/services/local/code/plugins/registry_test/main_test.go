package registry_test

import (
	"os"
	"testing"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
)

// The local authority claims the profiles it passes: the authority and session
// interfaces, installations and composition, and access. It does not claim
// production, by design: it signs fixture people in and keeps its state in
// memory. A whole run of this package fails when an entry point or a case of
// a claimed profile never ran.
func TestMain(m *testing.M) {
	os.Exit(conformance.Main(m, conformance.Core, conformance.Installations, conformance.Access, conformance.Audit, conformance.Notifications))
}
