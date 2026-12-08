package storetest_test

import (
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	"github.com/codefly-dev/authority/libraries/authority-core/go/storetest"
)

// The in-memory store keeps suspensions as every host's store that keeps
// them must.
func TestTheMemoryStoreMeetsTheSuspensionStoreContract(t *testing.T) {
	storetest.RunSuspensions(t, func(*testing.T, storetest.Identity) authority.Store { return memstore.New() })
}
