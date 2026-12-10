package storetest_test

import (
	"context"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/access"
	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	"github.com/codefly-dev/authority/libraries/authority-core/go/storetest"
)

// The in-memory store meets the contract every host's store meets.
func TestTheMemoryStoreMeetsTheStoreContract(t *testing.T) {
	storetest.Run(t, seeded(func(*testing.T) *memstore.Store { return memstore.New() }))
}

// So does the journaled one (memstore.Open), and so does a store opened
// again on the journal the contract's run left behind.
func TestTheJournaledStoreMeetsTheStoreContract(t *testing.T) {
	journal := &memstore.MemoryJournal{}
	var last *memstore.Store
	open := func(t *testing.T) *memstore.Store {
		if last != nil {
			last.Close() // the process before it ended
		}
		s, err := memstore.Open(context.Background(), journal)
		if err != nil {
			t.Fatal(err)
		}
		last = s
		return s
	}
	storetest.Run(t, seeded(open))
	storetest.Run(t, seeded(open))
	storetest.RunAccess(t, func(t *testing.T) access.Store { return open(t) })
}

func seeded(open func(*testing.T) *memstore.Store) storetest.Open {
	return func(t *testing.T, id storetest.Identity) authority.Store {
		s := open(t)
		for _, o := range id.Organizations {
			s.PutOrganization(o)
		}
		for _, team := range id.Teams {
			s.PutTeam(team.Organization, team.ID)
		}
		for _, m := range id.Members {
			p := domain.Person{ID: m.Person, Organization: m.Organization, Teams: m.Teams}
			if m.Administrator {
				p.Roles = append(p.Roles, "admin")
			}
			s.PutPerson(p)
		}
		return s
	}
}

// The in-memory store meets the contract every host's access store meets.
func TestTheMemoryStoreMeetsTheAccessStoreContract(t *testing.T) {
	storetest.RunAccess(t, func(*testing.T) access.Store { return memstore.New() })
	storetest.RunAccessSequence(t, func(*testing.T) access.Store { return memstore.New() })
}
