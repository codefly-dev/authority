package state

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/codefly-dev/authority/libraries/authority-core/go/access"
	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
)

// AccessChangesKept is how many changes of the access grants this host
// keeps: the newest. The journal is bounded because it is this host's record
// in the store (accessChangesRecord), and the store is journaled whole at
// each commit; a deployed host writes each record as a row, with the SQL
// transaction it is handed.
const AccessChangesKept = 1024

// AccessChangeMaxBytes is the most one journaled change takes, as the JSON
// this host keeps of it. With AccessChangesKept it bounds what the journal
// adds to the store's image, which a journaled store writes whole at every
// commit: under 1 MiB, whatever is journaled
// (TestAFullAccessJournalAddsLessThanItsBudgetToEveryCommit). A change of
// ordinary shape is about 430 bytes. One that is larger (a grant on a
// reference hundreds of characters long, an uninstall naming many grants)
// is kept in short: its kind, organization, actor and subject, each cut to
// accessChangeFieldBytes, its size, and the SHA-256 of the whole record, so
// the full record a deployed host or a log holds can be held to it. Of the
// grants it ended it keeps how many and the digest of their ids
// (access.GrantIDsDigest), and names none: that is at about a dozen grants
// here, far below the 256 the core's record names (access.JournaledGrantsLimit),
// which is a bound of this host's journal and not of the contract.
const AccessChangeMaxBytes = 704

// accessChangeFieldBytes is what a change kept in short keeps of each name.
const accessChangeFieldBytes = 96

// accessChangesRecord is the journal's head in the store (the sequence of
// the oldest change kept and of the next one), and the prefix of each
// change's own record (accessChangeKey).
const accessChangesRecord = "host/access-changes"

// accessChangesHead is accessChangesRecord: the changes kept are those
// numbered First to Next-1.
type accessChangesHead struct {
	First, Next uint64
}

// accessChangeKey names the record of the change numbered sequence.
func accessChangeKey(sequence uint64) string {
	return fmt.Sprintf("%s\x00%020d", accessChangesRecord, sequence)
}

// recordAccessChange is this host's journal of the access grants: each grant
// made or refreshed, each revoke, each forget and the grants an uninstall
// ends (access.JournalRecording), recorded through the access core's hook
// (access.Config.Journal) inside the transaction that makes the change.
//
// The record is written with the transaction itself, as this host's own
// record in the store (memstore.RecordWriter), so the two cannot part: a
// change the store commits is journaled, a change it does not commit (the
// function failed, or the store's journal did not take the commit) leaves no
// record, and a store opened on a journal reads the changes back at the next
// start with the grants they describe. A store with no journal holds them
// for the life of the process, as it holds everything else.
//
// It refuses a change it cannot name: a record with no organization or
// subject is no audit record, so the change is not made. The actor is empty
// only for the host's own uninstall, which nobody asked for.
func recordAccessChange(_ context.Context, tx access.Tx, e domain.Event) error {
	if tx == nil || e.Kind == "" || e.Organization == "" || e.Subject == "" {
		return errors.New("access journal: a change of the grants names its kind, organization and subject")
	}
	records, ok := tx.(memstore.RecordWriter)
	if !ok {
		return errors.New("access journal: the transaction keeps no record of this host's, so a change of the grants would be made and not journaled")
	}
	head, err := accessChangesKept(records)
	if err != nil {
		return err
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if len(data) > AccessChangeMaxBytes {
		whole := sha256.Sum256(data)
		clip := func(name string) string { return name[:min(len(name), accessChangeFieldBytes)] }
		detail := map[string]string{"kept_in_short": "true", "bytes": strconv.Itoa(len(data)), "sha256": hex.EncodeToString(whole[:])}
		// The grants a change ended are too many names for this record
		// well before the core stops naming them (an uninstall of a dozen
		// grants is past AccessChangeMaxBytes; the core names each up to
		// access.JournaledGrantsLimit). So the short form says of them
		// what the core's own record says past its limit: how many, and
		// the digest anyone holding the ids can hold them to.
		if len(e.Ended) > 0 {
			ids := make([]string, len(e.Ended))
			for i, g := range e.Ended {
				ids[i] = g.ID
			}
			detail["grants"], detail["grant_ids_sha256"] = strconv.Itoa(len(ids)), access.GrantIDsDigest(ids)
		}
		if data, err = json.Marshal(domain.Event{Kind: e.Kind, Organization: clip(e.Organization), Actor: clip(e.Actor), Subject: clip(e.Subject), Detail: detail}); err != nil {
			return err
		}
	}
	records.PutRecord(accessChangeKey(head.Next), data)
	head.Next++
	for ; head.Next-head.First > AccessChangesKept; head.First++ {
		records.PutRecord(accessChangeKey(head.First), nil)
	}
	kept, err := json.Marshal(head)
	if err != nil {
		return err
	}
	records.PutRecord(accessChangesRecord, kept)
	return nil
}

// accessChangesKept reads the journal's head; the zero head is a journal
// nothing was written to.
func accessChangesKept(records memstore.RecordWriter) (accessChangesHead, error) {
	var head accessChangesHead
	if data := records.Record(accessChangesRecord); data != nil {
		if err := json.Unmarshal(data, &head); err != nil {
			return head, fmt.Errorf("access journal: the kept head does not read: %w", err)
		}
	}
	return head, nil
}

// AccessChanges are the newest changes of the access grants made on this
// host's store, oldest first: every grant, revoke and forget that committed,
// by this process or, on a store that outlives it, by the ones before. It is
// one read of the store, so it answers the changes of one committed state.
func (s *State) AccessChanges() ([]domain.Event, error) {
	var out []domain.Event
	err := s.read(func(tx authority.Tx) error {
		records, ok := tx.(memstore.RecordWriter)
		if !ok {
			return errors.New("access journal: the store keeps no record of this host's")
		}
		head, err := accessChangesKept(records)
		if err != nil {
			return err
		}
		out = make([]domain.Event, 0, head.Next-head.First)
		for sequence := head.First; sequence < head.Next; sequence++ {
			data := records.Record(accessChangeKey(sequence))
			if data == nil {
				return fmt.Errorf("access journal: change %d is named by the head and not kept: the journal is not the one the changes were written to", sequence)
			}
			var e domain.Event
			if err := json.Unmarshal(data, &e); err != nil {
				return fmt.Errorf("access journal: change %d does not read: %w", sequence, err)
			}
			out = append(out, e)
		}
		return nil
	})
	return out, err
}
