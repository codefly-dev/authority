package access

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// Store is where a host keeps access grants. It is separate from
// authority.Store on purpose: a host that implements authority.Tx keeps
// building when this interface arrives, and adopts it when it serves the
// access interface. ReadAccess runs fn over one consistent snapshot of the
// grants, their revision and the sequence; WriteAccess runs fn as one
// transaction, all of its writes or none. A store that could not open the
// snapshot at all answers an error without calling fn. A missing grant is reported wrapping domain.ErrNotFound.
type Store interface {
	ReadAccess(ctx context.Context, fn func(Tx) error) error
	WriteAccess(ctx context.Context, fn func(Tx) error) error
}

// Ref names a resource whatever its version: what grants are listed on.
type Ref struct {
	Kind, ResourceID string
}

// Tx is one transaction's view of the grants.
type Tx interface {
	// AccessGrant answers the grant at key, expired or not; ErrNotFound when
	// there is none.
	AccessGrant(key domain.AccessKey) (domain.AccessGrant, error)
	// PutAccessGrant writes g at its natural key, replacing the grant there.
	PutAccessGrant(g domain.AccessGrant) error
	// DeleteAccessGrant removes the grant at key and reports whether there
	// was one: deleting nothing is no error and says so.
	DeleteAccessGrant(key domain.AccessKey) (existed bool, err error)
	// AccessGrantsOn lists organization's grants on any of refs, every
	// version of each, that are live at now; a zero now lists expired ones
	// too. Ordered by kind, id, version and subject.
	AccessGrantsOn(organization string, refs []Ref, now time.Time) ([]domain.AccessGrant, error)
	// AccessGrantsTo lists organization's grants held by any of subjects that
	// are live at now; a zero now lists expired ones too. Same order.
	AccessGrantsTo(organization string, subjects []domain.AccessSubject, now time.Time) ([]domain.AccessGrant, error)
	// DeleteAccessGrantsTo removes every grant of organization held by
	// subject and answers how many there were.
	DeleteAccessGrantsTo(organization string, subject domain.AccessSubject) (int, error)
	// AccessRevision names the state of organization's grants: it moves on
	// every put and on every delete that removed one, and never goes back. A
	// ListViewerGrants page token binds it.
	AccessRevision(organization string) (uint64, error)
	// AccessSequence is the point of organization's order of access-relevant
	// changes this transaction reads at: in ReadAccess the snapshot's, in
	// WriteAccess the one the transaction commits at, so a later read at or
	// past it sees the transaction's writes. A host that keeps no such order
	// yet answers a zero epoch and AccessRevision's value, and leaves
	// Config.MinRevisions false.
	AccessSequence(organization string) (Sequence, error)
}

// ForgetInstallation ends every grant made to an installation, for good: the
// host calls it in the transaction that uninstalls. A reinstall keeps the
// installation's id and principal, so a grant left standing would be held
// again by the next incarnation; none is. It journals nothing: a host that
// journals the grants calls EndInstallationGrants instead.
func ForgetInstallation(tx Tx, organization, installationID string) (int, error) {
	return tx.DeleteAccessGrantsTo(organization, domain.AccessSubject{Kind: domain.AccessInstallation, ID: installationID})
}

// JournaledGrantsLimit is the most grants a journal record names. A change
// that ends more names none of them: its record says how many and carries a
// digest of their ids (GrantIDsDigest) in place of each id and what is named
// beside it (EndInstallationGrants, Service.Forget): a record that
// named every grant of an installation holding a hundred thousand would be
// megabytes, in every store that keeps it.
const JournaledGrantsLimit = 256

// EndInstallationGrants is ForgetInstallation for a host that journals the
// grants: it ends every grant made to the installation, expired ones too,
// answers the grants it ended, and records them through record (the host's
// access.Config.Journal) in the same transaction, as one
// domain.AccessForgotten naming the installation, who uninstalled it and
// what was ended. An error from record aborts the uninstall. Nothing ended
// is nothing journaled; a nil record journals nothing.
//
// Where it ended at most JournaledGrantsLimit grants, the record's detail
// names each, by id ("grant_ids") and by reference ("references"). Where it
// ended more, the detail names none: it says how many ("grants") and carries
// "grant_ids_sha256" (GrantIDsDigest) in place of both lists. Either way the
// hook is handed every grant ended, whole (domain.Event.Ended), so which
// grants ended is never lost to the limit: the detail is the compact record
// the core vouches for, the list is the host's to store as it chooses, and
// anyone holding the ids, in any order, can hold them to the digest.
//
// It refuses, and the uninstall with it, when the store deleted another
// number of grants than it listed. That is a store that does not keep its
// contract (AccessGrantsTo with no instant lists expired grants too, which
// storetest holds a store to), and the alternatives are both worse: a
// record that names fewer grants than ended says something false in the one
// place an auditor reads, and no record at all is the thing the journal
// exists to prevent. A refused uninstall is loud, leaves everything as it
// was, and is retried once the store is fixed; a host that must uninstall
// meanwhile calls ForgetInstallation, which journals nothing and says so.
func EndInstallationGrants(ctx context.Context, tx Tx, record func(context.Context, Tx, domain.Event) error, organization, installationID, actor string) ([]domain.AccessGrant, error) {
	subject := domain.AccessSubject{Kind: domain.AccessInstallation, ID: installationID}
	ended, err := tx.AccessGrantsTo(organization, []domain.AccessSubject{subject}, time.Time{})
	if err != nil {
		return nil, err
	}
	n, err := tx.DeleteAccessGrantsTo(organization, subject)
	if err != nil {
		return nil, err
	}
	if n != len(ended) {
		return nil, fmt.Errorf("access: %d grants of installation %s were listed and %d ended: the uninstall is not journaled as it happened (the store's AccessGrantsTo with no instant must list every grant DeleteAccessGrantsTo removes, expired ones too)", len(ended), installationID, n)
	}
	if len(ended) == 0 || record == nil {
		return ended, nil
	}
	detail := map[string]string{"reason": string(domain.InstallationUninstalled), "subject_kind": string(subject.Kind), "subject_id": installationID}
	namedEnded(detail, ended, func(g domain.AccessGrant) (string, string) {
		reference := g.Kind + "/" + g.ResourceID
		if g.Version != "" {
			reference += "@" + g.Version
		}
		return "references", reference
	})
	return ended, record(ctx, tx, domain.Event{Kind: domain.AccessForgotten, Organization: organization, Actor: actor, Subject: installationID, Detail: detail, Ended: ended})
}

// GrantIDsDigest is what a journal record carries of the grants a change
// ended when they are too many to name ("grant_ids_sha256"): the SHA-256,
// in lower-case hex, of the grant ids sorted bytewise ascending (as
// slices.Sort orders strings, by their UTF-8 bytes), each followed by one
// line feed (0x0A), concatenated, with nothing before the first or after the
// last line feed. It does not depend on the order a store lists grants in,
// which the contract does not fix: an auditor who holds only the ids
// computes it, whatever host wrote the record.
func GrantIDsDigest(ids []string) string {
	sorted := slices.Clone(ids)
	slices.Sort(sorted)
	digest := sha256.New()
	for _, id := range sorted {
		digest.Write([]byte(id))
		digest.Write([]byte{'\n'})
	}
	return hex.EncodeToString(digest.Sum(nil))
}

// namedEnded writes into a record's detail the grants a change ended: how
// many ("grants"), and either each of them or none. Where there are at most
// JournaledGrantsLimit, each is named by id ("grant_ids") beside what beside
// names of it under its own key (the reference a grant was on, for an
// uninstall; whom it was made to, for a module forgetting a reference), the
// two lists in one order, the store's. Each list is written by JoinNames, so
// a name that holds a comma stays one entry. Where there are more, no grant is
// named: the record carries "grant_ids_sha256" (GrantIDsDigest) in place of
// both lists.
func namedEnded(detail map[string]string, ended []domain.AccessGrant, beside func(domain.AccessGrant) (key, value string)) {
	detail["grants"] = strconv.Itoa(len(ended))
	if len(ended) > JournaledGrantsLimit {
		ids := make([]string, len(ended))
		for i, g := range ended {
			ids[i] = g.ID
		}
		detail["grant_ids_sha256"] = GrantIDsDigest(ids)
		return
	}
	ids, others := make([]string, len(ended)), make([]string, len(ended))
	key := ""
	for i, g := range ended {
		ids[i] = g.ID
		key, others[i] = beside(g)
	}
	detail["grant_ids"] = JoinNames(ids)
	if key != "" {
		detail[key] = JoinNames(others)
	}
}

// JoinNames is how a journal record's detail carries a list of names (the
// grant ids a change ended, the references they were on, whom they were
// made to): joined by commas, with each "%" in a name written "%25" and each
// "," written "%2C". A resource id and a subject's id may hold a comma
// (decide.ValidResourceID refuses neither), and joined bare a list of two
// such names read as three, so the lists of one record no longer lined up
// entry for entry. A name with neither character is written as it is, so a
// record of ordinary ids reads as it always did. SplitNames reads it back.
func JoinNames(names []string) string {
	escaped := make([]string, len(names))
	for i, name := range names {
		escaped[i] = namesEscaper.Replace(name)
	}
	return strings.Join(escaped, ",")
}

// SplitNames is the names JoinNames joined, in their order: none for "".
func SplitNames(joined string) []string {
	if joined == "" {
		return nil
	}
	names := strings.Split(joined, ",")
	for i, name := range names {
		names[i] = namesUnescaper.Replace(name)
	}
	return names
}

var (
	namesEscaper   = strings.NewReplacer("%", "%25", ",", "%2C")
	namesUnescaper = strings.NewReplacer("%25", "%", "%2C", ",")
)

// Journal wraps a host's authority journal (authority.Config.Journal) so an
// uninstall forgets the installation's access grants in the transaction that
// uninstalls it. It is for a host whose authority transaction also carries
// the access grants (the in-memory store's does); such a transaction that
// does not is an error, so the uninstall fails rather than leaving a grant a
// reinstall would revive. A host with its own stores deletes in its own
// uninstall transaction instead (EndInstallationGrants). next may be nil.
// The grants it ends are not journaled: a host that journals them uses
// JournalRecording.
func Journal(next func(context.Context, authority.Tx, domain.Event) error) func(context.Context, authority.Tx, domain.Event) error {
	return JournalRecording(nil, next)
}

// JournalRecording is Journal for a host that journals the grants: the grants
// an uninstall ends are recorded through record, the hook the host gives the
// access service (Config.Journal), inside the uninstall's transaction, so no
// grant ends unrecorded on any path. A record that fails aborts the uninstall.
func JournalRecording(record func(context.Context, Tx, domain.Event) error, next func(context.Context, authority.Tx, domain.Event) error) func(context.Context, authority.Tx, domain.Event) error {
	return func(ctx context.Context, tx authority.Tx, e domain.Event) error {
		if e.Kind == domain.InstallationUninstalled {
			grants, ok := tx.(Tx)
			if !ok {
				return errors.New("access: the authority transaction carries no access grants, so an uninstall cannot forget them")
			}
			if _, err := EndInstallationGrants(ctx, grants, record, e.Organization, e.Subject, e.Actor); err != nil {
				return err
			}
		}
		if next == nil {
			return nil
		}
		return next(ctx, tx, e)
	}
}
