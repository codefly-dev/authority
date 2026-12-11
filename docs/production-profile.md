# The production host profile

What a host that serves real people adds to the interfaces every host serves.
The local authority is fixtures and a process's memory by design; this is the
list of what that design leaves out, each with the code that states it and the
conformance case that holds a host to it.

Status, 9 December 2026: the profile and its ten cases are in this
repository and the local authority passes them when booted on state that
outlives it. No deployed host has run them yet. What is not yet held by any
case is listed [at the end](#what-is-required-and-not-yet-held-by-a-case).

**What the local authority is with `DURABILITY=store`, in one paragraph.** It
is a restartable, single-process *reference* host. It is not a production
host and passing these cases does not make it one. It keeps its state as one
image in PostgreSQL, rewritten whole at every commit, with no stated limit on
its size; one process serves it, held by a session lock; there are no
replicas. People sign in with fixture tokens the repository holds. Its
signing key and its open sessions are a run's own.

| Across a restart of the local authority with `DURABILITY=store` | |
|---|---|
| **Survives** | modules and their generations, the enforcement profile each was composed under, and each method's declared freshness and the freshness an administrator approved; installations, what each owns and the dependencies approved with them; role grants and every revocation of one; revisions and epochs; delegations and their revocations; suspensions, standing and lifted; role views; access grants; organisations, people and their teams as they were last changed; what was delivered and withdrawn, by binding, with the workloads each generation lists; the sessions *ended*, for the longest capability lifetime plus five minutes; synthetic identities, agent tool declarations and the bounds mode; the fixture provider's groups, the answer applied to each person and each organisation's baseline; spent single-use capabilities; the hop's registered admission keys and pins; approvals of artifacts |
| **Does not survive** | the Work Context signing key (every capability issued before the restart is refused after it, which fails closed); open sessions (people sign in again; a capability issued to a session nobody ended lives out its own minutes); the decisions, audit events and notifications the host recorded |
| **Not provided at all** | replicas; sign-in by a real identity provider; a key service; a limit on the image's size or a commit that writes less than the whole image (the access journal alone, full, is 0.62 MiB of every commit and never 1 MiB: see below) |

| A production host must | Where it is stated | Case |
|---|---|---|
| sign people in through a real identity provider | [Sign-in](#sign-in-a-real-identity-provider-behind-the-session-interface) | none yet |
| issue Work Contexts, signed by keys held in a key service | [Tokens and keys](#tokens-and-keys) | rotation |
| publish the next, current and previous key versions through `Keys` | `authority.Keyring` | rotation |
| keep installations and what they own across a restart | [Durable state](#durable-state) | restart |
| bring back nothing that was removed, ended, suspended, revoked or withdrawn at a restart | [Durable state](#durable-state) | restart cases |
| have one process decide from its durable state, or replicas over one store | [Durable state](#durable-state) | second process (`Restart.SecondProcess`, refused) or replicas (`Restart.Replica`, held to each other) |
| keep spent single-use capabilities across a restart, shared by replicas | [Durable state](#durable-state) | restart |
| bind the hop's admission key in the hop's credential | [The hop's admission key](#the-hops-admission-key) | local tests |
| if it feeds teams from provider groups, apply each change at once | [Teams from groups](#teams-from-the-identity-providers-groups) | groups |

The cases are `conformance.RunProduction` (`libraries/conformance/go/production.go`),
named `conformance.ProductionProfile`. They are an entry point of their own,
beside `Run`, `RunAccess` and `RunSolutionPrincipalTarget`, and share no
fixture with them, so a profile registry lists them by registering that one
function. A hook a host leaves out fails its case by name.

## Tokens and keys

**Decided (proposal item A5): every host issues Work Contexts, and the
contract's token format does not change.** A capability is a Work Context
wherever it was issued. The hop binds its admission stamp to the token's
digest, `Check` answers the context's fields, and a module cannot tell which
host answered. A host that already issues another token to its own callers
(a JWT from a cloud key, say) keeps issuing it to them; to conform it issues a
Work Context as well, and nothing in this contract reads the other token.

What that costs a production host is a signing key for Work Contexts, and the
contract already admits two suites: **Ed25519** (`workcontext.Algorithm`, Work
Context v1) and **ML-DSA-87** (`workcontext.AlgorithmMLDSA87`, v2). `Keys`
names each key's algorithm, and `keyset.TrustFromKeys`
(`libraries/authority-client/go/keyset`) keeps every key of a suite it
supports and ignores the rest, so a host may publish a suite before every
consumer reads it. The Python and TypeScript verifiers read Ed25519 only
today; a host whose modules use them signs with Ed25519.

**How the keys are held.** The authority core never holds key material. It
holds a `crypto.Signer` (`authority.Config.Signer`, `authority.SigningKey`), so
the private half stays in a managed key service and the host's signer is a
call to that service's sign operation for one key version. The local
authority generates a key per run instead, which is the one thing here a
production host must not do: a restart would end every capability and make
the replay store meaningless.

**How they rotate.** `authority.Keyring` (`libraries/authority-core/go/authority/keyring.go`)
is the rule in one place:

- a key version is **published before it signs** (`PublishNext`), and
  `Promote` refuses until it has been published for `Prepublication`. A host
  sets that to at least the longest interval at which any verifier refreshes
  `Keys`;
- the version it replaces stays published as **previous**, so what it signed
  verifies for the rest of its life. `Retire` withdraws it only after
  `Retention`, which a host sets to its `Config.MaxTTL` (fifteen minutes by
  default) plus its clock allowance;
- `Withdraw` removes a previous key at once, for a key that must no longer be
  believed. The authority refuses everything it signed from its next `Check`.
  A verifier that holds the key set does not hear of it at once: it goes on
  admitting what the key signed until it reads `Keys` again. The hop reads
  them every five minutes and keeps a set it cannot refresh for fifteen
  (`keyMaxAge`, `keyStale` in `libraries/hop/go/hop.go`), so a withdrawn key
  is believed for up to five minutes by a hop that reaches the authority, for
  up to fifteen by one that does not, and never past the capability's own
  expiry (`Config.MaxTTL`, fifteen minutes by default). A host that must stop
  a key sooner than that also moves what the capabilities depend on (a
  suspension, a revocation), which every check reads.

**The procedure.** One rotation is three steps, each taken when it is due,
and `Keyring.Rotate` (`libraries/authority-core/go/authority/rotation.go`) is
all three, so that no host writes its own:

1. *Publish.* When the current key has signed for the host's period, the key
   service creates a version (`KeyService.NewVersion`) and it is published as
   next. It signs nothing.
2. *Promote.* Once it has been published for `Prepublication`, it signs, and
   the key it replaces is published as previous.
3. *Retire.* Once that key has been previous for `Retention`, it is published
   no more.

A host calls `Rotate` on a timer with its key service and its period; a call
that arrives late takes one step, never two, so a key is never created and
promoted together. A host whose key service lists versions and whose process
restarts between steps rebuilds the ring with `RestoreKeyring` instead, which
holds the same three steps across restarts from the record the last process
left (`Keyring.Record`).

The local authority runs the procedure when its host profile states a period:
`SIGNING_KEY_ROTATION=24h` in `configurations/local/host-profile.env` (the
default is `never`). It has no key service, so each version is a key generated
in the process; it publishes a next key fifteen minutes before it signs and
keeps the replaced one published for twenty minutes, and refuses to start on
a period shorter than that overlap. Each step is logged. To withdraw a key
that must no longer be believed, an operator rotates first (so another key
signs) and then withdraws the previous one; the local authority's keys are a
run's own, so there it is a restart.

`Keys` publishes every version in the ring. `PublicKey` carries no state
field and needs none: a verifier trusts every key published, and only the
issuer knows which one signs. A chain crosses a rotation: a module holding a
capability the previous key signed takes its hop while that key is published,
and the hop is signed by the current key.

A restarted host rebuilds the ring from the versions its key service lists.
The ring itself is memory; which version is next, current or previous is the
key service's record, and the ring's own record keeps a fingerprint of each
key it published, so a start that lists other key material under a recorded
id is refused. `Rotate` runs one call at a time.

## Durable state

A restart must not change what anyone holds.

| State | Local profile | Production |
|---|---|---|
| modules, installations and what each owns (the approved dependencies with them), role grants, revisions and epochs, delegations and their revocations, suspensions, approved declarations, role views, access grants | the process | a store every replica shares, held to `storetest.Run` and `storetest.RunAccess` |
| single-use capabilities already spent | the process | a replay store every replica shares (`authority.Config.Replay`) |
| the hop's registered admission keys and each instance's pin | the process | kept, or made unnecessary by the bound key below |
| approvals of artifacts | the store, when composed | the store |
| the ended sessions, for at least the longest capability lifetime | the process | durable (`RunProduction` holds it) |
| who writes the state | one process | one process, or replicas over a store they share: never two processes each deciding from its own memory |

`authority.Config.Replay` has no default for this reason: a host names its
replay store. A capability's nonce is retained until the capability's own
expiry plus the verifier's allowance, so the store is bounded by the
capabilities alive at once.

### What the local authority does

By default, nothing more than before: `host-profile.env` ships
`DURABILITY=memory`. Precisely what a restart of the default loses:

- every installation made after boot (an administrator's install of a
  solution), and the consent it recorded;
- what each installation owns (`Installation.Owned`), including for the
  installations the fixture re-derives;
- role grants, delegations, role views and access grants made after boot;
- every revision and epoch, which restart from their first value;
- the single-use capabilities already spent, and the hop's pins.

Approvals were already kept, in the authority's store.

`DURABILITY=store` keeps the rest there too (`services/store` migration 2):

- **the authority's records.** `memstore.Open` journals every commit before
  it stands and reopens on what the journal holds; `postgres.Journal` is the
  journal. A commit the store refuses is undone in memory and its error
  answered, so nothing stands that a restart would lose. Suspensions,
  delegations and their revocations, and the dependencies an administrator
  approved are records like the rest;
- **identity as the host changed it.** Organisations, people and their teams
  are journaled with the records. A person taken out of a team or a group, or
  out of the organisation, is written in the transaction that ends what they
  were issued (`Service.PeopleChangedWith`, `Service.ApplyVerifiedGroups`):
  both stand or neither does, wherever the process dies;
- **ended sessions.** A session ended is kept until nothing issued under it
  can be alive (the longest capability lifetime plus five minutes), so what
  it was issued stays refused by the process that starts next;
- **work nobody is present for.** The synthetic identities configured, each
  agent's tool declarations and whether agent bounds are observed are kept
  as they stand: an identity removed is not configured again by the fixture,
  and a removal is kept before the identity's grants are removed, so one the
  process died in the middle of is finished by the next process before it
  serves. The decisions, audit events and notifications the host recorded
  are still its memory, the newest of each, and are forgotten;
- **spent capabilities.** `postgres.Replay`, one statement per capability;
- **the hop's registrations.** `issuer.KeepAdmissions`.

- **what protects a module, and how old an answer may be.** The enforcement
  profile a module was composed under and each method's declared freshness
  are the module's record; the freshness an administrator approved is the
  consent's. A restart turns no module in-process and lengthens no
  freshness: one delivered since and approved by nobody is still not served.
  Because the store now outlives the composition that stated the profiles,
  a module the store holds in-process that this run's composition does not
  state so is **refused, alone**: nothing is issued or checked at it, its
  workloads are not verified, and the core refuses its next delivery under
  that profile. It is named at boot, as an error, and by
  `State.RefusedModules`. Every other module, every organisation and the
  kill switches are served. The host does not refuse to start: that would
  take them all down with one module, at every restart, and a host whose
  kill switches are down is worse off than one with a module refused.
  Nothing here fails fast: in the default profile (memory) the store does
  not outlive the composition, so no module can be held under a profile the
  run does not state;
- **what was delivered.** Every delivery admitted is kept by binding: the
  attested bytes of its manifest, who signed them, the authority's document
  delivered beside it. Admission decides from that, so across a restart a
  withdrawal stays terminal, a service a later generation dropped stays
  refused, and a withdrawal that arrives first is admitted. The admission is
  kept *before* the core applies it: a process that dies between the two
  leaves an admission to finish (a replay applies it, and a start finishes a
  withdrawal before it serves), never a module the next process has no
  record of admitting. A deploy rolled back to an earlier generation is
  refused, before a restart and after it, as a lower generation always is:
  rolling back is delivering the older release as a new generation.

  **What a restored admission is.** The process that admits a delivery
  holds a `*solutionhost.Delivered`, which only the verifier makes: it
  verified the signature. The process that starts next holds a
  `state.RestoredDelivery` for the same delivery: the journal's word that an
  earlier process of this host verified and admitted it. It is not a
  verification by this process, and the type says so; nothing outside the
  host's state package can make one, and `solutionhost.VerifyDelivered`
  stays the only constructor of a `Delivered`. The signature the delivery
  arrived under is kept beside its bytes, so it can be verified again on
  demand or for an audit. A start with its delivery trust verifies it
  again, under a release key it pins, before it reads the delivery again;
  one that verifies under no key still pinned is not read, and its module
  is not served. Nothing is un-admitted by an unpinned key: the record
  stays, and a start that pins such a key serves the module. Release keys
  are pinned for an **ownership domain**, not for a module, so any pinned
  key of the delivery's domain vouches for identical bytes: that is what
  lets a delivery be signed again under a new key when one is rotated.
  (Until 2026-12-10 the delivery's own signature was not verified again at
  a start, only its authority document's, so a delivery with no authority
  document, signed under a key since unpinned, was served at every start.)

  **A start serves nothing of an earlier one that it has not read again.**
  The invariant, held by construction (`state/unread.go`): when a process
  opens its store, every module the core already holds is *unread*, and an
  unread module is not served. It stops being unread in one way: the core,
  in this process, composes or re-reads it, from a composition this start
  reads (the fixture, the run's composition document), from a kept delivery
  this start reads again with its delivery trust
  (`composition.Plugin.RereadKept`), or from a delivery this process
  verified. Nothing else ends it.

  So what a start serves is decided from what the **core** holds, and never
  from what the host kept of its deliveries. The kept records are an input
  to reading again and to nothing else: a record lost, dropped, marked
  wrongly, or kept for another generation than the core holds leaves its
  module unread, which is refused. Three earlier attempts decided it from
  the records ("the deliveries held", "every kept record", "a record the
  core still holds"), and each was got past by a sequence of deliveries cut
  between commits and replays the core refused, because the records can
  disagree with the core in more ways than anyone listed.

  Not served means, here and for a module held under an in-process profile
  the run does not state, and the shared core applies it
  (`authority.Config.Unserved`, `authority/unserved.go`):

  - nothing is issued at it, checked or advised at it, and no resources are
    listed at it, and its workloads are not verified, so it makes no hop;
  - nothing is set up at it: no setup credential is issued for an
    installation of it or admitted at it, and a person's `Install` of it,
    a first approval or an upgrade's, is refused. What the host does in its
    own name is not (a delivery is how a module is served again), and
    nothing that ends authority is;
  - its workload is answered nothing on its credential alone: it reads no
    delegation made to it, detaches no resource, files no audit event and
    has nobody notified. A host's own services ask the core's one question
    for that (`authority.Service.ServedModule`);
  - the refusal is given only to a caller that proved something: a
    capability authentic at the module, or an attested workload. A token
    that proves nothing is answered `Unauthenticated`, as anywhere, and
    learns nothing of the module;
  - what it obtained before, for any other audience, is refused there too,
    wherever a capability is presented: `Check`, advised or enforced,
    `ListResources`, the access service's questions, an attachment, a
    transfer, an artifact approval, an issue on it as parent. It is decided
    in the one verification every entry point passes through;
  - one shape is beyond it: a capability a signed-in person was issued for
    another audience, with no hop made on it. It names no module, because
    none obtained it; it is its person's until it expires, at most 15
    minutes (`authority.DefaultMaxTTL`).

  Every other module, every organisation, sign-in, the kill switches and
  revocations are served. A module held unread is always withdrawable: a
  withdrawal is decided against what the core holds, record or no record,
  and is admitted when it comes after the generation the core holds.

  With no delivery trust directory a start reads no delivery again, so
  every module a delivery composed is refused until the host starts with its
  trust directory or the module is delivered again. With one, each kept
  delivery is verified again under a release key the start pins, read, and
  re-read in the core, where a narrowing applies at once and nothing widens
  without an approval; a module whose delivery does not verify or read
  stays unread. The start names what it holds unread
  (`State.UnreadModules`).

  Held by: a state machine over deliveries, deliveries again, withdrawals,
  each whole or cut at any commit, profile changes and restarts with and
  without trust, with the sequences review found as fixed cases
  (`TestNoStartServesAModuleTheCoreHoldsUnlessThisProcessReadItAgain`); the
  cut-at-each-commit cases; the service started on Postgres with and
  without a trust directory
  (`TestTheDurableLocalAuthorityStartedWithoutDeliveryTrustRefusesTheModulesOfItsKeptDeliveries`,
  `TestTheDurableLocalAuthorityStartedWithTrustRefusesTheOneModuleWhoseKeptDeliveryItCannotReadAgain`);
  and the core's own tests of what an unserved module obtained, is set up
  with, asks on its credential alone and is told. A plain restart serves
  the stand-ins its fixture and composition document state, read again from
  the document that states them as the store holds them
  (`TestAPlainRestartThroughTheShippedStartServesTheStandInsItsDocumentsState`):
  a stand-in has no kept delivery, and one a start's documents state
  differently, or no more, is refused under a reason that names the
  document.

  A delivery that fails leaves no module served that was not served before
  it, and a withdrawal admitted and kept ends service at once, whether or
  not the store has taken it yet
  (`TestADeliveryWhoseLastCommitFailsLeavesNoModuleServedOnARecordTheNextStartRefuses`,
  `TestAWithdrawalAdmittedAndNotYetTakenByTheCoreIsNotServedMeanwhile`).

  **Rotating a release key.** A kept delivery is read again at every start
  with the keys pinned then, so the order matters:

  1. pin the new key beside the old one, and start the host;
  2. deliver each module again under the new key. The generation held is
     enough: a delivery that is the one held (the same manifest and the same
     authority document, byte for byte), verified by this process under a
     key pinned now and re-read by the core, replaces the signatures the
     host keeps for it (`State.keepSignaturesLocked`). A new generation
     under the new key does the same by being admitted;
  3. unpin the old key.

  Every start after that serves the modules
  (`TestADeliveryDeliveredAgainUnderANewKeyOutlivesTheOldKeysUnpinning`).
  Until 2026-12-10 step 2 at the generation held did not survive a restart:
  the replay left the record and its old signatures, so the module was
  served for the life of that process and refused again at the next start.
  Unpinning first (step 3 before step 2) refuses each such module at the
  next start, and step 2 then ends the refusal, for that process and the
  ones after it. A delivery that differs from the one held, at its
  generation, is refused and replaces nothing.

**What the access journal costs every commit.** The local authority keeps
the newest 1024 changes of the access grants (`state.AccessChangesKept`) as
records of its store, so they outlive the process with the grants they
describe. The store is one image, written whole at each commit, so a full
journal rides in every commit of anything. It is bounded, whatever is
journaled: under 1 MiB
(`TestAFullAccessJournalAddsLessThanItsBudgetToEveryCommit`, which fails the
build above it and holds that a full journal stops growing).

| A journal of 1024 | adds to every commit |
|---|---|
| changes of ordinary shape (identifiers the length of a UUID, two actions, an expiry) | 650,297 bytes, 0.62 MiB, 635 a change |
| the largest changes kept whole | 1,014,841 bytes, 0.97 MiB |
| changes too large to keep whole | 715,833 bytes, 0.68 MiB |

Two limits make the bound. A change is kept in at most
`state.AccessChangeMaxBytes` (704 bytes of JSON): a larger one is kept in
short, as its kind, organization, actor and subject, its size, and the
SHA-256 of the whole record. And the core's record of an uninstall or a
forget names every grant it ended only where there are at most
`access.JournaledGrantsLimit` (256): where there are more it names none,
and records how many and the SHA-256 of their ids sorted bytewise
(`access.GrantIDsDigest`), where it named every one. Before, an
uninstall of an installation holding 100,000 grants was one record of about
12 MB, in each of the 1024 commits that followed it. A deployed host does
not pay the image's cost at all: it writes each change as a row in the SQL
transaction it is handed, and nothing is rewritten.

**The state after a restart is the state before it.** The fixture seeds an
empty store, once. The process that starts next loads the fixture and the
composition again, as every start does, and over a seeded store that load
writes nothing: it reads from the fixture only what the store does not hold
(sign-in tokens, display names, which group feeds which team). A role an
administrator revoked, an installation they uninstalled, a team a person left
and a person who left the organisation are as they were left, and a fixture
installation or seat is made once for the store's whole life. The price is
stated: a fixture edited after the store was seeded adds no person, team or
delegation to it; a changed fixture is a new store. The service says so at
boot, naming each document that differs from the seed by its digest
(`State.FixtureDrift`).

**A start is one commit.** Everything a start writes (the fixture, the
composition, the marks that say the store is seeded) is journaled together
when it ends (`memstore.Store.Seed`, `State.Start`). A process that dies in
its first start leaves the store empty and the next one seeds it whole; no
start resumes from half of another. What a host does *while it serves* is
journaled transaction by transaction. A fixture installation a delivery
triggers is several of them (the installation, then its grants); what is
left to do is kept with the delivery, with the revision the first attempt
took, so the run's next delivery of the manifest resumes that attempt and
refuses if an administrator revoked or reinstalled since. No test kills a
process in the middle of one.

**One process serves the store.** It is a single-process store, and it holds
itself to that:

- the process takes a PostgreSQL session advisory lock when it opens and
  keeps it on a connection of its own. A second process is refused before it
  serves anything (`memstore.ErrJournalHeld`);
- every commit and every read of the image goes through that one session,
  and a commit replaces the image only over the sequence before it. A process
  whose session is gone commits nothing, even while the sequence is still
  where it left it; one that released the store commits nothing either. That
  is the whole fence of a write, so a write does not wait on the lease
  below: a revocation queued behind a slow commit is made when its turn
  comes;
- the holder asks the server every second that the backend it runs on still
  holds the lock, and each answer is a confirmation, as is each commit the
  session takes. The store answers a read only within **2.5 seconds** of
  the last one (`memstore.ErrUnconfirmed` past that, until the next
  confirmation). When
  the answer is no, or the session is gone, it stops for good
  (`memstore.ErrStopped`) and the process ends, so the one its supervisor
  starts next opens on the store again;
- a process that finds the store was not given up in order waits **5
  seconds** before it serves, twice the lease. So a process whose session was
  ended, or that was frozen, has stopped answering from its memory before
  the next one answers at all. A heartbeat and a takeover wait configured so
  that the lease is not strictly shorter than the wait are refused when the
  store opens. The bound on a stale answer is therefore one
  request: a process frozen after it checked its lease and before it
  replied, for more than 2.5 seconds, while its session was ended and
  another process started;
- a caller that has already left starts no write; a commit, once begun,
  runs on a context of its own, with its own timeout: a caller that hangs up
  in the middle of a write never ends the store. A commit whose
  acknowledgement was lost is read back before anything else is served:
  applied, it stands; not applied, it did not happen; unreadable, the process
  stops and ends as above. So a revocation is never the write that stays
  refused: either it is made, or the process that could not make it is gone
  and the next one makes it.

The lock is a session's, so the connection to PostgreSQL must be one too.
Behind a pooler that gives each transaction another server session
(PgBouncer in transaction mode) the lock is taken by one backend and the next
statement runs on another. The store checks, when it opens and at every
heartbeat, that the backend it is on holds the lock, and refuses to start
when it does not: connect directly, or through a pooler in session mode. The
check has not been run against a real pooler, and it can be fooled: a pooler
that happens to put this client and another on one server session answers
"held" to both. What is left then is the holder's row (`authority_holds`),
which each process re-reads at every heartbeat and stops on when it is not
the holder recorded, and the lease.

A host that needs more than one process runs replicas over a store they
share and holds it to `storetest`, as Accounts does; this store makes the
reference host restartable and is not that one. Such a host does not refuse a
second process, so the case asks it for one instead (`Restart.Replica`) and
holds the two to each other; what that holds, the bound a host declares on
its keys, and what it does not prove are stated
[below](#what-is-required-and-not-yet-held-by-a-case).

## The hop's admission key

The hop signs call admissions with a key it registers
(`RegisterAdmissionKey`). Since 0.3.4 the authority pins one key per hop
instance, which left a window the README listed as open: whoever held a
captured hop credential and registered first pinned a key of their own,
before the hop's first registration or after an authority restart.

Closed by binding the key in the credential:

- the launcher delivers the hop's seed, so it knows the public half. It
  issues the hop's credential with that key bound
  (`native.Subject.Key`, `Subject.BindKey`);
- the attester reports it (`workloadidentity.Credential.BoundKey`);
- `RegisterAdmissionKey` admits that key and no other under that credential,
  at any time, pinned or not. A holder of the credential cannot sign the
  registration proof for it without the seed, so a captured credential
  registers nothing.

A credential that binds no key is still admitted by default, so a hop started
by a launcher older than the binding keeps registering. For it the window
stands, and `DURABILITY=store` holds whatever was registered across an
authority restart, the hop's key or a thief's: the pin is kept, not judged.
A key registered under a credential that bound it replaces, at once, a pin
taken under one that bound none. `REQUIRE_BOUND_ADMISSION_KEY=true` refuses
an unbound credential outright, and when it is turned on it withdraws every
key that was registered under one, the kept ones included, so none stays
published or pinned against the hop's own key until its lease lapses. **A
production host sets it.**

Left to do outside this repository: the CLI binds the key when it issues the
hop's credential (it calls `native.Issuer.Issue`; the subject needs
`.BindKey(public)` from the `hop-signing/SEED` it delivers), and a cell's
attester needs its own way to vouch for the key, since a projected
ServiceAccount token cannot carry one. Until the CLI does, a local run's
window is as it was.

## Teams from the identity provider's groups

A host may source team membership from its provider's verified groups. It is
a host matter and changes nothing in the contract: a team is a team to every
decision, whoever seats its members.

The port is in the core (`libraries/authority-core/go/authority/groups.go`):

- `GroupSource` answers the groups the provider vouches a person belongs to,
  as the host last verified them, with a **version**. Never a claim a caller
  sends. The version is a counter the provider moves at each change of the
  person's groups (a provisioning resource's version), strictly increasing;
  never a time, which two answers can share and a provider can set back;
- `GroupTeams` maps group to team. A team some group feeds holds exactly the
  people a feeding group holds; a team no group feeds is the directory's own
  and is never touched. A group that feeds a team the directory does not
  hold feeds nothing and is named in the answer (`GroupChange.Dangling`): one
  stale mapping never stops what the other groups decide. Such a group seats
  nobody, and its team is still group-fed: a member record that names it
  loses it, with what was issued through it;
- `Service.ApplyVerifiedGroups` decides a person's teams
  (`TeamsFromGroups`), has the host's directory record them with the answer
  applied (`MemberDirectory`) and moves the person's epoch, journaled
  (`team.groups_applied`), in one transaction of the store: the membership
  and the revocation stand together or not at all. An answer older than the
  one applied is refused; so is one at the version applied that says
  something else, because one version names one answer; the same answer
  again is a no-op;
- `Service.RebaselineGroups` is for a provider whose counter started again
  (a directory rebuilt, a tenant restored): its answers would be older than
  the ones applied for ever. An administrator of the organisation, or the
  host's operator, moves the organisation to the provider's new **baseline**,
  with a reason, journaled (`team.groups_rebaselined`); a host that journals
  nothing is refused. The administrator is authenticated as any caller of
  the authority is. The operator is not: `RebaselineGroupsAsHost` takes a
  name the host supplies, for the journal, and trusts the host to have
  authenticated whoever it names, as `SuspendAsHost` does. Nothing in this
  repository exposes either over the wire. Answers carry their baseline, and one of any other
  baseline than the organisation's changes nothing, however high its
  version.

So **a person removed from a group loses the team's roles on the next check
after the host learned of it**. How soon the host learns is the host's:
provisioning events deliver it at once; a host that only reads groups at
sign-in learns at the next sign-in, and must say so. A source that cannot
answer changes nothing: an unreachable provider removes nobody.

The local authority's fixture stands in for the provider (`groups:` in a
fixture, `state.SetGroupMember` as the provider changing one,
`state.ResetFixtureGroupProvider` as its counter starting again). Its own
membership calls refuse a group-fed team, and so does deleting one.

## Sign-in: a real identity provider behind the session interface

The session interface is what a module and the edge call; what stands behind
`SignIn` is the host's. The local authority signs a fixture person in by a
token the repository holds and refuses to start anywhere but a run named
`local`. A production host puts its identity provider there and serves none
of the fixture calls (`ListFixturePeople`, the fixture membership calls).

No case holds this yet, and it is not a small omission: every suite here
signs people in with `fixture_token`, so a host runs them through a harness
that maps those to test identities of its own.

## What is required and not yet held by a case

Stated so that a pass is not read as more than it is.

1. **Sign-in by a real provider**, above.
2. **Replicas, in part.** The restart cases prove one process over its
   store. The second-process case takes either design, and exactly one: a
   fixture that names both, or neither, fails by name. A host one process
   serves proves a second one is refused (`Restart.SecondProcess`, as the
   local authority does). A host served by replicas starts a second process
   beside the first (`Restart.Replica`) and the two are held to each other,
   over the wire (a contract change for this profile, 2026-12-10: until
   then the case required a second process to be refused, which a host that
   runs replicas over one store cannot do and should not).

   What the replica form holds. Each admits what the other issued. On its
   **next call**, with no wait, each answers from what was changed through
   the other: a role revoked (at `Check` and at `Issue`, in both
   directions), a suspension placed and one lifted, a delegation revoked, a
   single-use capability spent, an installation uninstalled, a session
   ended, a page withdrawn, and a page delivered after the second process
   started, which the second serves as the first does. The two list the
   organisation's installations alike at equal revisions that never go
   backwards.

   "Next call" is asked where a stale process cannot hide. Each change is
   probed under a session the process opened **before** the change, as well
   as under a fresh one: a process that decides from what it learned when a
   session opened passes every ask made under a session it opened
   afterwards. A session is the host's and not a process's: one opened at
   either process serves at the other, and ended at either is refused at the
   other. And a change is asked of both processes, the one it was made
   through included (a lifted suspension is checked at both; a withdrawn key
   is refused by both).

   **The second process is a process of its own.** The case ends by having
   the host stop the first (`Restart.StopFirst`): the second goes on
   deciding from the store, what stands and what was revoked alike. A host
   one process serves that answered a second connection to itself for a
   replica has nothing left to answer. The stop is real, and read off the
   first process's connection, which must answer `Unavailable` within five
   seconds: a hook that stops nothing, or closes the fixture's own
   connection, fails. And the second goes on deciding, not only answering
   what was settled: a role granted and then revoked through it, with the
   first gone, is refused on its next call. And what it changed then is in
   the store: one more process, started over the store after the stop,
   reads it. The case cannot tell a real replica from a fixture built to
   pass (one process behind two listeners, a second that relays to the
   first until the stop); the conformance README lists what it cannot.

   An addition is held to the same rule as a removal: a replica decides
   from what the store holds now. One that composed its modules when it
   started and reads them again only later would have to read them on every
   call anyway to refuse a withdrawn module at once, so nothing is gained by
   letting a delivered page lag, and the case does not allow it.

   **Keys are the one exception, and the host declares its bound.** A
   process reads its signing keys from a key service and may cache what it
   read, so a key published as next, promoted or withdrawn through one
   process is another's within `Restart.ReplicaKeysWithin`, a duration the
   host states as it states a freshness, and no later: within it the second
   process publishes the next key, signs with the promoted one, and stops
   publishing a withdrawn key and admitting what it signed, as the first
   does. The bound is required, is more than zero, and is at most 60 seconds
   whatever the host (`conformance.ReplicaKeysCeiling`, the default ceiling
   of a declared freshness): a withdrawn key a process went on honouring for
   longer was not withdrawn. The case waits no longer than the bound. Until
   it passes, a process may still admit what a withdrawn key signed: a host
   that cannot accept that declares a small bound and meets it.

   The case has been seen to fail for each of these
   (`TestTheReplicaCaseFailsForEveryPropertyABrokenPairBreaks`, in the local
   authority's tests): against a pair that shares nothing, and against a
   pair where one process answers one thing from a stale copy, one fault a
   property, forty-one of them (a process stale only for sessions opened
   before a change, and one that serves only the sessions it opened, among
   them), with the pair that is not broken passing. Beside them, the
   fixtures a host must not get past: both forms named, neither, no bound
   on keys, a bound over the ceiling, no way to stop the first process, and
   a "replica" that is the first process over again.

   **What the replica form does not prove**, and a replica host proves
   itself:
   - a network partition between a replica and the store, or between the
     replicas: the case runs with every process able to reach the store,
     and says nothing of a process that cannot (the rule for an unreachable
     authority is `docs/invariants.md`, and is not exercised here);
   - how stale an answer may be on any surface but the four interfaces the
     case calls (`Check`, `Issue`, `Keys`, the session and installation
     calls): a hop, an edge, or a verifier that caches `Keys` or a `Check`
     within a declared freshness is held by its own cases, not this one;
   - more than two processes: two that agree say nothing of a third;
   - a group change made by the identity provider, across replicas (the
     groups cases run on one process);
   - any state a host's replicas keep in memory beside what these calls
     read, and anything under load: the case is sequential, one call at a
     time.
3. **Approved dependencies across a restart.** Held in the shared core's
   journaled store (`authority/restart_test.go`); no case of `RunProduction`
   restarts a host that holds one.
   The same holds for synthetic identities and agent tool declarations: the
   local authority's tests hold them, no shared case does.
4. **The key service.** The rotation case drives the host's hooks; that the
   signer behind them is a key service is the harness's word.
5. **The launcher binding the hop's key**, above.
