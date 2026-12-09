# The production host profile

What a host that serves real people adds to the interfaces every host serves.
The local authority is fixtures and a process's memory by design; this is the
list of what that design leaves out, each with the code that states it and the
conformance case that holds a host to it.

Status, 8 December 2026: the profile and its three cases are in this
repository and the local authority passes them when booted on state that
outlives it. No deployed host has run them yet. What is not yet held by any
case is listed [at the end](#what-is-required-and-not-yet-held-by-a-case).

| A production host must | Where it is stated | Case |
|---|---|---|
| sign people in through a real identity provider | [Sign-in](#sign-in-a-real-identity-provider-behind-the-session-interface) | none yet |
| issue Work Contexts, signed by keys held in a key service | [Tokens and keys](#tokens-and-keys) | rotation |
| publish the next, current and previous key versions through `Keys` | `authority.Keyring` | rotation |
| keep installations and what they own across a restart | [Durable state](#durable-state) | restart |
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
key service's record.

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

**The state after a restart is the state before it.** The fixture seeds an
empty store, once. The process that starts next loads the fixture and the
composition again, as every start does, and over a seeded store that load
writes nothing: it reads from the fixture only what the store does not hold
(sign-in tokens, display names, which group feeds which team). A role an
administrator revoked, an installation they uninstalled, a team a person left
and a person who left the organisation are as they were left, and a fixture
installation or seat is made once for the store's whole life. The price is
stated: a fixture edited after the store was seeded adds no person, team or
delegation to it; a changed fixture is a new store.

**One process serves the store.** It is a single-process store, and it holds
itself to that:

- the process takes a PostgreSQL session advisory lock when it opens and
  keeps it on a connection of its own. A second process is refused before it
  serves anything (`memstore.ErrJournalHeld`);
- every commit goes through that one session and replaces the image only
  over the sequence before it, so a process whose session is gone commits
  nothing;
- the holder asks the server every second that its session still holds. When
  the answer does not come it stops: it issues nothing, admits nothing
  (`memstore.ErrStopped`), and the process ends, so the one its supervisor
  starts next opens on the store again. A process that finds the store was
  not given up in order waits five seconds before it serves, longer than the
  earlier one takes to notice;
- a commit whose acknowledgement was lost is read back before anything else
  is served: applied, it stands; not applied, it did not happen; unreadable,
  the process stops and ends as above. So a revocation is never the write
  that stays refused: either it is made, or the process that could not make
  it is gone and the next one makes it.

What this does not exclude: a process paused whole (a suspended laptop, a
stopped container) for longer than the five seconds, between reading its
memory and answering, while its session was ended and another process
started. A host that cannot accept that runs replicas over a store they
share and holds it to `storetest`, as Accounts does; this store makes the
reference host restartable and is not that one.

What is still a run's own, with either setting: the signing key (so
capabilities issued before a local restart are refused after it, which fails
closed), the open sessions (people sign in again), and the signed delivery
records: the run delivers each module's manifest again, which the core reads
as a replay of the generation it holds.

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
by a launcher older than the binding keeps registering; for it the window
stands, except that `DURABILITY=store` now holds the pin across an authority
restart. `REQUIRE_BOUND_ADMISSION_KEY=true` refuses an unbound credential
outright. **A production host sets it.**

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
  as the host last verified them. Never a claim a caller sends;
- `GroupTeams` maps group to team. A team some group feeds holds exactly the
  people a feeding group holds; a team no group feeds is the directory's own
  and is never touched;
- `Service.ApplyVerifiedGroups` decides a person's teams
  (`TeamsFromGroups`), has the host's directory record them
  (`MemberDirectory`) and moves the person's epoch, journaled
  (`team.groups_applied`). If the epoch cannot be moved the directory is put
  back, so membership and revocation move together.

So **a person removed from a group loses the team's roles on the next check
after the host learned of it**. How soon the host learns is the host's:
provisioning events deliver it at once; a host that only reads groups at
sign-in learns at the next sign-in, and must say so. A source that cannot
answer changes nothing: an unreachable provider removes nobody.

The local authority's fixture stands in for the provider (`groups:` in a
fixture, `state.SetGroupMember` as the provider changing one). Its own
membership calls refuse a group-fed team.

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
2. **Replicas.** The restart cases prove one process over its store, and that
   a second one is refused. That a replay store and a state store are shared
   by replicas is proved for the hop (`libraries/conformance/hop/go`) and not
   for the authority.
3. **Approved dependencies across a restart.** Held in the shared core's
   journaled store (`authority/restart_test.go`); no case of `RunProduction`
   restarts a host that holds one.
4. **The key service.** The rotation case drives the host's hooks; that the
   signer behind them is a key service is the harness's word.
5. **The launcher binding the hop's key**, above.
