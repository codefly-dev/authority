# Hop admission v1

A Work Context authenticates an identity and capability. It does not prove that
this call passed method policy. Every protected listener must use `Verifier`
with the **actual full procedure**, its own audience, a trusted hop public key,
and an explicitly supplied atomic replay store. Metadata supplied by the caller
must never choose the expected method, audience, public key, or replay namespace.

This is a breaking replacement of the shared `hop/PROOF` protocol. There is no
legacy acceptance path. Go, Python and TypeScript consume the same signed fixture.
`workcontext.AuthenticateToken`, Python `authenticate_token` and TS
`authenticateToken` are the lower-level identity readers, not admission checks:
they do not authorize a method or consume a nonce. There is exactly **one** of
them per language. The header-taking variants are gone with the shared proof
(review r164 R4): a reader that took a call's metadata read as though it
admitted the call, and after the proof's removal it accepted any token plus a
self-computed digest, so a caller fixing a build break by deleting the proof
argument would have lost admission silently. A caller holding metadata now
extracts the bound token with `stamp.Context` / `bound_token` / `boundToken`
first, which is two visible calls and neither of them an admission.

## The method declaration

`proto/authority/hop/v1/policy.proto` is what a module marks each method it
serves with: `requires` (every action on its kind, all held) or
`any_checked_caller`, exactly one. `carries`, only beside `requires`, lists
what a call may exercise beyond what it requires: an effect the module
performs on some calls alone, on the call's own capability (a first write that
creates, and attaches to the caller's installation, the collection it writes
to). The hop requires none of it. A binding whose ceiling is derived from the
calls it names (core's module contract, `calls`) includes it, so a caller that
holds it can exercise it through that binding and one that does not is cut to
what the calls require.

## One evaluator, two points, and the probe

`go/policy` is the declaration as Go and the one evaluator of it.
`policy.Method.Unmet(holds)` lists what a call lacks; the authority's method
admission calls it with `policy.OnAnyResource` (the call holds the permission
on some resource), and a module behind the hop calls the same function with
its own answer for the resource the call names (its claims, that resource's
owner). Owner selection is that answer, not a second rule: a module names no
permission of its own. `policy.Contract` reads the declarations from the
published contract (`contract.binpb`), the artifact a delivery is read from,
and `policy.Admit` decides them for a module's test hop, so no test hop keeps
a copy of the decision or reads a generated table.

The language states conjunctions only. A binding ceiling is derived from the
calls a consumer names; a call with alternatives has no ceiling that is both
sufficient (every alternative) and least (one of them), so a method whose
handler admits "A or B" declares one of them and its handler decides that one.

`go/policy/probe` makes the call, itself. Given the server a module ships, a
connection to it, the module's directory and the name of its endpoint, and one
case per procedure, it reads the contract catalog and the contract it names
and probes every procedure the hop routes to the endpoint. The module hands in
no list of its own, and the catalog is not a way to leave one out: a procedure
the contract declares and the server registers is a finding when the catalog
does not route it. For each it first makes one call carrying no Work
Context, which must be refused: a server that answers it does not read what a
call holds. It then builds a Work Context holding exactly what the procedure
declares (one scope per permission, selected to the fixture's owner, no
wildcard), reads back what the call really carries and refuses a fixture that
holds more, invokes the procedure, and requires the call to succeed and the
case's `Shows` to find what was asked for in the answer. A `Shows` that accepts
the empty answer is itself a finding. A routed procedure with no handler
registered, with no case, or absent from the contract fails by name, and a
contract whose digest is not the catalog's is an error. What a server
registers beside its routed surface (health, reflection) is not probed: no
caller reaches it through the hop. It takes no exception list.

Its limits, which the package comment states too. It proves the declaration
sufficient, not necessary: a handler laxer than its declaration passes. Beyond
refusing an empty answer, what an answer must carry is what the case's `Shows`
asserts. A rule that is not about scopes (who the principal is, stored state,
a request field) is satisfied by the principal and resource the case picks:
those stay the handler's, named in its refusals. The control call shows the
server refuses a call with no Work Context, not that a handler's decision
reads the scopes a call carries. It does not look for deliberate forgery: a
connection that does not reach the server it was given, or a `Shows` that
refuses the empty answer once and accepts everything after. A procedure whose
correct answer is the zero value of a type that has fields has no honest
`Shows`; its case asks for something that answers with more. HTTP and OpenAPI routes are not
probed.

## Issuance and verification

After the authority's live `Check` admits the method, the hop writes its identity
metadata and signs a UTF-8 JSON array with Ed25519:

```
["codefly-hop-v1", method, audience, token_sha256_hex, nonce_hex, issued_unix, expires_unix]
```

`x-codefly-hop-proof` is unpadded canonical base64url(payload), a dot, and
unpadded canonical base64url(signature). The signature covers the original bytes,
not a parsed and re-encoded JSON object. Nonces are 32 cryptographically random
bytes; digests and nonces are lowercase hex. Unix timestamps are integral seconds.
The maximum admission lifetime is 30 seconds, capped by the Work Context expiry.
Duplicate proof, context or digest headers fail. The signing key is distinct
from the authority's Work Context key.

A two-second clock allowance (`stamp.Skew`, Python and TypeScript `SKEW`) is
applied identically in the three languages: an admission may be issued up to
that far ahead of the verifier's clock, and stays admissible until that far past
its expiry. Being issued further ahead than the allowance has its own reason,
`stamp_issued`, so a verifier running behind is not diagnosed as an expiry. The
signed span (`expires - issued`) is still capped at 30 seconds exactly, so the
allowance cannot mint a longer-lived admission. The boundary is exact in each
direction: `expires + Skew <= now` refuses, so the last admissible instant is
the second before the allowance is spent.

Every verifier takes the clock it judges those bounds on at construction —
`hop.Clock(now)` on `NewVerifier`, Python's `now=`, TypeScript's fourth
constructor argument — and a deployment passes none, so the clock is the wall
clock. It exists so a suite can state a bound at the instant it holds instead
of racing the second it runs in; nothing else may move a verifier's clock. A
window the hop would never sign is written the same way, by the hop's own
signer: `stamp.Signer.SignAt` writes the admission `Sign` writes over a window
the caller names, judging neither bound. `Sign` is what a hop calls, and keeps
its own refusals; `SignAt` is the one other place the signed payload is
written, so no suite copies it.

For gRPC and Connect, `method` is `/package.Service/Procedure`, including the
leading slash. HTTP routes use `VERB /actual/path`, not the matched route template.
The hop uses its selected generated route to distinguish Connect from ordinary
HTTP. A verifier must use the same transport's observed procedure. The audience
is the checked module principal, never an upstream address.

A REST face a module **transcodes into its gRPC or Connect listener** cannot be
admitted behind the hop. The hop signs an http route as `VERB /path`, which is
what it decided and all a published http route tells it, while the listener the
request reaches observes the full procedure; the two can never agree. A module
cannot verify at both layers either, because the second would consume the
admission nonce again and refuse as `stamp_replayed`. Signing the procedure
instead would need the published route to carry its producer's
template-to-procedure mapping, and the `hop-routes` schema has no such field.
So `routing.Validate` refuses such a composition when the hop starts
(`routing.ErrTranscodedREST`) rather than refusing every REST call at runtime.
Publish the module's HTTP face as a service of its own, or reach the procedure
through Connect, which the hop signs correctly. A module serving HTTP natively,
with no gRPC or Connect face on the same service, is unaffected.

The verifier checks the signature, method, audience, token digest and admission
window before reading authority keys. It then verifies the Work Context signature,
issuer, audience, window and attenuation, and compares identity metadata with the
claims. Advisory policy refusals cannot be signed as admission; legacy warning mode
is refused at hop startup. It atomically reserves
`codefly-hop-v1:<public-key-hex>:<nonce-hex>` as soon as the admission checks,
before the keys are read and before the request body is read, and holds the
reservation until the handler has returned. Any replay-store error refuses the
call. Invalid stamps do not reserve nonces.

The nonce is consumed for **every** stamp, including stamps on idempotent Work
Contexts. A single-use Work Context is consumed once by the hop's existing live
Check; downstream consumes the admission nonce, not that Work Context a second
time. A failed/uncertain downstream delivery burns its admission. Retry through
the hop for a fresh decision, and obtain a fresh capability if it was single-use.
A stream is admitted once before handler entry; this preserves streaming without
buffering its body. Expiry bounds starting a call, not the lifetime of its stream.
This is admission replay protection, not transactional exactly-once effects.

The window is judged exactly once, at the instant the call starts, and not again
while the admitted call runs; the reservation is taken at that instant too.
Python's and TypeScript's verifiers run before the request is read. Go's
interceptors do not: grpc-go decodes a unary request fully before it invokes
the unary interceptor, and the Connect and REST faces buffer the message too.
Judging the window there refused admissions the authority had granted to slow
uploads; consuming the nonce there let a second delivery of one admission, held
back while its body arrived, find the nonce collected after its retention and
run the handler a second time. `Verifier.StatsHandler`, installed with
`grpc.StatsHandler`, records the arrival instant when gRPC tags the call and
starts the admission check and the reservation beside it, so neither waits for
the body; the interceptor awaits them and refuses with the reason. gRPC tags
every call this way on every transport it serves: its own listener, and the
Connect listener a go-grpc module declares, which hands each call to the same
server through `grpc.Server.ServeHTTP`, where a tap handle never runs (review
r3, M1). A server that installs no handler judges and reserves when the
interceptor runs, so nothing is admitted by its absence.

A single-use admission is consumed exactly once. Its reservation is retained at
least to expiry plus the allowance, and for as long as a call holding it runs: a
store with a completion operation (Go's `hop.ReservationStore`, Python's
`ReservationStore`, TypeScript's `reserve`/`finish`) keeps it until the handler
has returned AND its retention has passed, and refuses a reservation that only
reaches it after its retention (`stamp_window`), so a delayed delivery can never
revive a collected nonce. A store with only `consume` keeps a nonce to its
retention; a consumption that completes after that retention found an evicted
nonce, not a new one, and is refused on the window. Every later delivery of the
admission is refused by name: `stamp_replayed` while the reservation is held,
`stamp_window` after. `Verify`/`verify` end the in-flight hold before returning;
a caller that runs the call's work itself holds it with `Admit` (Go) or `admit`
(Python and TypeScript) until that work has ended.

## What admitted the call: `x-codefly-hop-admitted`

No handler names a permission. The hop admits a call on its method's declaration
and stamps, beside the identity, everything the call holds once every actor has
narrowed it (the last actor's granted scopes, or the owner's when no one acts for
them), each grant with its selection:

```
x-codefly-hop-admitted = base64url_nopad( JSON [[kind, action, owner, [resource_id, ...]], ...] )
```

One entry per action of each scope; `owner` is `""` and the ids `[]` when the
scope names none (no owner and no ids is the whole kind); ids sorted; entries
sorted by kind, action, owner, ids, each once. It is written under the stamp
prefix, so a caller's value is stripped, and nothing is written on a refused
call because nothing is forwarded.

Both HTTP and gRPC remove the caller's authorization, cookies, proxy
credentials, forwarded client certificate, workload presenter, internal token
and gateway token (`hop.CallerCredentials`). They also remove `Grpc-Metadata-`
aliases for these headers, the Work Context and hop stamps before forwarding.
A module receives the checked Work Context and the hop's own stamp.
What names the caller's operation still
arrives, because modules read it to apply an effect once: `x-codefly-effect-id`,
`Idempotency-Key` and `x-codefly-operation-id`.

A verifier trusts it exactly as it trusts the stamped identity: it derives the
same entries from the Work Context it authenticated and refuses the call as
`stamp_identity` when the header is repeated or says anything else. It then
reads the method's own declaration from the contract the module serves and
hands the handler, for what the method `requires` and for what it `carries`,
the owners and resources the call holds it on (Go: `hop.Admitted(ctx)`,
`Required()`, `Carried()`). A method that requires metadata and carries content
reads `Carried()` to learn how far content reaches; a caller holding only the
required scope has no carried grant on the stamp and `Carried()` is empty.

The hop does not know a method's declaration, only the authority does, so the
stamp carries what the call holds and the verifier, in the library, reads it
against the declaration. A hop older than this key stamps none: the call is
still admitted, the module is handed no admission, and a handler that narrows
reaches nothing. The key is additive: a verifier that does not know it ignores it.

Python and TypeScript verifiers (`codefly_hop`, `work-context.ts`) do not read
the key yet. They need: decode it, compare it to the entries derived from the
authenticated claims (refuse `stamp_identity` on any difference or repeat), and
the same two readings over the module's declaration table.

## A call ends with its Work Context

`stamp.Lifetime` bounds when an admitted call may start, not how long it runs.
The hop bounds every call it forwards, on both faces, at the checked context's
expiry: a gRPC stream still open then ends `Unauthenticated` with reason
`expired`, an HTTP response still streaming is cut, and a request the module has
not answered is refused 401. The Go verifier's stream interceptor ends an
admitted stream at the same instant on its own clock, whatever its handler is
doing. A long stream is opened again on a current context, and so checked again.
Revocation inside the context's lifetime does not end a running stream.

## The hop's deadline on the authority

The hop waits `decide.CheckTimeout` (five seconds) for the authority's `Check`,
whatever deadline the caller set. A check unanswered by then fails the call
closed: `Unavailable` (503), nothing forwarded, nothing kept for the next call.

The one exception is declared, per method: a method whose policy names a
`freshness_seconds` lets the hop serve a call on an answer the authority
already admitted for that exact Work Context and method, for at most that many
seconds and never past the Work Context's expiry. Inside that bound the hop
does not ask, so an unreachable authority does not fail the call; past it, or
for a method declaring none (the default), the hop asks and an unanswered
check refuses the call as above. The hop keeps no table of freshness: it
reuses an answer for what the authority returned with it
(`CheckResponse.freshness_seconds`, `enforce.Answers`), which the host's
ceiling bounds (60 seconds unless the host sets another) and which is zero for
a single-use capability; the hop keeps nothing for one either, nothing for an
answer that names no verified Work Context or another than the one the call
presented, and never a refusal. A check that fails (`Internal`, `Unknown`, ...)
is answered `Unavailable` (503), not as the authority's refusal. No call a
kept answer serves extends it, so a revocation, a suspension and a revoked
delegation are seen within the declared seconds of the last admitted check.
Each call served this way is reported to the host (`forward.Config.Reused`)
against the decision that admitted the window.

The in-process check a module runs when no hop stands in front of it
(`libraries/authority-client/go/enforce`) is held to this hop's answers, call
for call, by `TestTheInProcessCheckDecidesWhatTheHopDecides` in
`forward`.

## Replicas and durable replay storage

A stateless signature or request digest cannot reject an identical replay. A
process-local set also fails on another replica or after restart. Therefore the
libraries require a replay-store dependency and have **no implicit memory cache**.
Go reuses Core's `workcontext.ReplayStore`; Python exposes `ReplayStore.consume`
and `consume_async`; TS exposes `ReplayStore.consume`. Python and TS adapters
raise the exported `Replayed` error for duplicate nonces (Go uses Core
`ErrReplayed`); other failures report store unavailability without leaking backend errors. Consumption must be atomic
across every listener accepting the same signing key and audience, fail closed on outage, and
be durable before it returns. A backend may retain entries longer than expiry.
It must not evict an entry while any verifier can still accept it: account for
clock differences and prevent clock rollback. Synchronize deployment clocks.

`replaypg.New` is the adapter to prefer: a module's own Postgres, where
`INSERT ... ON CONFLICT (nonce) DO NOTHING` over a primary key is the atomic
reservation, conditioned on the retention not having passed by the database's
clock, and the database is already shared by every replica. Its `active` column
marks a running call, for diagnosis; `Collect` removes every reservation more
than `replaypg.CollectMargin` (a minute) past its retention by the database's
clock, running or not, because `Reserve` refuses any reservation past it on that
clock, so a holder that crashed before finishing leaves no permanent row. The
margin is what makes that refusal hold under concurrency: `Reserve`'s clock
check and its insert are one statement but not one instant, and a collection
removing a row the moment its retention passed could commit between them and
let the insert revive the nonce. Codefly
delivers a store, so this needs nothing the platform cannot provide.
`replaypg.Migration` is the table, `Collect` removes reservations a margin past
their retention, and the console composes exactly this
(`modules/console/services/store`).

Outside a local run, `NewVerifier` now **refuses** a store that does not declare
itself the shared one (`hop.ErrReplayStoreNotShared`), rather than leaving the
rule to documentation; Python and TypeScript refuse it the same way
(`replay_store_not_shared`), reading a store's `shared` attribute. Core's
in-memory store and `hoptest.Replay` never declare it, so a laptop and a test
keep working while a deployment cannot quietly run per-replica.
`CODEFLY__ENVIRONMENT` decides which run this is: only the name exactly `local`
is a local run. An unset or empty environment, and any other name beginning
with `local`, is not.

`hop.FileReplayStore` implements this contract for a shared durable filesystem
with atomic exclusive creation and file/directory fsync. Nothing in the library
can tell whether the directory it is given is genuinely shared: an absolute path
to per-pod storage (`/tmp`, an `emptyDir`) looks exactly the same, and a
per-replica store lets a captured admission replay once per replica inside its
window. So `NewFileReplayStore` does not declare itself shared and is refused
outside a local run; an operator who knows the mount is one durable volume every
replica shares says so with `NewSharedFileReplayStore`, which is an assertion
about the deployment, not a check. All replicas for an audience must mount the
same directory; per-pod ephemeral storage is not suitable. Reservations
survive process restart and are never automatically removed. An incomplete
reservation is retained after a crash. Operators may collect complete expired
records only once every verifier's clock has passed the recorded expiry; never
collect incomplete records while their key remains trusted. Monitor volume space;
full or unavailable storage refuses admission. Isolate each audience's volume
from other workloads: an unrelated workload must not be able to remove or edit
reservations. Remote adapters likewise expose atomic reservation, not caller-
controlled deletion. Protect the signing seed from every consumer, including
through filesystem and process isolation in local deployments. Other hosts can supply their
existing durable replay implementation through the same Core contract. The
in-memory implementation used in tests is not a replicated deployment backend.

## Codefly delivery and migration

Generate the signing seed with Codefly, scoped to the hop service:

```
codefly config generate hop-signing SEED --service authority/hop
```

The hop reads `Secret("hop-signing", "SEED")`: a 32-byte hex seed, never the old
workspace `hop/PROOF`. Do not deliver the seed to a consumer or derive it from a
previously shared proof.

### Delivering the verification key

**The authority publishes it in `Keys`** (`codefly.dev/authority@0.3.2`):
`KeysResponse.admission_keys`, each with `purpose` `hop-admission`, beside the
Work Context keys in `keys` (purpose `work-context`). A verifier (Go, Python,
TypeScript) takes them from the `Keys` read it already makes, caches and
refreshes with a fail-closed staleness policy, so no consumer is configured with
a hop key and none can drift from the seed. They are a field of their own, so a
verifier that reads `keys` alone (an earlier release, or the JSON Web Key Set)
never trusts a hop key to sign a Work Context, and each verifier uses a key for
its own purpose only. **The hop registers its key** with the authority
(`RegisterAdmissionKey`, `codefly.dev/authority@0.3.3`, through
`hop.Registration`): it presents the public half under its own workload
credential, and the authority refuses any other workload by name. Since
`codefly.dev/authority@0.3.4` the authority pins one key per hop instance:
this hop's first registration (at boot) binds its key to its instance, the same
key renews, and a captured credential cannot replace or add a key for that
instance while the registration holds. A captured credential used before the
instance's first registration, or after an authority restart before the next
renewal, would pin its own key instead; the hop's registration is then refused
by name and logged. Each registration also carries a fresh proof signed by the
admission key over that credential, the key and the audience the credential
names (`stamp.ProveRegistration`); the authority refuses a stale, replayed or
retargeted proof, and a hop outside its own trust domain. The proof shows
possession of the key registered, not that the registrant is the hop. A rotated
seed is registered by a new hop instance; under the same instance (a hop
restarted within one run keeps its instance) it is refused until the previous
key's lease lapses, at most `AdmissionLease`, and the hop's retries then register it. The hop logs the published key by its id. A registration
lapses after `AdmissionLease` unless renewed, and the hop renews it while it runs,
so a restarted authority learns the key again at the next renewal and a key no
running hop signs with is withdrawn. The seed never leaves the hop. A run with no
hop publishes none, and an authority that publishes none leaves every admission
refused as `keys_unavailable`, with `ErrNoAdmissionKeys`/`NoAdmissionKeys` in the
module's key error saying why. A verifier whose last read published no admission
key (it read before the hop registered) reads again on the next call or
readiness check, at most once per `keyRetry`, so it admits within seconds of the
registration rather than after the five-minute key age.

Every published admission key is trusted, so a rotation overlaps: the authority
publishes the new key beside the retiring one, then the hop signs with the new
one, then the retiring key is withdrawn. A well-formed stamp signed by no
admission key the verifier holds waits for the key read already running, if
one is, and otherwise starts one, at most once per `signerRetry` (10 s) for
every such stamp together; judged again on what that read published, a key
still unpublished is refused as `stamp_proof`. A caller without an admission
therefore cannot drive the authority's keys past one read per `signerRetry`,
and a hop that signs with a freshly registered key, as a restarted gateway
does, is admitted on its first call. A waiting call is still unauthenticated
and is held at most until the read's own timeout (5 s); a Python module serving
with the sync verifier holds a worker thread per waiting call, so the async
one suits a small thread pool. Each verifier logs the re-reads it starts, never
a header, key or token. Publish a rotated key at least the
five-minute key age before the hop signs with it, so that no stamp waits on a
read: start a
hop with the new seed (it registers its key at boot) that long before calls are
routed to it, while a hop with the retiring seed keeps renewing the retiring
key; the retiring key lapses `AdmissionLease` after the last hop signing with
it stops.

**A withdrawn admission key stops admitting promptly.** In all three verifiers
the admission keys are held to shorter bounds than the Work Context keys. Read
more than 10 s ago (`admissionMaxAge` / `ADMISSION_MAX_AGE`), they are read
again on the next well-formed stamp or readiness poll, at most once per 10 s,
and used while that read runs: a key the authority no longer publishes admits
nothing once it lands. Not confirmed for 2 minutes (`admissionStale` /
`ADMISSION_STALE`, re-reads failing), they admit nothing at all: a well-formed
stamp waits for the read and is refused as `keys_unavailable` if it fails. So a
withdrawal is honoured in about ten seconds with the authority reachable and
in two minutes at most without it, where it was five and fifteen. A caller
without a well-formed admission still drives no key read. The Work Context
keys keep their bounds (5 and 15 minutes). There is no revocation message: the
authority withdraws a key by no longer publishing it.

Accounts implements registration and publication in its host adapter and key
store. That source implementation does not establish adoption in a particular
running cell.

The Go registration owner exposes an acknowledged publication lease.
`Registration.Start(ctx)` updates it on every successful renewal, independently
of the deduplicated Report log. It validates the acknowledged key ID, public
bytes, algorithm, purpose and future deadline. Failed renewals do not extend a
prior lease; exact expiry, cancellation and Close make it unready. The shared
Go `forward.New` consumes that one lease for both forwarding faces and exposes
`Front.Ready` for host health. Initial registration failure is retried while
the faces refuse unavailable. Entry and final pre-sign checks gate admission;
the final check does not reserve the lease through signing or I/O.

This is publication readiness only. It does not change the five-minute
prepublication rule above, repair signing-key lifetime across reloads, or
establish that a consumer's generated health endpoint uses the gate. Hosts
must adopt the predicate in their existing readiness integration. Close stops
renewal, not publication in the authority's store.

`hop-verification/REPLAY_DIRECTORY` is gone. Reservations live in the consumer's
own store (above), because Codefly delivers a store and does not deliver a
shared volume. No address, seed, key or store connection is hard-coded. Python
hosts use the public async `codefly_hop.replaypg.Store(pool)` over their own
Postgres ([Python client](../authority-client/python/README.md#async-postgres-admission-storage));
its schema and collection margin match Go. The service supplies its pool and
schedules collection; the adapter does not block the event loop. Node hosts
supply their shared durable replay adapter. Readiness continues to check authority
key availability; deployment health should also check its replay store.

In Go, Python and TypeScript, the verifier's `Ready()` / `ready()` requires fresh
Work Context trust and, for an admitting verifier, at least one usable published
admission key. An initially absent or
successfully observed last-key withdrawal makes it unready; failed refreshes
retain the last usable cache through its existing freshness limit. Token-only
verifiers need no admission key and still refuse stamped calls. Readiness polls
drive nonblocking, rate-limited refresh and recovery without business traffic.
This is key readiness, not a replay-store probe or an aggregate service-health
result.

Upgrade the hop and consumers together and remove delivery of `hop/PROOF`.
Downstream repositories must pin this breaking version and pass their actual
procedure into `Verify`/`verify`; no method-less overload remains.

### Restarting the local issuer

The [local host](../../docs/production-profile.md) creates a fresh Work
Context signing key on restart, even with `DURABILITY=store`. A module can
still report ready with a recent snapshot of the previous keys. A successful
`Keys` call to the replacement issuer proves only that the issuer can answer.
It does not show which publication each module has observed.

If the first stamped request arrives inside the ten-second key refresh
interval, the Go verifier can refuse it as `unknown_key`. The stamp may
still be valid because the hop admission key survived. The separate refresh
for an unknown admission signer does not cover that case. Keep the first
request as the recovery check. A later successful request measures eventual
recovery. See [the rotation test](go/fixture_test.go).

A failed key read also starts the retry interval. The Go regression
[`TestReadyRecoversIssuerReplacementAfterFailedPoll`](go/readiness_test.go)
uses a clock to cover that window without sending a warmup request. It
checks that the next eligible readiness poll installs the replacement
publication, then the first stamped call succeeds and a token signed by
the withdrawn key is refused. The test observes completion inside the
verifier. A coordinator cannot infer that completion from elapsed time.

### Adoption order

The hop stops writing the shared proof the moment this lands, so every module
behind a hop is refused until it adopts. The order is therefore fixed, and
nothing in this repository can sequence it:

1. `module-document-store` and `module-record-store` adopt the signed admission
   and release. Both are pinned by the authority playground
   (`playground/workspace.codefly.yaml`, documents 0.1.13 and records 0.5.0) and
   both still verify the shared proof, so calls through the hop to them are
   refused until those releases exist and the playground repins them.
2. `accounts` publishes the hop's admission key through `Keys`
   (`admission_keys`, above). Until it does, modules on a cell refuse every
   admission as `keys_unavailable`; nothing is configured by hand.
3. This repository's hop and console upgrade together, and `hop/PROOF`
   delivery is removed.

A composition that upgrades the hop before step 1 keeps serving the console,
whose verifier is in this repository and upgrades with it, and refuses
documents and records. The regression
suite covers the read-to-delete and zero-scope fabricated-stamp probes from the
two independent reviews, cross-audience use, repeated and concurrent admission,
expiry, duplicate headers, store failure, and cross-instance durable reservations.

## Conformance

The admission path is a conformance target of its own,
[`libraries/conformance/hop/go`](../conformance/hop/go/README.md): one
contract (this document), N verifiers, one suite. `hopconformance.Run` drives
the behavioural cases against a Go verifier over `hoptest`;
`libraries/authority-client/testdata/stamps.json`, written by
`go/vectors_test.go` and regenerated with `-update-vectors`, carries the signed
admissions on the wire with the verdict Go, Python and TypeScript must each
reach at a fixed clock, beside the bare-token `vectors.json`. `testdata/stamped.json`
remains the one forwarded call every language reads as Go wrote it; the
vectors derive from it. A verifier in a new language, or a second hop, is proved
by that target, and a case is never loosened so that an implementation passes.
