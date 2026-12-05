# Authority TypeScript client

Codefly generates the RPC bindings exported by `@codefly-dev/authority-client`.
The handwritten module side has a separate public export. A module builds one
`Verifier` at startup from the generated client of the authority interface it
depends on:

```ts
import { Unauthenticated, Verifier } from '@codefly-dev/authority-client/work-context';

const verifier = new Verifier(createClient(AuthorityService, transport), audience, sharedReplayStore);  // the hop's key comes from Keys
const id = await verifier.verify(requestHeaders, fullProcedure);   // throws Unauthenticated, naming why
await verifier.admit(requestHeaders, fullProcedure, async id => handle(id));  // holds the single-use reservation while handle runs
id.tenant; id.scopes; id.claims.allows(resourceKind, action, exactResourceID);
```

### Narrowing without naming a permission

The hop stamps what admitted the call (`x-codefly-hop-admitted`); the verifier
holds that stamp to the authenticated Work Context (any difference, or a repeat,
is refused as `stamp_identity`) and reads it over the declarations the module
hands it. It is the Go library's `hop.Admitted`, held to it reading for reading
by `testdata/stamps.json`:

```ts
import { Verifier, admitted } from '@codefly-dev/authority-client/work-context';

const declared = { '/records.v1.Records/Content': {
  requires: [{ kind: 'records.records', action: 'read' }], carries: [{ kind: 'records.records', action: 'read_content' }] } };
const verifier = new Verifier(client, audience, store, undefined, undefined, declared);  // an HTTP route is keyed "GET /v1/records/{id}"

const read = admitted(id);                // selects nothing when the hop stamped none (id.admitted is undefined)
const owners = read.required().owners();  // owners on which the call holds all the method requires
const content = read.carried();           // how far what the method carries reaches; empty() if not held
content.allows(row.owner, row.id);        // one stored resource
```

`required()` is the intersection, across the permissions the method requires, of
where the call holds each. `required().whole()` is a grant that selects no
owner; a module whose resources have owners reads `requiredOwnerSelected()` (and
`carriedOwnerSelected()`), where a grant that selects no owner is dropped and
lends nothing to one that does. `named()` lists named
resources and `each()` every declared permission with its own selection.
`apart()` is the hop's refusal as the module reads it: every permission the
method requires is held, on owners sharing none. The hop forwards no such call;
`required()` reaches nothing for one either way. A test
builds one with `admissionOf(declared, method, grants)`. This verifier reads no
protobuf descriptor: a method missing from the table reads as undeclared and
selects nothing.

It is the Go library's `hop.Verifier`: the signed method, audience, token digest and admission window first, then
the keys read through `Keys` (re-read on an unknown key at most every 10 s, once
on a stamp signed by no admission key held at most every 10 s for all such stamps
together, such a stamp waiting instead for a read already running (still
unauthenticated, and held at most until that read's 5 s timeout), each re-read
it starts logged with `console.info`, and when older than 5 minutes (the admission keys after 10 s, and unconfirmed for 2 minutes they admit nothing: [a withdrawn key](../../hop/README.md)), on a read of its own bounded by 5 s; stale after 15
minutes, when a call waits for the re-read as it does on an unknown key), then
`authenticateToken`, the one identity reader (a caller holding headers extracts
the bound token with `boundToken` first): Core's decode path (size, the
contract's `buf.validate`
rules run by protovalidate, unknown fields, canonical encoding, lifetime), the
issuer, the key (never Core's public conformance key), the Ed25519 signature,
the audience, the window (both ends stated; not-before and expiry within the
skew; then the issued-at present, not before not-before, before expiry and not
after now plus the skew, each `malformed` as Go reports it), and attenuation
and grant shape, as of Core v0.19.19. Who the call is for comes from the
claims; a stamp that disagrees is refused. The shared
`../testdata/vectors.json`, written by Go against the Core it pins, holds each
of these rules to Go's verdict; the rules are restated rather than shared, so a
rule Core adds later is held only once a vector is written for it. A
read's own failure is kept in `verifier.keysError` for logs, never sent to a
caller. **Readiness uses `verifier.ready()`**: true while trusted keys are held,
through failed re-reads inside the 15-minute window; false before the first read
or once they are stale. A verifier that admits calls (built with a replay store)
is also unready while it holds no published hop admission key, as Go's `Ready()`
is: keys that read but publish none would refuse every call. A token-only
verifier needs none. It also starts the same rate-limited, non-blocking
re-read a call would, so an unready replica recovers and an idle one never goes
stale. Never gate readiness on `keysError`. Before reading the keys, it reserves
the nonce through the required durable replay store shared across replicas, and
outside the run named exactly `local` the constructor refuses a store whose
`shared` is not true (`replay_store_not_shared`). See the [admission
protocol](../../hop/README.md).

`tests/stamps.test.mjs` replays the hop conformance target's wire vectors
(`../testdata/stamps.json`, written by Go): every signed admission there must
reach Go's verdict, for the same reason, reading the same identity. The target,
its cases and the gaps it states are in
[`libraries/conformance/hop/go`](../../conformance/hop/go/README.md). The gap
stated for TypeScript: this package ships no durable replay store, so its
single-use admission is proved for the verifier's logic on an in-memory store,
and a Node host supplies the store every replica shares (`reserve`/`finish`/
`consume`, `shared: true`); Go and Python prove the durable contract over
Postgres.

`claims.scopes` contains frozen copies of the final actor's grants, or the owner's
when no actor exists. Each scope is evaluated independently; an omitted resource
ID asks for the whole kind; no wildcard or admin implication occurs.

Run `npm ci --ignore-scripts` and `npm test`. Tests import the built public package
exports, including the generated schema. No running SaaS, service or provider is
needed. Test signatures and fixed-clock fixtures are not live credentials.

The generator owns `src/`, including its index. The helper lives at the package
root; preserved `package.json`/`tsconfig.json` scaffolds export and compile it
alongside generated bindings. Never edit the generated index to add this helper.


Bare tokens returned by Issue can be authenticated without manufacturing a hop
stamp: Go `Verifier.VerifyToken(ctx, token)`, Python `verify_token(token)` /
`verify_token_async(token)`, TypeScript `verifyToken(token)`. These reuse the
stamped path's published-key cache, including waiting for stale-key refresh and
refusing failed refreshes. They check signature, issuer, audience, validity and
claim structure. They do not prove hop admission, live revocation, method policy,
or single-use consumption; retain those checks where required.

Verifier failures expose fixed caller-safe reason codes and text. Go callers use
`errors.As(err, &reason)` with `hop.Reason` (`Code()` / `Text()`); Python and
TypeScript `Unauthenticated` expose `code` and `text`, with exported `Reason`
values. These errors never retain underlying key-source errors or claim values.
`KeysError` / `keys_error` / `keysError` is a separate internal diagnostic, not a
caller response. Unknown future Core diagnostic categories remain refused.

Admission refusals carry their own codes, in the same scheme: `stamp_proof` (no
admission signed for this call), `stamp_token`, `stamp_digest`, `stamp_method`,
`stamp_audience`, `stamp_window`, `stamp_advisory`, `stamp_replayed` and
`stamp_store`. Each names no proof, token, digest, nonce or claim.

Processes that receive only Issue responses use Go `NewTokenVerifier`, or omit
`replay` when constructing the Python/TypeScript `Verifier`. They still
authenticate bare tokens against published Keys. They admit no stamped call:
without a shared replay store an admission cannot be consumed once, so `verify`
refuses with `configuration`. A process that receives hop calls supplies one;
the hop's admission keys come from the same Keys read, never from configuration.

### Browser session at the local authority edge

A page can import `currentEdgeSession`, `endEdgeSession`, and
`edgeSignInLocation` from `@codefly-dev/authority-client/edge-session`.
The browser sends its same-origin cookie. A session lookup returns the
person, organization, installations, and the edge's reasons for refusing
individual installations. It returns `null` on an unauthenticated response
and propagates the edge's explanation when the authority is unavailable.
