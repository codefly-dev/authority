# Generated-input testing

Fixed vectors hold a verifier to the cases someone thought of. The tests here
hold it to inputs nobody wrote: fuzz targets on every parser of bytes a caller
controls, laws of the scope algebra on generated scopes, production decisions
compared with references written over plain sets, and negative vectors on
which Ed25519 libraries disagree and every reader here does not.

The defects these tests found are fixed, each with the test that found it
turned into one that asserts the right behaviour, and its minimised input
kept as a seed. No test here asserts that a defect is present.

Nothing here is a separate job. Every fuzz target and every property runs in
`go test` (and so in `go.yml`, `make unit` and the shard script) on its seeds:
a seed corpus, a seeded pseudo-random run, or both. Fuzzing for longer is a
command you run.

## What is held

| Where | Target or test | What it holds |
|---|---|---|
| `libraries/authority-client/go/workcontext` | `FuzzAuthenticateToken`, `FuzzEditedSignedToken`, `TestEverySingleByteEditOfASignedTokenIsRefused` | No input panics. A token that decodes is its own canonical spelling: its payload is the deterministic encoding of the claims it decodes to, both segments canonical base64url. A token that authenticates is one the authority signed, its signature verifies over the presented bytes, and the claims handed back re-encode to those bytes. Every single-byte edit of a signed token is refused. |
| same | `TestATokenOverTheSizeBoundIsRefusedWhateverItSays`, `TestAnOversizedTokenIsRefusedBeforeAnyWorkThatGrowsWithIt` | Core's `MaxTokenSize`: a token over it is refused whatever it says, by `AuthenticateToken`, `Decode`, `Inspect` and `Verify`, and before any work that grows with the token. |
| same | `FuzzCoreVerify`, `TestEverySingleByteEditOfAVerifiedTokenIsRefused` | The same, for Core's full `Verifier` (the check an authority runs on a presented parent), with the fixtures' live state. |
| same | `FuzzAllowsAgainstTheReference`, `TestAllowsMatchesTheReferenceOnGeneratedCapabilities` | `Claims.AllowsOwned`, `Claims.Allows`, Core's `ScopeContained` and `ScopesAttenuate` answer as the reference `mayPerform` does, for every request of a small universe on generated grants. |
| `libraries/authority-client/go/stamp` | `FuzzCheck`, `FuzzCheckRegistration`, `TestEverySingleByteEditOfAnAdmittedProofIsRefused` | No input panics. Only the proof the hop signed is admitted, only beside its token, under either digest header. A refusal carries a reason and no call. |
| `libraries/hop/go` | `FuzzVerifyStampedCall`, `TestEverySingleByteEditOfAStampedCallIsRefused` | A call from the shared stamp vectors is admitted as stamped and refused with any one header's value edited (the one exception, by design, is `x-codefly-hop-admitted` absent). |
| same | `FuzzGrantsOf`, `FuzzCredentialAudience` | Decoding never panics; decoded grants encode to one canonical value that decodes to itself. |
| same | `FuzzAdmissionAgainstTheReference`, `TestAdmissionMatchesTheReferenceOnGeneratedCalls` | `Admission.Required`, `Carried`, their owner-selected forms and `Whole` answer as "every declared permission is held by some grant" does. |
| `libraries/hop/go/routing` | `FuzzRouteMatches`, `TestRouteMatchesAgreesWithTheTemplatesMeaningOnGeneratedRoutes`, `TestATemplateOutsideTheGrammarIsRefusedAndMatchesNothing`, `TestRouteMatchingIsLinearInItsInput`, `FuzzCanonicalPath`, `FuzzDecodeRouting` | `CheckTemplate` admits exactly the templates of the grammar, as a regular expression written from the grammar says; on those, the matcher agrees with a second regular expression built from the template; a template outside the grammar matches nothing; a non-canonical path never matches; matching is linear (the timing guard); a decoded snapshot is valid, publishes only routes inside the grammar, round trips, and resolves a call only to an endpoint of the audience asked for that publishes a matching route. |
| `libraries/authority-client/testdata/templates.json` | written by `routing.TestTheSharedTemplateVectorsAreThisMatchersVerdicts`, replayed by `enforce`, the Python client and the TypeScript client; `routing.TestBothProfilesReadARouteTemplateTheSameWay` | The four copies of the route grammar and matcher (the hop's, the in-process enforcer's, Python's, TypeScript's) reach one verdict on 340 templates and 915 paths; the two Go copies also on 50000 generated pairs, with the same refusal text. |
| `libraries/solutionhost/go` | `FuzzParseManifest`, `FuzzVerifiedPayload`, `FuzzParseFrontend`, `FuzzVerifyDelivered`, `TestEverySingleByteEditOfASignedDocumentIsRefused` | No input panics. A manifest that parses has one canonical encoding, a fixed point. A verified payload is its document's canonical bytes and is one document kind. A carrier that verifies carries a payload the pinned key signed; an edit of the document, the payload, the signature, the payload type or the key id is refused. |
| `libraries/solutionhost/go/workloadidentity/native` | `FuzzAttest`, `TestEverySingleByteEditOfANativeCredentialIsRefused`, `TestACredentialLivingLongerThanTheBoundIsRejected` | Only the credential the launcher issued attests, in the one spelling it was issued in, for its audience, and only while it lives no longer than `MaxCredentialLifetime` (twice the 600 s a launcher issues), from the earlier of its issued-at and not-before to its expiry. |
| `libraries/authority-core/go/scope` | `FuzzScopeLaws`, `TestScopeLawsOnGeneratedScopes` | The laws listed in `scope/laws_test.go`: `Intersect` is commutative and idempotent row for row (`Intersect(a, a)` is `Normalize(a)`), associative, the greatest lower bound and monotone; `Attenuates` is a preorder and holds exactly when the meet is the narrower side in meaning, and row for row as far as that can hold (below); `Normalize` keeps the meaning and is a sorted normal form of the rows it is given; `Owned` refuses a row another owner holds and otherwise only narrows; `Constrain` and `Project` never widen; along a generated chain every hop is within every ancestor's limits; the issuer's `Attenuates` and the verifier's `ScopesAttenuate` agree. |
| `libraries/authority-client/testdata/vectors.json` | the `Ed25519: ...` and `protobuf ...` rows, replayed by the Go, Python and TypeScript readers | Twenty-one negative vectors every reader refuses, for the reason each names, and one every reader accepts (a mixed-order key). No reader is excused from any. |
| `libraries/delivery/go/ed25519strict` | `FuzzVerify`, and the tests beside it | The one Ed25519 check of the Go code. What verifies strictly verifies under `crypto/ed25519`, under a key the key check admits; no point of small order verifies as a key or as R; every non-canonical encoding and every small-order point is refused, exhaustively. |
| `tools/packagegate` | `TestEd25519IsVerifiedThroughOneCheckedFunctionPerLanguage` | No shipped Go, Python or TypeScript file calls its Ed25519 library's verification except the one checked function of its language. |

No property-testing library is used. The generators read a byte string, so the
same body serves a seeded run in `go test` and Go's native fuzzer, which
minimises a failing input itself. `testing/quick` cannot generate a protobuf
message without a hand-written generator, which is the one written here, and
`pgregory.net/rapid` would be a new dependency of every module it touched.

## Fuzzing for longer

One target per invocation, from the module's directory:

```sh
cd libraries/authority-client/go
go test ./workcontext -run '^$' -fuzz '^FuzzAuthenticateToken$' -fuzztime 10m
```

`-run '^$'` skips the ordinary tests; `-fuzztime` is how long to run; add
`-parallel N` to bound the workers. The package and target names are in the
table above.

A failure writes the minimised input under the package's
`testdata/fuzz/<Target>/`. Commit that file: `go test` then runs it as a seed
for ever. Fix the defect, or, where the fault was the property's, fix the
property and keep the seed. Two such seeds are committed.

## A fuzz target per finding

After each fix the targets that read the changed code were run again, three
minutes each on four workers, none left failing: `FuzzVerify` (22.9 M
executions), `FuzzAuthenticateToken` (5.4 M), `FuzzEditedSignedToken`
(4.6 M), `FuzzCoreVerify` (5.0 M), `FuzzCheck` (7.1 M),
`FuzzCheckRegistration` (17.4 M), `FuzzGrantsOf` (4.1 M),
`FuzzCredentialAudience` (3.5 M), `FuzzVerifyStampedCall` (1.0 M),
`FuzzRouteMatches` (3.8 M), `FuzzDecodeRouting` (5.4 M), `FuzzCanonicalPath`
(4.6 M), `FuzzScopeLaws` (2.9 M), `FuzzAttest` (15.4 M), `FuzzVerifyDelivered`
(2.5 M), `FuzzVerifiedPayload` (3.0 M), `FuzzParseManifest` (1.1 M).
`FuzzParseFrontend`, `FuzzAllowsAgainstTheReference` and
`FuzzAdmissionAgainstTheReference` read nothing that changed and were not
run again.

## The scope algebra, row for row

`Intersect` used to write out rows it manufactured itself beside the wider
rows of its own result that cover them (an owner-blind `read` meeting an
owner's any-action row is that owner's `read`, written beside the owner-blind
`read` it was cut from). It no longer does, so `Intersect(a, a)` is
`Normalize(a)` row for row, and a meet meets itself as itself.

"`Attenuates(a, b)` iff `Intersect(a, b)` is `Normalize(a)`" holds in meaning
for every `a` and `b`, and cannot hold row for row for every `a` and `b`:
`[k * {x}]` and `[k *,read {x}]` are each within the other and have different
normal forms, so a meet that is commutative row for row cannot equal both
(`scope.TestTheMeetIsNotAlwaysTheNarrowerSideRowForRow`). The one way out is
a `Normalize` that drops a row a wider row covers, and those rows are read:
a decision's owner link is proven by a call arriving with a scope selected to
its installation beside the owner-blind one, and Core's verifier reads
actions literally. Two tests of the authority fail under such a `Normalize`
(they are named in that test), so it is not done. What holds row for row,
for every generated `a` and `b`:

- a meet equal to `Normalize(a)` proves `a` is within `b`;
- when `a` is within `b`, every row of the meet is a row of `a` or of `b`, at
  that row's own kind, owner and action, selecting no more than they do;
- when `a` is within `b` and `b` holds no row of its own inside `a`, the meet
  is `Normalize(a)`.

Neither caller that compares with `scope.Same` compares an `Intersect`
result: `issue.go` compares an agent's cut (a filter of actions) with what
was cut, and `decide/dependency.go` compares `DependencyCarried` (a filter of
kinds, normalized) with the declaration. No decision of theirs changes.

## One Ed25519 rule, three readers

The Ed25519 vectors used to record a disagreement: on five of them Go
(`crypto/ed25519`) and Python (`cryptography`) accepted and TypeScript (Node's
OpenSSL) refused. Each language now has one checked function, and nothing
else verifies Ed25519 (the package gate holds that):

| Language | The checked function | Where a key is checked as it enters |
|---|---|---|
| Go | `ed25519strict.Verify`, `ed25519strict.CheckPublicKey` (`libraries/delivery/go/ed25519strict`) | `keyset.TrustFromKeys`, `workcontext.AuthenticateToken` (`CheckKeys`), the hop verifier's read of `admission_keys`, `stamp.CheckRegistration`, the local authority's `RegisterAdmissionKey`, `solutionhost.NewPinnedKeySet`, the local delivery policy's signers, the native anchor and the key a native credential binds, the authority service's verifier |
| Python | `ed25519_strict.verify`, `check_public_key` | `Trust`, `Trust.from_keys`, `codefly_hop.call.admission_keys` |
| TypeScript | `strictVerify`, `checkPublicKey` (`ed25519-strict.ts`) | `trustFromKeys`, `authenticateToken`, `admissionKeys` |

The rule, the same in the three: a public key is 32 bytes, the canonical
encoding of a point on the curve, and not one of the eight points of small
order; a signature's R is a canonical encoding and not of small order, its S
below the group order; the equation is the cofactorless one. A key refused
where it enters is `invalid_key`; a signature is `signature`.

The Work Context codec is the pinned `github.com/codefly-dev/core`
(`workcontext`), which verifies with `crypto/ed25519` and checks a key's
length alone. This repository asks the strict rule at each of its entry
points to that codec: `workcontext.CheckKeys` before a key set is handed to
it, `workcontext.CheckSignature` beside its verdict. A caller that uses
Core's `Verifier`, `Inspector` or `Authenticator` directly is not covered.

What each library answers ALONE on each vector (Go 1.27.4, `cryptography`
51.0.1, Node 26.13.1 with OpenSSL 3.5.9), and what every reader here answers:

| Vector | `crypto/ed25519` | `cryptography` | Node | Every reader |
|---|---|---|---|---|
| the key is the identity point | accepts | accepts | refuses | `invalid_key` |
| the key has order 8 (both values of y) | accepts | accepts | refuses | `invalid_key` |
| the key has order 2, order 4 | accepts | accepts | refuses | `invalid_key` |
| the key is the identity or the order-4 point, y not reduced | accepts | accepts | refuses | `invalid_key` |
| the key is the identity, x = 0 with the sign bit | accepts | accepts | refuses | `invalid_key` |
| the key is not a point on the curve | refuses | refuses | refuses | `invalid_key` |
| the key is a point of large order, y not reduced | refuses (another key) | refuses | refuses | `invalid_key` |
| R is the identity point | accepts | accepts | refuses | `signature` |
| R has small order under a mixed-order key | accepts | accepts | refuses | `signature` |
| R is not a canonical encoding | refuses | refuses | refuses | `signature` |
| S is not reduced; S is the group order | refuses | refuses | refuses | `signature` |
| valid only under cofactored verification | refuses | refuses | refuses | `signature` |
| a mixed-order key, valid without the cofactor | accepts | accepts | accepts | accepts |
| the five non-canonical protobuf encodings | | | | `malformed` |

A mixed-order key (a point of large order plus one of small order) is not
refused: it is none of the eight small-order points, nobody signs under it
without its secret scalar, and the three libraries check the same
cofactorless equation on it, so it has one verdict, which the last Ed25519
row pins. Refusing it would need a scalar multiplication per key in each
language.

The hop's side is the same rule: an admission key of small order is refused
by `stamp.CheckRegistration` and by the local authority's
`RegisterAdmissionKey` before anything is read under it
(`issuer.TestAnAdmissionKeyOfSmallOrderIsNeverRegistered`, end to end), and
`stamp.Check` and `stamp.SignedBy` admit nothing under one
(`stamp.TestASmallOrderAdmissionKeyVerifiesNothing`).

## The route grammar

A route template is the subset of google.api.http's path template the routes
of this platform use, and nothing else is read:

```
template = "/" | segment { segment } [ verb ]
segment  = "/" literal | "/" "{" name "}"
last     = "/" "{" name "=**}"        in place of the last segment
verb     = ":" literal                after a last segment that is a variable
name     = ident { "." ident }
```

A variable is a whole segment and spans one or more characters of one path
segment; `{name=**}`, only last, spans the rest of the path. A literal is one
or more characters other than `/`, `{`, `}`, `%` and `\`, and is not a dot
segment: a template is shaped like the canonical paths it is matched against.
A route is `<VERB> <template>` with the verb in upper-case ASCII letters.

Refused: two variables in one segment (`{a}{b}`, `{a}-{b}`), a literal before
a variable (`f-{path=**}`, `v{id}`), a literal after a variable other than the
last segment's verb (`{id}.json`), `{name=**}` anywhere but last, any other
pattern in braces (`{name=*}`), an unbalanced brace, an empty or dot segment,
a trailing separator. No route this repository declares or tests against
needed any of them (its own routes use whole-segment variables; the gauge and
documents fixtures add `{id}:verb` and `{name=**}:verb`), and each was a
defect: the old matcher tried every way to split a segment among its
variables (exponential in their number: twelve against forty characters did
not return), and dropped everything before the first `{` of a last segment
holding `{name=**}`, so `/a/{x}-{rest=**}` matched `/a/zzz`.

With one variable to a segment and a fixed suffix as its only companion,
matching is one pass: O(len(template) + len(path)), a template being at most
1024 bytes.

A template outside the grammar is refused where it is loaded, and matches
nothing if it is matched anyway:

| Where | What refuses |
|---|---|
| the build gate (`tools/packagegate`, `make policy-gate`) | a published route outside the grammar is listed with the methods the hop refuses |
| the delivery path | `delivered.Module` (the authority's document) and `decide.ValidateModule` (any module applied) refuse the delivery by name |
| the hop | `routing.Routing.Validate` refuses the snapshot; `hop.NewVerifier` refuses a `Declarations` table |
| the in-process enforcer | `enforce.New` refuses `Serving` |
| the Python and TypeScript clients | `Verifier` refuses its `declarations` |

## One spelling

Whatever is decoded from bytes a caller controls has one spelling: the
alphabet alone (no white space, no line break), padding exactly as the format
has it, and zero in the unused bits of the last character. A signature covers
the decoded bytes and never its own encoding, so every further spelling a
reader takes is a second text for one signed thing. Each decoder encodes
what it decoded and compares.

| Where | Encoding required | Test |
|---|---|---|
| a native workload credential: header, payload and signature (`native.Attest`); the key it binds; the anchor's key | unpadded base64url; nothing around the credential | `native.TestANativeCredentialHasOneSpelling` |
| a DSSE envelope's payload and signature (`solutionhost`) | padded standard base64; the URL-safe alphabet, which DSSE lets a reader take, is refused | `solutionhost.TestADSSEEnvelopeHasOneSpelling`, `TestDSSERefusesURLSafeBase64` |
| the authority document's envelope (`delivery.Verify`) | padded standard base64 | `delivery.TestTheEnvelopeHasOneSpelling` |
| a Work Context token (Core's codec; the Python and TypeScript readers) | unpadded base64url, already held by the shared vectors | `vectors.json`, the `payload ...` and `signature ...` rows |
| the hop admission proof and the registration proof (`stamp`) | unpadded base64url, already held; the admission key is named in lowercase hex | `stamp.TestEverySingleByteEditOfAnAdmittedProofIsRefused`, `TestAnAdmissionKeyIsNamedInLowercaseHex` |
| the admitted-grants header (`hop.GrantsOf`, `grants_of`, `grantsOf`) | unpadded base64url; the Python and TypeScript readers no longer drop line breaks | `hop.TestTheAdmittedHeaderHasOneSpelling`, `FuzzGrantsOf`, the two clients' malformed-stamp cases |
| the hop's reading of its own credential (`hop.CredentialAudience`) | unpadded base64url | `FuzzCredentialAudience` |
| an access page token (`access.decodePage`) | unpadded base64url | `access.TestAPageTokenHasOneSpelling` |
| a PKCE challenge (`oauthwire.ValidateChallenge`) | 43 characters of strict unpadded base64url, already held | |

Not changed, because nothing is believed from them: the three readers'
`keyIDOf` (the key a token names, read only to choose which keys to judge it
by; the token is then authenticated in full), and the conformance suites'
decoding of tokens they issued themselves. A key id is a name compared as
text and is decoded nowhere.

## Mutation testing

Not a gate, and not in CI. [gremlins](https://github.com/go-gremlins/gremlins)
mutates a package and reports the mutants its tests do not kill:

```sh
go install github.com/go-gremlins/gremlins/cmd/gremlins@latest
cd libraries/authority-core/go
gremlins unleash ./scope --invert-logical --invert-loopctrl --invert-assignments \
  --output-statuses lt --output-diff-statuses l
```

`--output-diff-statuses l` prints each surviving mutant as a diff. Read them:
a survivor is either equivalent (it changes nothing observable) or a rule no
test depends on. The same command runs on `./workcontext` and `./stamp` from
`libraries/authority-client/go`.

Scores when this was written (killed / killed + lived):

| Package | Score | What lives |
|---|---|---|
| `authority-core/go/scope` | 95.6% (43/45) | Two equivalent mutants: `<` for `<=` in the comparator that sorts distinct keys. |
| `authority-client/go/workcontext` | 100% (27/27) | |
| `authority-client/go/stamp` | 86.5% (115/133) | Eleven in what a signer refuses to sign (`Sign`, `SignAt`, `ProveRegistration` argument checks); the exact size bounds of a proof (8192 and 4096 bytes); a registration issued exactly at the clock allowance; three that are equivalent because a later rule refuses the same input. |

The pinned Core (`github.com/codefly-dev/core/workcontext`) is not this
repository's to mutate with a tool. Five mutations of a writable copy were
made by hand, through a `replace` in a scratch `-modfile`: accepting
non-canonical base64url, accepting non-canonical protobuf, accepting unknown
fields, accepting any Ed25519 signature and removing the token size bound.
Each fails the tests above. The size bound was the one nothing asserted; it
is now held by `workcontext.TestATokenOverTheSizeBoundIsRefusedWhateverItSays`
(a validly signed, canonical token one byte over the bound, beside the same
token one resource id smaller, which authenticates) and
`TestAnOversizedTokenIsRefusedBeforeAnyWorkThatGrowsWithIt` (a 32 MiB token
is refused in constant memory and time). With the bound removed from a copy
of Core, the first is answered `<nil>` and the second reads 92 MB a call.
