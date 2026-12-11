# Generated-input testing

Fixed vectors hold a verifier to the cases someone thought of. The tests here
hold it to inputs nobody wrote: fuzz targets on every parser of bytes a caller
controls, laws of the scope algebra on generated scopes, production decisions
compared with references written over plain sets, and negative vectors on
which verifiers are known to disagree.

Nothing here is a separate job. Every fuzz target and every property runs in
`go test` (and so in `go.yml`, `make unit` and the shard script) on its seeds:
a seed corpus, a seeded pseudo-random run, or both. Fuzzing for longer is a
command you run.

## What is held

| Where | Target or test | What it holds |
|---|---|---|
| `libraries/authority-client/go/workcontext` | `FuzzAuthenticateToken`, `FuzzEditedSignedToken`, `TestEverySingleByteEditOfASignedTokenIsRefused` | No input panics. A token that decodes is its own canonical spelling: its payload is the deterministic encoding of the claims it decodes to, both segments canonical base64url. A token that authenticates is one the authority signed, its signature verifies over the presented bytes, and the claims handed back re-encode to those bytes. Every single-byte edit of a signed token is refused. |
| same | `FuzzCoreVerify`, `TestEverySingleByteEditOfAVerifiedTokenIsRefused` | The same, for Core's full `Verifier` (the check an authority runs on a presented parent), with the fixtures' live state. |
| same | `FuzzAllowsAgainstTheReference`, `TestAllowsMatchesTheReferenceOnGeneratedCapabilities` | `Claims.AllowsOwned`, `Claims.Allows`, Core's `ScopeContained` and `ScopesAttenuate` answer as the reference `mayPerform` does, for every request of a small universe on generated grants. |
| `libraries/authority-client/go/stamp` | `FuzzCheck`, `FuzzCheckRegistration`, `TestEverySingleByteEditOfAnAdmittedProofIsRefused` | No input panics. Only the proof the hop signed is admitted, only beside its token, under either digest header. A refusal carries a reason and no call. |
| `libraries/hop/go` | `FuzzVerifyStampedCall`, `TestEverySingleByteEditOfAStampedCallIsRefused` | A call from the shared stamp vectors is admitted as stamped and refused with any one header's value edited (the one exception, by design, is `x-codefly-hop-admitted` absent). |
| same | `FuzzGrantsOf`, `FuzzCredentialAudience` | Decoding never panics; decoded grants encode to one canonical value that decodes to itself. |
| same | `FuzzAdmissionAgainstTheReference`, `TestAdmissionMatchesTheReferenceOnGeneratedCalls` | `Admission.Required`, `Carried`, their owner-selected forms and `Whole` answer as "every declared permission is held by some grant" does. |
| `libraries/hop/go/routing` | `FuzzRouteMatches`, `TestRouteMatchesAgreesWithTheTemplatesMeaningOnGeneratedRoutes`, `FuzzCanonicalPath`, `FuzzDecodeRouting` | The matcher agrees with a regular expression built from the template grammar; a non-canonical path never matches; a decoded snapshot is valid, round trips, and resolves a call only to an endpoint of the audience asked for that publishes a matching route. |
| `libraries/authority-core/go/solutionhostfuzz` (tests of `libraries/solutionhost/go`) | `FuzzParseManifest`, `FuzzVerifiedPayload`, `FuzzParseFrontend`, `FuzzVerifyDelivered`, `TestEverySingleByteEditOfASignedDocumentIsRefused` | No input panics. A manifest that parses has one canonical encoding, a fixed point. A verified payload is its document's canonical bytes and is one document kind. A carrier that verifies carries a payload the pinned key signed; an edit of the document, the payload, the signature, the payload type or the key id is refused. |
| same (tests of `solutionhost/go/workloadidentity/native`) | `FuzzAttest`, `TestEverySingleByteEditOfANativeCredentialIsRefusedOrAKnownRespelling` | Only the credential the launcher issued attests, for its audience (see the known defect below). |
| `libraries/authority-core/go/scope` | `FuzzScopeLaws`, `TestScopeLawsOnGeneratedScopes` | The laws listed in `scope/laws_test.go`: `Intersect` is commutative, associative, idempotent, the greatest lower bound and monotone; `Attenuates` is a preorder and holds exactly when the meet is the narrower side; `Normalize` keeps the meaning and is a sorted normal form; `Constrain` and `Project` never widen; along a generated chain every hop is within every ancestor's limits; the issuer's `Attenuates` and the verifier's `ScopesAttenuate` agree. |
| `libraries/authority-client/testdata/vectors.json` | the `Ed25519: ...` and `protobuf ...` rows, replayed by the Go, Python and TypeScript readers | Thirteen negative vectors every reader is required to refuse. |

The tests of `libraries/solutionhost/go` live in the authority-core module.
solutionhost's tree is a released one: `docs/release-order.json` records its
digest, and the release order reads any file added to it, a test included, as
a version of the library to come that every module building it must then
require. authority-core builds solutionhost from the checkout and is itself to
come, so the tests cost no release there. They use solutionhost's exported API
only; move them beside the code when solutionhost next names a version.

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

## Known defects, kept failing in the open

A defect a test found and that is not fixed here is pinned by a test that
asserts the defect IS PRESENT, logs `KNOWN DEFECT` on every run, and fails the
day the behaviour changes, naming what to delete. None is skipped. Where a
fuzz property must excuse the class to stay runnable, the excuse sits beside
the property and is removed with the same test.

| Test | Defect |
|---|---|
| `solutionhostfuzz.TestKnownDefectANativeCredentialHasManySpellings` | The native attester decodes a credential's segments without requiring canonical base64url, so one issued credential attests with CR or LF inside its signature segment, or nonzero unused bits in its last character. Malleability, not forgery. |
| `routing.TestKnownDefectRouteMatchingIsExponentialInASegmentsVariables` | Matching one path segment against a template segment naming n variables takes time exponential in n. The path is the caller's; the template is the publisher's. |
| `routing.TestKnownDefectAVariableBeforeASpanningVariableIsIgnored` | `/a/{x}-{rest=**}` matches `/a/zzz`: everything before the first `{` of a last segment holding `{name=**}` is dropped. |
| `stamp.TestKnownDefectASmallOrderAdmissionKeyVerifiesEverything` | Under the identity point as admission key, a registration proof and an admission written with no private key both verify. |
| `vectors.json` rows carrying `known_accepted` | See below. |
| `scope.TestKnownDeviationIntersectIsNotANormalForm` | `Intersect`'s result is right in meaning and is not a normal form, so "`Attenuates(a, b)` iff `Intersect(a, b)` is `Normalize(a)`" and "`Intersect(a, a)` is `Normalize(a)`" hold in meaning, not row for row. |
| `scope.TestKnownDeviationOwnedReownsAnotherOwnersRow` | `Owned` writes its owner onto a row another owner holds. No caller passes one. |

## Verifiers that disagree

A row of `vectors.json` every verifier is required to refuse keeps
`"accept": false`. Where a verifier accepts it today the row names that
verifier in `known_accepted`. Each runner then reports the row on every run
instead of failing on it, and fails on any acceptance that is not recorded.
The Go runners also fail when Go refuses a row that still records `"go"`.
Python and TypeScript are not held to that second half: their answer is their
Ed25519 library's and moves with its version.

As observed with Go 1.27.4, Python `cryptography` 51.0.1 and Node 26.13.1
(OpenSSL 3.5.9):

| Vector | Go | Python | TypeScript |
|---|---|---|---|
| the key is the identity point | accepts | accepts | refuses |
| the key has order 8 | accepts | accepts | refuses |
| the key is the identity, y not reduced | accepts | accepts | refuses |
| the key is the identity, x = 0 with the sign bit | accepts | accepts | refuses |
| R is the identity point | accepts | accepts | refuses |
| R is not a canonical encoding | refuses | refuses | refuses |
| S is not reduced | refuses | refuses | refuses |
| valid only under cofactored verification | refuses | refuses | refuses |
| the five non-canonical protobuf encodings | refuse | refuse | refuse |

The four key rows need a small-order key in the set the authority publishes;
the R row can be written only by whoever holds the authority's key. Neither is
a forgery by a caller. The disagreement is the finding: one token, two
answers, depending on the language the module is written in.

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
fields and accepting any Ed25519 signature each fail the tests above; removing
the token size bound fails none of them.
