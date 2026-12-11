# Authority Go client

Codefly generates the RPC bindings in `gen/`. The `workcontext` package
authenticates the Work Context the hop forwarded and projects its claims:

```go
import claims "github.com/codefly-dev/authority/libraries/authority-client/go/workcontext"

md, _ := metadata.FromIncomingContext(ctx)
c, err := claims.Authenticate(md, audience, trust)
// err wraps claims.ErrUnauthenticated and names the reason.
allowed := c.Allows(resourceKind, action, exactResourceID)
```

A module does not call this directly: `hop.Verifier`
(`libraries/hop/go`) resolves `trust` from the authority's published keys and
runs it on every call. `Authenticate` is the generated-code-free check it rests
on, which the shared conformance suite also drives against both hosts.

It checks one digest-bound token with Core's Inspector: canonical decode
(both ends of the window stated, a lifetime of at most a day), issuer,
signature, audience, the window (not-before, expiry, then the issued-at) and
attenuation. Core's window refusals beyond not-before and expiry carry no
category of their own and are reported as `malformed`. This authenticates identity
only. Method authorization and replay protection require `hop.Verifier` and the
[signed admission protocol](../../hop/README.md). A token digest alone does not
prove that the hop made a live Check.

`Scopes()` returns deep copies of the final actor's grants, or the owner's grants
when there is no actor. An empty final actor grants nothing. `Allows` evaluates
each candidate independently. An empty requested resource ID asks for the entire
kind; a restricted grant cannot satisfy it. Kind-wide grants cover named IDs.
Actions are literal. `Context()` is a deep copy of the authenticated claims.

`../testdata/vectors.json` is written by `workcontext/vectors_test.go`
(`go test ./workcontext -args -update-vectors`): tokens and Go's verdict on
each, which the Python and TypeScript readers must reach too. Those readers
restate Core's rules rather than call them, so the file is what holds them to
Go: a rule a Core bump adds needs a vector here before it is held anywhere
else.

Every vector with `"accept": false` is one every reader refuses, for the
reason it names; no reader is excused from any. The Ed25519 edge cases and the
non-canonical protobuf encodings are written by
`workcontext/edge_vectors_test.go`. Each reader applies one strict Ed25519
rule itself (`ed25519strict` in Go, `ed25519_strict.py`,
`ed25519-strict.ts`): a key is checked where it enters (`invalid_key`), and R
and S beside the library's verification (`signature`), so the verdict does not
move with the Ed25519 library or its version.
[`docs/generated-input-testing.md`](../../../docs/generated-input-testing.md)
has the table of vectors and verdicts, and the fuzz targets and properties
that run beside them.

From this directory, run `GOWORK=off go test -race ./...` and `go vet ./...`.
The tests re-sign the bodies of `../testdata/claims.json` with a test key of
their own (Core refuses its public fixture key outside its kit).

## The in-process enforcement profile

`enforce` is the check a module runs in front of its own handlers when no hop
stands in front of it (its delivery names `enforcement: in-process`). It asks
the authority's `Check` for every call and runs the handler only on an
admitted answer:

```go
authority := authorityv1.NewAuthorityServiceClient(conn)
check, err := enforce.New(checker.Of(authority), enforce.Keys(checker.Trust(authority)), principal,
	enforce.Serving(methods...)) // every method the module's delivery declares
server := grpc.NewServer(check.ServerOptions(unary, stream)...)
// register services, then, before serving:
if err := check.Probe(server); err != nil { return err }
```

`check.Handler(next)` does the same for HTTP routes (`ProbeHTTP` is its
probe), and `inprocess.Handler(check, mux)` (in `libraries/hop/go/inprocess`)
for a Connect listener: it checks every request before a handler is chosen,
so an unknown procedure and a procedure asked for with a GET are refused as
the hop refuses them (`inprocess.Fronts` is its probe). The interceptor
`inprocess.Connect(check)` asks nothing itself: mounted on a handler, it
refuses every call that `inprocess.Handler` did not check as the procedure
the handler serves, so a listener that forgot the `Handler`, or strips a
prefix after it, fails at its first request. Build the server from
`ServerOptions`: a method reached around the check is checked by nobody, and
`Probe` fails a server the check does not front. The check authenticates
every Work Context against the authority's published keys itself, since no
Verifier stands behind it. A handler reads who the call is for with
`hop.FromContext`, as it does behind the hop, or the authority's answer with
`enforce.FromContext`. With `Serving`, a call to anything else is refused
`NotFound` before the authority is asked, as the hop refuses a call no
published route admits; a gRPC method no handler is registered for is checked
like any other, never answered `Unimplemented` to a caller nobody checked.

The health service is checked like any other method, as the hop treats it. A
module whose runtime probes its listener directly passes
`enforce.UncheckedHealth()`: the unary `/grpc.health.v1.Health/Check` alone
then passes without a Work Context, and `Watch` never does.

`enforce.Answers` is the part the hop shares: the refusals both profiles
answer, the reuse of an admitted answer for the freshness the authority
returned with it (`CheckResponse.freshness_seconds`; zero asks every call),
and the one rule for an authority that cannot be reached (refuse, unless an
answer already verified is still inside that freshness). It believes an
answer only when it names the Work Context the call presented, addressed to
the module, with an expiry ahead; keeps nothing for a single-use capability;
never reuses a refusal; never extends a kept answer; counts its age on the
wall clock and on the monotonic clock; and answers a check that failed
(`Internal`, `Unknown`, ...) `Unavailable`, or `PermissionDenied` for a
failure that repeats (`Unimplemented`, `OutOfRange`, `AlreadyExists`), never
as the authority's refusal.
`enforce` names no generated binding, so a host that links its own can run it
in process; `enforce/checker` adapts the generated client.

Handwritten code lives outside `gen/`, the directory Codefly replaces. The root
module scaffold is preserved by `codefly generate client`.

Use `host.DialEndpoint(ctx, endpoint, host.RPCOptions{})` for a generated
gRPC client at an endpoint resolved by the SDK. Pass the returned connection
to the generated constructor and close it when finished. Options carry
per-RPC credentials, send and receive limits, and an optional fixed reconnect
delay for readiness polling. The host policy controls TLS and proxy selection.

The shared `host.Dial` resolves the authority for edge and hop. Every dial
never follows a proxy from the environment (`HTTPS_PROXY`, `HTTP_PROXY`), which
would see the workload credential and could swap the published keys on a
plaintext mesh hop: `host.DialOptions(transport)` is the transport plus
`grpc.WithNoProxy()`, and a caller dialling an address `Target` or `Endpoint`
admitted uses it too (the hop does for its upstreams). `host.HTTPTransport()` is
the same for HTTP: Go's default transport with no environment proxy, the one
transport every request carrying a Work Context, a stamp or the run's proof goes
over (the hop's HTTP face and the edge's reverse proxy both use it). It is an
`http.RoundTripper` that cannot be unwrapped into the shared `*http.Transport`, so
no caller can turn proxies back on for everyone. **The no-proxy gate**
(`tools/noproxygate`, run by its `go test` and by CI on every pull request)
type-checks every production package directory in every module, including
`_`, `.`, and `testdata` directories. It refuses production build constraints
(active or inactive), platform filenames, source symlinks, and load/type errors. It checks
specific source forms by resolved object identity: banned default HTTP and
process APIs; gRPC and `Register…HandlerFromEndpoint` calls without the seam;
transport-overriding options appended after the seam; value storage and
conversions in both directions, including type parameters, for HTTP clients,
proxies and transports; and unsafe transport-field writes. Opaque appended
option slices and constructors are refused too.

Every loaded file is judged. `unsafe`, `import "C"` and `//go:linkname` are
refused in hand-written code. Limited generated exceptions require a known
marker, the corresponding output filename, and the reviewed SHA-256 digest at
that path in `tools/noproxygate/generated.json`. This includes the go-grpc
agent's own marker. A copied marker never grants an exemption. After
`codefly generate`, review its outputs and update the manifest; the manifest
is trusted review metadata, not independent proof of generator execution.

Generated adapters pass the package's generated `gatewayDialOptions` directly
or through a local variable defined once whose uses cannot alias or mutate its
backing array. The seam appends the generated loopback credentials last;
`WithNoProxy` is not a requirement of this credential check. Generated
same-package forwarders preserve the options unchanged. For generated plugin
interface dispatch, the gate checks every concrete implementation in the module,
including unregistered types and promoted methods. REST plugins forward those
options unchanged; gRPC-only plugins may have a literal no-op REST method.
Dial and endpoint-registration functions cannot be saved as function values.
There is no function-name exemption for hand-written wrappers.

Blind spots: `_test.go` files, raw sockets, reflection, unlisted process APIs,
third-party clients, behavior in callbacks passed to allowed gRPC options,
and dependency internals. The gate is not whole-program data-flow analysis:
pointer replacement, aliased slice mutation and interface-hidden values are
not tracked. Passing means the refused source forms are absent, not that all
possible proxy or credential bypasses have been proved impossible. Remote endpoints
use verified HTTPS/TLS unless the composition asserts
`internal-transport/mesh-protected=true` and the target is an in-cluster Service
DNS name. Plaintext loopback is accepted only in a local Codefly environment: the one named exactly `local` (the SDK's `IsLocal`); no name prefix is reserved for local runs.
Configured endpoints and SDK-resolved fallbacks use the same rule. Unreadable or
misspelled mesh assertions refuse before dialing; the shared host client owns
this check for edge and hop, without reviving the retired SDK verifier.
