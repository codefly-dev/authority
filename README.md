# authority

## Authorizing an installed app

Local Authority and Accounts use the same [app decision code](libraries/authority-core/go/authority/app_api.go).
The host authenticates the module edge and the person's session, then resolves
the signed delivery. A client selects an app and operation. The delivery fixes
the destination, method and scopes. For example, permission to list interviews
does not let a page substitute an approval method.

In `codefly.dev/authority@0.3.8`, use `AppAccess` to review the installation, `ChangeAppAccess` to activate or
change team grants, and `IssueForApp` for one approved read. Activation must
include the reviewed installation revision even when the same release is
installed again. A current installation role and an app user grant are both
required. These RPCs require compatible generated clients and a host serving
the [apps profile](libraries/conformance/go/README.md#app-and-operation-checks).
The profile is experimental. Keep it disabled on mixed-version deployments.

## Roles across modules

A role grants on another module's kind in three spellings: a binding operation
(`bindings`), a scope it spells out, or a bundle it includes. The renderer signs
each one with the audience core resolved it at (`ResolvedRole.Grants`: the
audience of the one binding that carries it), in the role's `audiences`, one
entry per audience. The role's `scopes` keep the unit's own kinds; a scope
named `through` a binding stays in `through`, and the host addresses it
downstream. Local authority and SaaS Accounts select those grants by callee
principal before applying the installation owner and binding ceilings. An RPC
at a sibling module that uses the same kind and action receives no grant from
that declaration, and a capability addressed to the unit itself carries none of
a callee's kinds. Moving a grant to a different audience narrows the old grant
and participates in the installation’s consent review; an installation
consented on a render that carried the grant in the role's scopes re-converges
on the addressed one without a click, and what was issued under the old one
ends.

Three things stay as declared. A scope no audience underwrites (a kind nothing
delivered carries, or one only an optional binding the composition leaves out
carries) stays in the role's `scopes`, and the host refuses the delivery as it
always has. A scope whose kind a binding carries only as bare actions on a
`resource_kind` slot is underwritten nowhere either, and stays held at every
audience: the role names that binding in `bindings` to have it addressed. And
`installation_owned_scopes` carry no audience: the host holds them as
`OwnedRoles`, at every audience, cut to the resources attached to the
installation.


**What we are doing.** Making the interface the mapping between local development
and deployment. The local authority a developer runs on a laptop and the host's
accounts service implement the same declared contract, checked by the render and
proven by one suite, so what passes on the laptop is what runs on the cell and
what refuses on the laptop is what refuses on the cell. Without the interface
that mapping is a hope; with it, it is a test.

This repository holds two things, and only these two:

1. **The host authority interface** (`interfaces/authority/interface.codefly.yaml`):
   a Codefly interface declaring what a module or solution calls on the host that
   runs it. Issue a Work Context for a person, an installation or a module's own
   binding; re-address, derive a child, renew; check a revision live; the current
   installation. The host's `accounts` service implements the same interface;
   provider qualification gaps are recorded below. A module
   depends on the interface, never on a service.
2. **The local authority** (`modules/authority/services/local`): the development
   implementation. One process that signs in fixture people with their roles,
   issues and verifies Work Contexts, knows the composition from the rendered
   manifests, and holds the installations its composition declares in memory. No accounts
   service, no stores, no platform frontend. Running a solution locally is the
   solution, the modules it consumes, and this.

**What is reused today.** The local implementation uses Core's Work Context
authority/verifier, workload attestation and signed composition machinery.
Its local issuer delegates issuance and grant derivation to this repository's
shared authority core; the state adapter supplies fixture roles and delivery data.
SaaS Starter Accounts also constructs the shared authority core, using its
Postgres adapter and session ledger. The local implementation supplies fixture
sign-in. The public host RPCs are called by modules and solutions, while the
core's Go dependencies supply host state, session checks and signing keys.
Each implementation exercises the shared conformance suite. A local pass
establishes the fixture host's behavior. Accounts parity requires its own run.

**What this repo is, in one line.** The interfaces the host's saas component
MUST satisfy, with the suite that proves it, and the development implementation
that satisfies them on a laptop, fixture included.

**Order of work.**

1. Declare the interfaces and give them their protos, reduced to the six duties
   (done; `interfaces/`, `modules/authority/services/local/proto/host/*/v1`).
2. Build the local authority against them with the suite every implementation must
   pass (done; `pkg/conformance`, run over gRPC in `plugins/registry_test`).
3. Point the host and the SDKs at these packages; run `pkg/conformance` against
   accounts; delete the copies in `codefly-dev/core` and the host, fixtures proving
   identical bytes at each step.
4. Then the major clean-up of `codefly-dev/core` and the CLI the owner named on
   2026-10-21: nothing of authority left in core, nothing of the host's model
   left in the CLI's launcher.

**Tests (47, `go test ./...` under the service's `code/`).** They use the
primer's cast and its cases, nothing invented: Acme; Maya on Finance, a viewer;
Rémi the engineer, an editor; Alex the administrator; the wiki; documents, model,
runtime, records and the org-directory page.

- `pkg/business/issuer/scenario_test.go`: the primer's section 4, one hop at a
  time. 1 Maya signs in. 2 The wiki is her navigation and not Rémi's. 3 The wiki
  reads documents for her: owner = actor = Maya, scopes = roles ∩ ceiling, sealed
  to documents at Acme, write refused by name. 4 documents embeds through model
  for itself under its binding; `modelservice` is refused as not composed; the
  second binding the envelope forgot this week is simply there. 5 A 60-second
  child for Runtime is refused for Maya, who has no Runtime grant; the entitled
  developer succeeds with actor documents and only the Runtime binding's scopes.
  6 The wiki reconciles
  overnight as its installation; uninstalled at 10:00, its 09:58 token is refused.
  7 Maya opens the directory page and is issued records read; Rémi gets write; the
  UI follows the token. 8 All of it ran with no accounts service, no store, no
  envelope, no anchor.

- `pkg/business/issuer`: every core conformance fixture round-trips through our
  `WorkContextV1` byte for byte and every descriptor names the same fields and
  numbers; core's conformance kit passes through the verifier `Check` is built
  on; a person is issued what her roles hold and no more; an uncomposed audience
  is refused by name (this week's `modelservice` typo); a check refuses another
  audience and a tampered token; an uninstall refuses an outstanding token on the
  next check; an installation acts for itself within its role; a pending
  installation is issued no ordinary capability; a workload is issued its binding's headless
  scopes and refused an undeclared binding, a binding addressed elsewhere, a
  widened scope, a forged credential; a child hop attenuates and names its actor;
  `Keys` lets an independent core verifier check what was issued; TTL clamps.
- `pkg/business/state`: the fixture installs through the real path; entitlement
  is the navigation; module installations exist per organisation without a click;
  a manifest moves only forward; a manifest with some bindings is NOT all or
  nothing; headless may not exceed invoke; one principal per module; the seal
  answers only for an active installation and a known principal; the revision
  moves on every grant change; the install step runs and stays pending until it
  converges; workload credentials are the launcher's word and nothing else.
- `pkg/conformance`: the interface-level suite, driven only through the generated
  clients, asserting gRPC codes and that every refusal names its reason. The host
  runs the same suite against accounts in step 3. The local host-interface run
  uses isolated parallel fixtures and a controlled clock; adapter migration and
  serial/live compatibility are described in
  [the shared suite guide](libraries/conformance/go/README.md#isolated-parallel-runs).

**CLI and agent gaps (2026-10-21), to file.** The go-grpc agent (0.1.58)
generates adapters for `proto/api.proto`'s service only, and its plugin registry
template always returns nil, so `plugins/plugins.yaml` is declared but not
rendered; the four plugins implement the agent's own `framework.Plugin` and are
wired in the tests, and serving them from the agent's server is the agent's work,
not a hand edit of `registry_gen.go`. `codefly generate client --from
authority/local/grpc --language go,python` writes two Go packages (`api` from
the scaffold's proto, `authority` from ours) into one facade directory and fails
its own build; the Go and Python clients that would replace the solution SDK wait
on that fix.

After changing a proto, regenerate its bindings and clients with `codefly
generate` and review the output. For changed files already recorded in
`tools/noproxygate/generated.json`, refresh their SHA-256 digests from that
reviewed output; do not add exclusions or change the gate to accept a mismatch.
Run `GOWORK=off go test -race -count=1 ./...` and `GOWORK=off go vet ./...`
in `tools/noproxygate` before committing the generated change.

**Where the thinking is.** The Platform Authority Primer (decisions 6 and 7) and the
handbook proposal that will carry them. Run it with `codefly run` from the module.

## What the local authority must serve, read from the callers (2026-10-21)

Inventory taken from the code that calls the host today: the module SDK
(`saas-sdk-go/moduleauthority`), the solution runtime (`solution-runtime-go`), the
CLI's delivery (`cli/pkg/gitops`), the host frontend and the gateway's own routes.
Paths are the host's spellings; the interface grows from this list, not from a
design.

**Phase 1, a module alone**

| Need | Host surface today |
|---|---|
| A fixture person signs in | `POST /v1/auth/authenticate` with `fixture_token` (accounts `auth/dev` validator); `/v1/auth/refresh` |
| Verify what the host issued | `GET /v1/auth/.well-known/jwks.json` (also `/jwks`, `/.well-known/openid-configuration`) |
| The composition reaches the host | `POST /platform/_delivery/manifest` (one signed manifest per module instance) |
| What a module may hold | derived from the manifest; today `GET`/`PUT /v1/platform/module-envelope`, which the local authority does not serve |
| The module's workload becomes a principal and gets Work Contexts | gateway workload endpoint: `POST /modules/_work-context` (for a person), `/modules/_operation-context` (the module's own binding), `/modules/_source-operation-context` (a source delegation) |
| The module calls the host as itself | Connect proxy at `/modules/_authority` → `ModuleCapabilitiesService`: `ExchangeDelegatedOperationAudience`, `EmitAuditEvent`, `DeclareAuditEventTypes`, `AuthorizeExecutableArtifact` / `ApproveExecutableArtifact`, `NotifyUser` / `NotifyOrgAdmins` |
| Person-owned authority | `WorkContextService`: `StartTask`, `ExchangeAudience`, `StartChildSession`, `RenewWorkContext`, `CheckAuthorizationRevision`, `StartInstallationTask`, `AuthorizeEvidenceRead`, `ConsumeSingleUse` |
| A module route carries a viewer | `/v1/<alias>/*` through ext_authz, stamped `x-user-id`, `x-org-id`, `x-org-role`, `x-platform-role`, `x-scoped-roles`; the viewer Work Context per module call is decision 4 of the primer |

**Phase 2, a solution**

| Need | Host surface today |
|---|---|
| The solution registers its backend and page | `/modules/_register`, `/modules/_registration-token` (gateway `gateway_module_routes.go`); `/.well-known/solution.json` and `/.well-known/capabilities` served by the runtime and proxied |
| Routes to the solution | `/solutions/<id>/*` (gateway), `/api/solutions/<id>/proxy/*` (frontend), module-federation assets, the registry snapshot, the 120 s lease |
| Who may use it | `ListSolutionEntitlements` (gateway `handleSolutionEntitlements`); `InstallationService`: `InstallSolution`, `GrantInstallationToTeam`, `ListInstallations`; installations come from the composition's fixture-composition document |
| The solution is installed | host → solution `POST /_codefly/installations` with a Work Context, retried until acknowledged |
| The solution acts for a viewer against a module | `StartTask` under resource and installation confinement (`x-codefly-resource`, installation header) |

**Phase 3, when wanted**

| Need | Host surface today |
|---|---|
| An MCP client or another solution's robin calls the solution's tools | OAuth authorize and token endpoints with RFC 8707 resource, `/.well-known/oauth-protected-resource`, registered clients |
| Sources, notifications, approvals | `DatasourceService` (`PruneSourceOperationReceipts` and friends), the notification and approval RPCs above |

Not served, ever: the module envelope endpoints (the ceiling is the manifest), the
pod and container review, the trust-anchor files, any identity provider but the
fixture one.

## Which of these are real (2026-10-21)

A host must do six things for a unit, no more: know who the person is; issue a
Work Context for an owner shape, an audience and scopes, and let the callee
verify and re-check it; know the composition; know what is installed and who may
use it; call the solution's install step once; be the one entrance a browser
talks to. Against that:

- **Accidental, host:** the twelve issue-shaped operations (one `Issue` with a
  request shape; renew, child and exchange are "issue from parent"); the envelope
  endpoints (ceiling = manifest; narrowing is an admin operation, never a delivered
  file); solution self-registration and registration secrets (a solution identifies
  like any module instance, with its workload credential); two route families per
  solution; the registry snapshot and the lease (replication plumbing); the five
  identity headers and the confinement headers (one Work Context per module call
  makes them vanish); three key-set paths.
- **Misfiled:** audit, notifications, approvals and sources on the capabilities
  service. Host services a module uses, each a small interface of its own, a log
  locally. Not authority.
- **Accidental, elsewhere:** the CLI's anchors, policies and envelope writing; the
  solution runtime's build seal and gateway-header reading; eleven audience
  spellings in compositions.
- **Never:** pod and container review, trust-anchor files, a non-fixture identity
  provider locally.
- **Needed:** fixture sign-in, the key set, manifest delivery (a file on a laptop,
  an endpoint on a cell), installations with the install step, module routes.

**What remains is the interface.** Authority: `Issue`, `Check`, `Keys`.
Composition: `ApplyManifest`. Installation: `Install`, `GrantRole`, `RevokeRole`,
`ListRoleGrants`, `List`, and the install step callback (installation 0.2.0: an
installed solution is a principal, and a role grant to a person or a team is
the access; `GrantToTeam` is gone). Sign-in at the browser edge only. Routing is the data
plane, not a contract. 0.1.0 mirrors today's spellings so the local authority serves
the SDKs as they are; the reduced shape is 0.2.0, a host contract change through a
handbook proposal, after which the SDKs move once.

## Audit: is solution-runtime-go still needed? (2026-10-21, v0.0.15)

8,342 non-test lines; the six solutions in core-solutions use: `Consumes`,
`ConsumedModule`, `ConsumedMethod`, `Transcoded` (passthrough of module operations
to the page with the viewer's Work Context, because a module route refuses the
browser's bearer); `Contract` and the contract artifacts; `FieldMask`/`Apply`;
`Handle`/`Serve`; `OrgID`; `ClientError`; `ForModule` twice.

| Runtime part | Lines (approx.) | Where it belongs |
|---|---|---|
| execution credential, broker, scoped credential, mint errors | 2,400 | the `codefly.dev/authority` interface, generated client |
| passthrough, transcode, stream, protowire | 5,000 with tests | nowhere: when a module route carries the viewer's Work Context (primer decision 4) the page calls the module through the gateway and nothing passes through |
| contract, operations, interface artifacts | 1,200 | the CLI (`codefly generate contracts`, cli#1094) |
| listener, health, CORS, assets, config | in `solution.go` | the service agent, as for every service |
| install step | 300 | the generated `installable` server |
| MCP server + protected-resource metadata | 1,500 | the MCP library plus one middleware: stamped viewer → `Issue` |
| field masks, viewer-from-request, client errors | a few hundred | a small library, or the generated client's facade |

**Verdict: not as a runtime.** A solution becomes an agent-scaffolded service that
depends on the authority and installation interfaces through generated Go or
Python clients. Order: `pkg/conformance` passes on accounts; decision 4 lands on
the gateway; `codefly generate client` works for Go and Python (gap above); the
six solutions move; solution-runtime-go is deleted, not fenced. Until then, pinned
at v0.0.15.

## Validation ladder (proposed 2026-10-21)

Each rung proves one claim; nothing is deleted before the rung above it is green.

| Rung | Claim | How | Pass | Owner |
|---|---|---|---|---|
| 0 | the local authority holds | 47 tests here: byte identity, core's kit, scenario, `pkg/conformance` over gRPC | green (done) | this repo |
| 1 | one contract, two implementations | accounts implements the four interfaces as adapters over what it does; saas CI runs `pkg/conformance` against it with the saas fixture | same codes, same reasons on both | module-saas-starter |
| 2 | a module cannot tell which answered | documents takes the generated authority client and requires the interface, not a service; runs against the local authority and against accounts | identical tests, playground and refusals; the render picks the implementation | module-document-store, saas-sdk-go |
| 3 | a solution needs no runtime | the wiki as an agent-scaffolded service on the generated clients; wiki + documents + local authority, then the full host locally, then obin-staging; the eight steps through the UI | the scenario passes end to end; no envelope, anchor or audience key anywhere | core-solutions |
| 4 | the laptop refuses where the cell refuses | recorded request vectors replayed against both, compared field by field; property tests on the four ways a token widens; replay, expiry, revocation, forgery; one independent security review | zero divergence, zero widening, findings closed | this repo + reviewer |
| 5 | it is fast | clean clone → Maya sees the wiki, one command, timed; a grep gate against envelope files and audience keys | the owner's number; gate green fleet-wide | cli, handbook |

Exit for the deletions (core's authority packages, the CLI's cluster path and host
knowledge, solution-runtime-go, the audience spellings): rungs 1–5 green and
staging validated.

**Rung 1 first; it is the one that matters (owner, 2026-10-21).** The loop:

1. Cut a branch in module-saas-starter. accounts declares in its module
   interface that it implements `codefly.dev/authority@0.3.2`, `codefly.dev/composition@0.2.0`,
   `codefly.dev/installation@0.1.0` and `codefly.dev/session@0.2.0`, takes this repo's
   protos (bindings via `codefly generate proto`), and serves the four services as
   adapters over what it already has: `Issue` → StartTask / StartInstallationTask /
   the module broker's mint / StartChildSession-ExchangeAudience-Renew by owner
   shape; `Check` → its verifier plus the live revision; `Keys` → its key set;
   `ApplyManifest` → manifest delivery with the ceiling read from the manifest
   (the envelope path is not consulted); the installation operations → its
   installation service and team grants; `SignIn` → its fixture validator. No
   behaviour is rewritten on that branch; the adapters are the contract's spelling
   of what accounts does.
2. saas CI on that branch runs `pkg/conformance` against accounts with the saas
   fixture (the same Acme people). Red is the gap list; green is the claim.
3. Run a solution against the branch: platform-core overridden to the saas branch
   checkout, `codefly run workspace`, the wiki, Maya signs in, the eight steps
   through the UI. The gaps that surface are filed against the branch.
4. Only then: documents takes the generated client (rung 2), the wiki drops the
   runtime (rung 3), and the deletions.

## Rung 1 status (2026-10-22)

Branch `authority-interface` in the host repository, draft PR
codefly-dev/module-saas-starter#1217. accounts declares `implements` for the four
interfaces, carries the protos, states its own method policies for them in a
sidecar (`business.InterfaceMethodPolicies`, read when a descriptor carries no
host option), and serves Keys, Check, Issue by owner shape, List and SignIn as
adapters over existing paths; workload Issue, ApplyManifest, Install and
GrantToTeam refuse by name. `go build` and the policy tests pass. The suite has
not run yet, because of what the branch found:

| # | Gap in the host | Where |
|---|---|---|
| 1 | ~~the service catalog assumes one proto package~~ **closed 2026-10-22**: the catalog carries the implemented `interface_packages` beside its `api_package`; frontend catalog, route aliases and mesh gates read the API package only | `business/service_catalog.go`, `catalog.proto` field 9 |
| 2 | ~~Connect bindings are keyed by short service name~~ **closed 2026-10-22**: bindings resolve by full service name first; the generator imports each implemented package under derived aliases | `cataloggen/connect_registration.go`, `connect_bindings.yaml` |
| 3 | workload-owned Issue is minted on the gateway's workload endpoint, not an accounts RPC | `/modules/_operation-context` |
| 4 | ApplyManifest is signed delivery, not an RPC | `/platform/_delivery/manifest` |
| 5 | Install/GrantToTeam need resolvers: target name → target id + agent identifier; role name → role id | installation service |
| 6 | no exposure audit event is registered | `business/audit_registry.go` |
| 7 | ~~the host's naming gate refused the publisher name in 733 places~~ **closed 2026-10-22**: the interfaces carry the host's names (publisher `codefly.dev`, packages `host.*.v1`); the gate is at its main baseline on the branch | `tools/naming-gate.mjs check` |

Gap 7 was a decision, taken on 2026-10-22: the interface carries the host's names, see "The namespace, settled" below. Gaps 1 and 2 closed the same day on the host branch; a ninth surfaced and closed with them: the generated service catalog crossed the host's naming-gate scan cap (512 KiB) at 40 services, and the gate now skips that generated file for the reason it skips descriptors.

**What the second implementation taught the interface.** `GrantToTeamRequest` gained `organization_id`: the host checks an administrator against the organisation before it reads the installation, so the request must name it; the local authority now refuses a grant naming another organisation than the installation's, and the suite asserts it. That is what a second implementation is for.

## The namespace, settled (2026-10-22)

The interfaces are the host's contract, so they carry the host's names: publisher
`codefly.dev` (ids `codefly.dev/authority@0.3.2`, `composition`, `installation`,
`installable`, `session`) and protobuf packages `host.authority.v1`,
`host.composition.v1`, `host.installation.v1`, `host.session.v1` under `proto/host/`.
Not `codefly.*`: the host's buf configuration excludes a `codefly/` proto directory
for its vendored core files, and ours would vanish into it. Message bytes are
unchanged (field numbers are); only RPC paths and import paths moved, and nobody
called them yet. The repository may stay in the consumer's organisation: a gate
scans files, not URLs. This closes gap 7 of rung 1.

## The transition, mapped (2026-10-22)

**Invariant:** one declared interface and one suite on both sides from phase 0 on,
so local development to deployment is correct by construction. Phases: 0 now
(interfaces, local authority, host adapters on a branch; protos and policy exist
twice, knowingly); 1 rung 1 done (suite green against accounts, refusing adapters
made real, suite and credential and person shape corrected, digest check on the
copied protos); 2 the wiki against the branch; 3 rungs 2 and 3 (agent and CLI
gaps closed, documents on the generated client, the wiki without the runtime);
4 one source (CLI generates from the published interface; one policy source; the
copies, the envelope, the audience keys and the CLI's cluster path deleted); 5 the
clean-up (core loses its authority packages, solution-runtime-go deleted).
Deletions only in 4 and 5, each behind a green suite and staging. The full table
is the handbook's `design/host-authority-interface.md`.

**Corrections of 2026-10-22 (`0403966`).** The suite accepts pending or active from
Install. The local authority attests core's native launcher credential against the
launcher's anchor; nothing of its own. The person shape is the caller's bearer;
`PersonSession` is empty. See the handbook's audit sidecar for the reasoning.

## Moved to codefly-dev (2026-10-22)

The repository is `codefly-dev/authority`: the interface is the host's, published as
`codefly.dev`, and the host may import from here (its naming gate refuses a
consumer's organisation in an import path). GitHub redirects the old location.
`libraries/authority-client/go` is the generated Go bindings library
(`codefly generate client --no-facade`), importable as
`github.com/codefly-dev/authority/libraries/authority-client/go`. The Python
library publishes generated bindings under `libraries/authority-client/python`.
The [Python bound-context reader](libraries/authority-client/python/README.md) projects
effective resource scopes without another verification call. Consumers read the
hop stamp first and retain their domain resource and installation checks.
The [Go reader](libraries/authority-client/go/README.md) reuses Core Decode and
scope containment; the [TypeScript reader](libraries/authority-client/typescript/README.md)
uses Codefly-generated protobuf bindings. Shared Core-produced fixtures cover
their scope decisions. These projections do not authenticate a context or replace
live checks; TypeScript hop-binding integration remains separate work. Go also
retains Core's stronger structural validation.

After changing local Go library dependencies, validate all four services as
standalone modules: local, hop, edge and console API. The latter three consume
the local authority client; local has other local library replacements. Run
`GOWORK=off go mod tidy -diff`, `GOWORK=off go test -race ./...` and
`GOWORK=off go vet ./...` from each service's `code/` directory. Workspace-only
library tests can hide stale service module graphs and leave `codefly run`
unable to build.

## Rules of change (owner, 2026-10-22)

- **Additive until phase 4.** A field, a message, a service, a test or a check is
  added beside what exists; nothing is cut, renamed in place or moved. Field
  numbers never change. Deletions belong to phases 4 and 5 of the transition,
  behind a green suite and staging.
- **A suite change is a contract change.** Reviewed as one; never loosened so an
  implementation passes. A red line is fixed in the implementation or argued in
  the contract, in the open.
- **Phase 1 now also carries:** the agent and CLI gaps (#192, #193, #1107), core's
  full manifest as a proto message beside `ModuleManifestV1`, the digest check on
  the host's copied protos, the differential corpus, the decision-4 gateway design,
  and an independent security review before rung 1 is called green.

## Roles and the permission matrix

A solution declares its roles in its canonical `module.contract.codefly.yaml`,
each within what the solution serves or explicitly consumes through its invoke
and lookup bindings. Headless-only permissions cannot supply a role grant.
A solution, and a module page declaring roles, declares two person roles:
`admin` and `user`. The authority requires `admin` and gives it meaning:
whoever installs the solution holds it on that installation, which is the
install-and-configure surface, and its holder administers the installation's
role grants and approves a module page's pending update. `user` reads and
writes the target's own content; like any role, it holds only the scopes it
declares. The two human roles are the only ones offered to people and teams.

Each new solution delivery must declare a third role named `solution` and select it with
`installation_role: solution`. The installation principal alone exercises
this role through its solution workload. An entry `- name: solution` with
no scopes grants no standing operation. A scoped entry grants only the
declared operations at the approved installation and binding. Review shows
these scopes before consent. Each installation has its own principal.
Existing installations retain their human grants and data. Installation-owned work requires a reviewed upgrade when the stored selector is absent, names a human role, or is `none`.

- **The machine role belongs only to a solution installation.** Module
  pages cannot declare it. An installation whose signed selector names
  another role cannot acquire it through an install request.
- **Nobody is granted another name** (`decide.ChangeRole`): the organisation's
  administrator is refused `role "<name>" is neither "admin" nor "user"`.
- **A grant of another name that a store still holds is held as nothing**
  (`decide.HeldRoles`): its holder is issued nothing on it, administers
  nothing, acts as no team, and is told they hold no role. It can still be
  revoked.

A page that declares no roles is given both, derived from what it serves
(`decide.StandardRoles`): `user` reads and writes its kinds, `admin` holds
every action it serves.

No former name stands for either role. `installer`, once the admin role's
name, is no alias of `admin`: a declaration naming it in `admin`'s place
declares no admin and is refused, and a holder of a stored `installer` grant
administers nothing. `editor`, `viewer` and `steward` are aliases of nothing.
The one-release crossover that accepted `installer` as `admin` and moved
grants of the old names to the new ones on a delivery or an approval is
deleted: nothing moves a grant from an old name, and no journal row is
written with `crossover_from` or `crossover_basis`. A store that held grants
under the old names is re-granted by an administrator, `admin` or `user`, on
each installation. This is the owner's least-privilege decision (2026-11-15):
a page's `user` holds only what the page's screens call, and an admin
promotes whoever needs more.

**Organisation roles decide administration only.** They say who administers an
organisation's members, teams, installations and grants, and they reach no
module: a person reaches a module only through a role (`admin`, `user`) on an
installation, a solution's or a module page's
([the decision](https://github.com/obin-ai/handbook/blob/main/decisions/organisation-roles-decide-administration-only.md)).
A module without a page declares no roles, so nobody's own session holds
anything there, the organisation's administrator's included: it is refused by
name (`<module> declares no roles`) and reached through the binding of an
installation whose role the person holds. A page's call to a module its target
declares no binding to is refused by that name; being signed in on a page is
not a way in. A person's access to a solution is the role its
installation grants her, the admin role as its owner or the installation's
role through a granted team, and nothing from the organisation's roles. Another
organisation's installation grants nothing. The values of real roles belong to
each solution's manifest and arrive through the carrier: core's manifest carries
no roles, so they travel in the authority's own document delivered with it
(`AuthorityManifestV1.roles`), bounded
by the solution's own scope ceilings and the invoke/lookup scopes in the paired
Core manifest. Consumed kinds do not become kinds the solution serves. This repository holds
the contract and its evaluation, never a product's roles.

An installation acting for itself resolves its selected role in that installed
solution's manifest, using the same role source as installation validation.
An organisation role with the same label supplies no authority to it. The
requested audience still intersects that role with what it serves; a binding
alone does not grant downstream module access. A role may explicitly grant a
consumed permission within those bindings, allowing the installation's agent to
issue at that module or carry it on a child call. Resource restrictions survive
that intersection.

For person-owned work through a solution, the person's effective installation
roles are the permission source, including explicitly declared consumed grants.
No additional organisation grant is required. Owners who are nothing else hold
only the admin role; members of granted teams hold the selected role; a person in both
positions holds their union. A binding is a ceiling, never an independent grant.
The authority applies this source to person issuance naming a solution binding,
children, delegation admission and use, and resource reads. Every solution in the
verified actor chain continues to bound later module calls; a later module cannot
recover a permission that the solution role withheld. A target solution also
requires the person's entitlement there. There is no independent
person-to-module work: on their own session a person holds what their role on
the audience's installation holds, and nothing at a module that declares none.
Naming a binding of such a module asks nothing of the module itself: the
capability carries what the person's role on the binding's target holds through
it, for the module's hop there. Child derivation follows the target rule below.

Solution roles preserve exact resource IDs and whole-kind grants through issuance
and resource listing. Restricted grants still do not satisfy a method policy
requiring a whole kind. Solutions must declare their intended consumed permissions
in their own roles; missing declarations cause refusal, not an organisation-role
fallback. Tests cover both denied organisation rights and permitted solution rights,
signed role delivery, multiple solution actors, and role/installation/delegation
revocation. SaaS parity and composed browser qualification remain separate work.
Installation-owned calls to another solution still need the target-consent contract
tracked by the pending tool-matrix row 11; this person rule does not supply it.

Delivering a narrower or removed selected role, or narrowing the admin
role, advances active installation seals and the affected organisations'
authorization revisions. Existing roots and descendants are then refused by
Core's ordinary live verification. Role expansion alone leaves existing narrow
installation roots valid; module actors still obey their generation checks.
New issuance resolves the current declaration.

Revoking a role (`RevokeRole`) moves no organisation revision: it moves its
subject's grant epoch, on the installation the role was on and on every
installation a hop after it may be sealed to (2026-11-17). A capability is
sealed to its last actor's installation, so a person's call through a
solution, then the reached module's own hop, is sealed to that module's
installation and holds what the role on the solution gave. Before this date
the revoke moved the epoch on the role's installation alone, and such a hop
kept verifying, and kept being admitted by `Check`, until it expired; only
`ListResources`, read at the time of the call, answered it nothing. A module
that reads what admitted a call instead of asking `ListResources` relies on
`Check`, which now refuses it. The subject's other capabilities sealed to
those installations are issued again; nobody else's are touched.

**New rule (contract change, 2026-12-09): a change to one person's team
membership ends that person's capabilities, and nobody else's; it does not
move the organisation's revision.** The contract did not say this before:
it said what a membership change ends, and the proto called
`authorization_revision` a "membership/policy revision". The rule makes
membership as targeted as a role's revoke above and one delegation's
(INV-21): otherwise any team's administrator interrupts every in-flight
capability and agent run of the organisation by editing one team.
Over-revocation fails closed, so this is an availability rule. A host
applies it by moving the changed person's epoch (`PersonChanged`); the suite
checks a capability another member was issued before the change
([conformance README](libraries/conformance/go/README.md), "Team
membership"; INV-100), and the proto comments say what does move the
organisation's revision. Uninstall,
detachment, a narrowing delivery, an approved upgrade and a re-convergence
move the organisation's revision, which every capability carries, and always
ended such a hop.

Issuance binds those role reads to the authorization revision Core signs. If
delivery changes it between resolution and minting, issuance refuses with
`permissions changed during issuance`; it does not retry with the old scopes.
Workload, delegated and child binding resolution likewise must match the signed
binding's module generation. Narrowing, removing or retargeting a binding also
advances the active installations' seals and organization revisions: person
roots can carry its scopes for a later hop without carrying the module's epoch.
Organization revision invalidation is coarse: unrelated existing capabilities in
each affected organization also need fresh issuance. Current grants remain usable.
A change after version capture leaves an older capability that ordinary
verification refuses. Deterministic issuer tests cover
role narrowing/removal and binding narrowing/removal before resolution, during
minting and after issuance. These checks do not choose a child-scope policy or
qualify the separate accounts implementation.

Installation administration (`List`, `Install`) requires an open session whose
current person is an administrator of the requested organization: a holder of
its `admin` role, the one organisation role the core reads (no other name
administers, `owner` included; a host with another name for an administrator
hands the core `admin` for that person); role
grants (`GrantRole`, `RevokeRole`, `ListRoleGrants`) also admit the holder of the
admin role on that installation. Anonymous and invalid sessions are
`Unauthenticated`; anyone else receives `PermissionDenied`, and a caller of
another organization is answered as if the installation did not exist
("installation … belongs to another organization than …"). A member of the
organization named who may not do it is told that instead, and the same
whichever installation they name, so they tell an installation of theirs from
no other: "… is neither an administrator of … nor a holder of the admin role
on installation …" for a role change, "… is not an administrator of …" for an
uninstall. Every
decision is the generic authority core's (`libraries/authority-core/go`); the
local authority is a host over it. This is
not the navigation API: a member probes each target with an empty-scope `Issue`.
That call returns `FailedPrecondition` when the audience has no active
installation in the person's organization, and `PermissionDenied` when installed
but the person holds no grant. Shared conformance exercises both distinctions;
its optional `UnentitledToken` must name a fixture person with no roles or teams.
The test kit's fixture (`pkg/business/testkit/fixture.yaml`) includes `no-roles`
in Acme for that case; in the shipped fixture, Bob is that person.

The suite proves it as a matrix: the fixture states, for each person at each
audience, which kind and action is allowed and which refused, and the suite asks
for exactly that scope and expects the answer. The local authority's fixture carries
two organisations and a person with no roles or teams; the test kit seats its
people on the roles of the module pages it composes, and its composition
document installs a solution under different roles in each. The suite also
requires that an organisation administrator holding no role on an installation
is refused at every module (`Fixture.OrganisationRoles`): a host that lets an
organisation role reach a module fails conformance. The host supplies its own matrix from its
own fixture. The suite requires a signed carrier and authenticated delivery
workload, with the paired authority document carrying the solution's roles.

The fixture names only the authority's own vocabulary: who exists and who
administers each organisation. A module or a composition states what is its
own (an installation of its solution, who is seated on a role-gated target, a
module the run supervises itself) in a fragment next to its code, and the run
merges the fragments into the `fixture-composition` document, which
grants no organisation role anything
([what a composition adds to the fixture](modules/authority/services/local/README.md#what-a-composition-adds-to-the-fixture)).
The local authority also logs a delivery-time role × method report. See
[local permission diagnostics](modules/authority/services/local/README.md#permission-diagnostics-during-local-development)
for the distinction between static coverage and runtime authorization.

## Delegate chains: a module inherits who it acts for

Owner's rule A of 2026-10-25, generic to every module that acts for someone (robin
and runtime first): a module holds no standing authority over anyone's data. Its
hop on a person's or an installation's token is owned by that principal, adds
the module to the actor chain, and derives its scopes for each target from the
owner's current grants intersected with the selected binding, capped by the
parent's per-kind limits. Dropped actions and restricted resource IDs stay
restricted even after an intermediate call to another audience. An explicit ask
that drops an entire current-target kind leaves a zero-action cap; disjoint
resource sets also leave that cap, never an unrestricted empty resource list.
A kind never visited can still be derived from the owner's current grants.

Authority scopes and replayed prior actors carry those limits across audiences;
the final actor receives only the current target's effective scopes. Carried
limits are not usable authority at that target. A service-owned context has no
person role to recover and retains only its existing authority through the
binding. A stored `Delegate` grant remains a complete ceiling: absent kinds,
dropped actions and named resource IDs cannot return. Every matching stored
delegation must still authorize the owner and actor. The target projection does
not replace that durable grant.
The child never outlives its parent. A module hops only on a
token addressed to it and names the binding it exercises. Revoking the person's
access, or changing the solution's role, revokes every delegate on the next call.
The suite proves it with a chain of three modules where the last hop gets a read
the person's first token never carried.

The shared `conformance.Fixture.ChildScopes` case proves exact effective target
scopes, exclusion of unrelated carried caps, a two-target stored delegation,
resource discovery, refusal to restore actions/IDs, and descendant revocation.
Each host must populate this fixture: an omitted case fails conformance.
`Fixture.ParentLimits` additionally proves action, resource and entirely dropped
kind restrictions across repeated audience round trips. Local issuer tests cover
disjoint target actions/IDs, service-owned attenuation, and revocation
interleavings. A missing, undeclared or misaddressed binding is refused before
verification can spend a single-use parent; binding seals use
`<organization>/<module>/<binding>`. SaaS must run this same
suite against its own real adapters before cross-host qualification is claimed.

## The hop: one door in front of a module (2026-10-23)

The hop is the authority module's second service. It stands in front of a module
and lets through only a call the authority checked. For each call it reads the
caller's Work Context, asks the interface's `Check` with the module's principal
as the audience, removes any stamp the caller sent, writes its own stamp, and
forwards the call as opaque frames. Its generated catalog snapshot identifies
each method's service and endpoint; it does not interpret permission requirements.
See [hop routing and upgrade requirements](modules/authority/services/hop/README.md).

The hop always listens on its declared HTTP endpoint, including in a
gRPC-only composition. An empty HTTP routing table does not remove that
endpoint from Codefly's readiness checks. Requests still pass through the
authority decision and are refused when no corresponding HTTP upstream exists.

The module behind it carries the interceptor from `libraries/hop/go`. It
verifies a short-lived Ed25519 admission bound to the exact method, audience and
token digest, authenticates the identity, and atomically consumes the call nonce
in a durable store shared by replicas. The hop alone receives the Codefly-generated
signing seed; modules receive its public key. See the breaking
[admission protocol and delivery migration](libraries/hop/README.md).

The hop and the edge ask the host the composition names in the `authority`
group's `endpoint`, the key every module reads for the same host, so pointing
that key at saas accounts' Connect listener moves them with the modules:
`host:port` and `http://` are the run's plaintext transport (h2c), `https://` is
TLS. A composition that names none reaches the authority module's local service.
Signed admissions require enforced method policy in every environment.
Legacy `hop/ENFORCEMENT=warn` configuration is refused with a reason.

This run's hop fronts the console, whose one operation answers who the call is
for. Run it from the playground workspace, `playground/`, which composes this
repository's modules with the platform's stores and the Directory service.
Use the Directory checkout that Codefly materializes for the web module.
Its page imports the generated client and remote by relative file reference.
Start at the repository root with Node 24 and yq v4. The preparation steps
read the resolution receipt for the web checkout.

```bash
make playground-check
cd playground
page=$(yq -er '.resolved."directory-playground".path' codefly.local.resolved.yaml)
make -C "$(git -C "$page" rev-parse --show-toplevel)" clients page
npm --prefix "$page/services/web" ci --no-audit --no-fund
codefly run service console/api authority/edge authority/hop directory-playground/web org-directory/directory records/records \
  --env local --local-agents --headless \
  --exclude-dependency documents/docx --exclude-dependency documents/pdf \
  --exclude-dependency documents/libreoffice --exclude-dependency documents/xlsx \
  --exclude-dependency documents/documents --exclude-workspace-configuration document-formats
```

The edge listens where `codefly endpoint authority/edge --type http` says.
The playground seats people on the Directory page target and routes its API
through the hop. [The scenario](libraries/scenario/go/playground/authority_test.go)
checks the session and the `GetEmployees` call for Dana (admin), Carol (user)
and Bob (no role). The command above excludes the document service and format
converters.

Open the edge at `/` and sign in as each fixture person. The [edge
configuration](playground/configurations/local/edge.env) resolves `FRONTEND`
to the Directory web service. Dana and Carol should see Employees. Bob should
see a refusal without Directory tabs. The API scenario checks access
separately. This playground excludes the extraction workflow.

The repository root is the authority module's own workspace and carries no run
configuration. A module's checkout root provides its configuration groups to
every workspace that composes it, so a root holding this run's groups forced
them on every composer: a workspace composing the authority could not name its
own edge routes or the modules its hop fronts. Each composer owns those groups
whole, as `playground/configurations/` does here.

Then sign a fixture person in, issue a Work Context for the console, and call
the console's `WhoAmI` through the hop's gRPC endpoint with it in
`x-codefly-work-context`. Proven live on 2026-10-23 with the CLI of
codefly-dev/cli#1128:

| Call | Answer |
|---|---|
| Maya's Work Context, through the hop | `maya`, `human`, `acme`, `console.identity:read` |
| No Work Context, through the hop | refused: carries no Work Context |
| Maya's Work Context, straight to the console | refused: did not come through the hop |
| A forged stamp, straight to the console | refused: did not come through the hop |
| Maya's Work Context with a forged stamp, through the hop | Maya, as the authority answered; the forged stamp is gone |
| A Work Context for another module, through the hop | refused by the authority: minted for another audience |
| Omar, who holds no role, asks for the console | refused at issue: holds nothing at this audience |

Every refusal through the hop is also in the hop's log, naming the module, the
method and the reason.

**Who signs in, and acting as a team (2026-11-17).** The fixture a run is given
(`modules/authority/services/local/code/fixtures/local.yaml`) holds the three
people a walk needs, all of Acme: Dana Lee `dana@example.com` (`dev-dana`),
Acme's administrator and the admin of every target; Carol Davis
`carol@acme.com` (`dev-carol`), the user of every target; and Bob Williams
`bob@acme.com` (`dev-bob`), who holds no role anywhere and is refused by every
page (handbook: [a page has two roles, admin and
user](https://github.com/obin-ai/handbook/blob/main/decisions/a-page-has-two-roles-admin-and-user.md)).
It holds one person more, of a second organisation, and nobody else: Zoë
`zoe@globex.test` (`fixture-zoe`, the token the host's fixture and the
composed suites already sign her in by), Globex's one administrator and the
admin of every target at Globex. She is the outsider a suite holds an
organisation's rows against: she holds no role on any installation of Acme's
and administers nothing there, so an ask for Acme's or an act on its
installation is refused, and what she is issued is Globex's. A module page is
installed at every organisation by composition, so Globex holds its own
installation of each page the run composes, where what Zoë writes is hers and
no person of Acme reads it; a solution is installed at Globex only where a
composition's row names it or Zoë installs it
(`TestTheShippedFixtureKeepsEachOrganisationToItsOwn`). The edge's sign-in
page lists all four unless the composition chooses (`SIGN_IN_CHOICES`), so a
playground that offers Dana, Carol and Bob still offers those three.
Every role-gated target the run composes (a solution, a module page declaring
roles) gets one team per role, `<target>-admin` and `<target>-user`. Dana is
seated on the admin team and Carol on the user team the moment the target is
active, and Zoë on the admin team of Globex's. One fixture row per organisation, standing for every target, says so (`target: "*"`,
[what a composition adds to the fixture](modules/authority/services/local/README.md#what-a-composition-adds-to-the-fixture)).
The host-independent part is the core's: `authority.ConventionalTeamName`,
`RoleTeamsOf` and `GrantRoleTeamsAsHost`, which both hosts call; the local
authority's directory and seating is `pkg/business/state/teams.go`. Signed in
as Dana at the edge's sign-in page, **Act as this team** on `<target>-user`
opens a session that is that team and nothing else (the session interface's
`OpenTeamCast`: a person may act as a team only if they are a member of it
or could grant every role it holds — the core decides, and a refusal is shown
by name); the
hop then answers with the user's reach alone, and **Back to your own
session** restores hers. Signed in as Carol, the hop answers with
`<target>-user`'s reach and nothing else; signed in as Dana, with
`<target>-admin`'s; signed in as Bob, with a refusal naming that he holds no
role there. The other people the tables name (Maya, Rémi, Alex, Dev, Omar,
`no-roles`, and Zoë's `ops` team at Globex) belong to the test kit's matrix
(`pkg/business/testkit/fixture.yaml`), used by conformance and business tests.
No run is given that matrix.

### The hop side is a conformance target too (2026-11-03)

The suite above proves an authority. The other half of every admitted call,
the hop's stamp and the module-side verifier, is held to the same rule: **one
contract, N implementations, one suite.** A hop or a verifier in any language
is proved by passing `libraries/conformance/hop/go`, not by whoever wrote it,
and no case there is loosened so that an implementation passes. The target has
two halves: `hopconformance.Run`, built on `hoptest`, drives the cases that
need a live authority and more than one verifier (a rotation's overlap, a store
two replicas share, a handler holding its single-use reservation, keys that
cannot be read) against a Go verifier, and runs against `hop.Verifier` in CI;
`libraries/authority-client/testdata/stamps.json` holds the signed admissions
on the wire with the verdict every verifier must reach at a fixed clock, written
by the Go hop library's test and replayed by Go, Python and TypeScript, beside
the bare-token `vectors.json`. The package README lists every case, where each
language proves it, and the gaps it states rather than skips (TypeScript ships
no durable replay store; the hop exists in Go alone). The host-side gate, the
accounts service running the authority suite and serving `RegisterAdmissionKey`,
is codefly-dev/module-saas-starter#1291.

### Each method declares what a call must hold, and Check decides

The declaration is the authority's, not core's and not a host SDK's: the method
option `authority.hop.v1.policy` in `libraries/hop/proto`, generated by
`codefly generate proto`. A method either lists what the call must hold
(`requires`: actions on resource kinds) or says it requires nothing beyond a
checked Work Context (`any_checked_caller`). The console marks `WhoAmI`
(`console.identity` read) and `Version` (any checked caller), and its published
contract carries the marks.

The marks reach the authority in the delivery, and the authority decides:

1. **Delivery.** With the core manifest, the CLI delivers the authority's own
   document, `AuthorityManifestV1`: every method the module's published
   contracts serve, with what each declares. It is signed in the same envelope
   format by the same release key as the core manifest (`libraries/delivery/go`),
   and names that manifest's digest, module and generation. The authority
   refuses a document signed by another key or naming another manifest, and a
   delivery without one leaves the module with no method policy.
2. **Check.** `Check` takes the method. With it, the authority applies what the
   audience module's delivery declares and refuses by name: an action the call
   does not hold (saying what it holds), a method that declares nothing or both,
   a method the module does not serve. Without it, `Check` answers as before.
3. **The hop** asks `Check` with the method and passes the answer on. It holds
   no permission requirements and polls nothing. Codefly supplies its published
   route inventory; the selected destination and declared policy method travel
   together into the single Check decision.

A method that requires several permissions requires them of one resource.
A call that holds each of them, on owners sharing none (a read on one
installation's resources, a write on another's), holds them together on
nothing, and `Check` refuses it by name (2026-11-17, owner's decision;
`policy.Method.Apart`, applied by `decide.AdmitPolicy` and by `policy.Admit`):
`<module> requires <permissions> together for <method>, and the call holds them
on no owner in common`, with where each is held. Before this date the hop
forwarded such a call and the module's reader found it reached nothing. A
grant that selects no owner is held together with anything, named resources
or not, and only owners are compared: a call holding the two on one owner's
different resources is still forwarded, and which resource it reaches stays
the module's question. The Go, Python and TypeScript verifiers read the same
decision (`Apart()`, `apart()`), held to one another by `stamps.json`.

A method may also list what a call carries beyond what it requires
(`Policy.carries`, `MethodPolicyV1.carries`): an effect the module performs on
some calls alone. No decision reads it, and the hop hands the module what the
call holds of it. Delivery holds it to what the module serves (2026-11-17,
`delivered.CarriesServed`): a method carrying an action the module's scope
ceilings do not list, or a kind it does not serve, is refused by name, as is
one carrying resource ids, an owner, no action, or anything beside
`any_checked_caller`. A capability at a module holds nothing beyond the
module's ceilings, so such a permission reached no handler whatever a role
granted, and nothing refused the call: the handler read that nothing was
carried. The local authority dropped the field on the way in until this date.
A module keeps no record of what its methods carry; the hop reads it from the
published contract.

A method requirement names a whole resource kind. Delivery rejects a method
requirement containing resource IDs instead of silently dropping its restriction.
A capability restricted to
resource IDs does not satisfy that requirement, even with a wildcard action;
several restricted scopes do not become a whole-kind grant. A whole-kind grant
alongside restricted scopes still satisfies its declared action. Refusals mark
resource-limited holdings in the diagnostic. `Advise` reports the same refusal
without widening or discarding the checked capability. An advisory result is
not sufficient to issue a hop admission.
Checking a capability without a method and reading its resource scope remain
supported. Modules still own resource visibility, ownership and installation
checks; method admission does not replace them.

Proven live on 2026-10-23 with the CLI of codefly-dev/cli#1128 at 13f7a3e3: the
console's delivery carries its signed document; Maya's `WhoAmI` and `Version`
pass through the hop on the delivered policy; `Check` answers an unserved
console method `NotFound`; and a check naming a method at a module whose
delivery carried no document is refused, while the same token with no method
named is checked as before.

The local authority passes the suite line that proves it ("a check naming a
method applies what the module's delivery declares"), which fails when `Check`
ignores the method. Each host must supply a signed authority document and prove the method cases;
an omitted signer fails conformance. Local results do not establish Accounts parity.

The console imports the option by copying `policy.proto` into its proto tree,
as every module in the fleet copies the option protos it uses. That copy is a
stopgap, codefly-dev/cli#1130: no Codefly library exports a proto, so the CLI
cannot import one module's option into another. A test fails when the copy
drifts.

Not yet:
- **A hop in front of every module.** One hop stands in front of the modules
  the composition lists in the `hop` group: `MODULES` (their principals) and,
  for each, `UPSTREAM_<MODULE>` (a `${endpoint:…}` reference the CLI resolves).
  A call goes to the module its Work Context is addressed to; a context for a
  module the hop does not front is refused before the authority is asked, and
  the authority refuses a method that module does not serve. This repository's
  `playground/configurations/local/hop.env` lists the console. Composing hops is the
  composition's job.
  **Partly closed 2026-12-08.** A module no hop can stand in front of is now
  protected by the in-process profile, and a delivery names which of the two
  protects its module; a host that sets `authority.Config.RequireEnforcement`
  refuses a module that serves methods and names neither
  ([enforcement profiles](#enforcement-profiles-declared-freshness-and-an-unreachable-authority-2026-12-08)).
  Still open, and not this repository's: the CLI writes the profile into the
  delivery it signs, and a composition puts a hop in front of each module
  that names `hop`. Until the CLI does, a run's composition states each
  module's profile itself, which is what lets the local authority require one.
- **The interface, not the provider.** The SDK resolves an endpoint by its
  provider, so the hop names the local authority. An accessor by interface is
  an SDK change.
- **The cell face.** The same decision, called by the mesh's authorization step.

### Enforcement profiles, declared freshness and an unreachable authority (2026-12-08)

Three additions, none of which changes what `Check` decides. They are the
mechanism; the rule a module's owner reads for an unreachable authority is
stated with the contract's invariants.

**Two enforcement profiles.** A module is protected by one of two things, and
its delivery says which (`AuthorityManifestV1.enforcement`):

| Profile | What asks `Check` | What the module trusts |
|---|---|---|
| `hop` | The hop in front of the module (`libraries/hop/go/forward`) | The hop's signed admission, verified per call (`hop.Verifier`) |
| `in-process` | The module's own SDK, in front of its handlers (`libraries/authority-client/go/enforce`: `Enforcer`, a gRPC server built from `ServerOptions`, an HTTP `Handler`; `inprocess.Handler` in `libraries/hop/go/inprocess` for a Connect listener) | Its own interceptor chain: a method reached around the check is checked by nobody, which the startup probe (`Enforcer.Probe`, `ProbeHTTP`) is there to find |

Both ask the same `Check` with the same token, audience and method, through
one piece of code (`enforce.Answers`), so the authority writes the same
decision record for both and a caller reads the same refusal, by code and
reason. The one difference a refusal may carry is the noun naming who refused
(`the hop`, `the in-process check`). The in-process check also authenticates
the Work Context itself against the authority's published keys on every call,
a reused answer included, and refuses an answer naming another context than
the one presented: nothing else in the module's process proves the answer. A
handler reads who the call is for with `hop.FromContext` under either profile,
`Claims` included; under `in-process` the identity carries no `Admitted`,
which is the hop's signed admission.

The two are held to one behaviour by running both for real
(`libraries/hop/go/forward`: `TestTheInProcessCheckDecidesWhatTheHopDecides`):
the hop as a host builds it (`forward.New`, both faces, the module's Verifier
behind it) and the in-process check as a module builds it, in front of the
same module and one authority. Every call is sent to both, over gRPC, a gRPC
stream, HTTP, Connect and a Connect stream, and must be answered alike: code,
HTTP status, reason, `Retry-After`, the handler reached or not, the identity
it reads, and the asks sent to the authority. That includes:

- a route the module does not serve: both refuse `NotFound`. A gRPC method no
  handler is registered for is checked like any other under `in-process`,
  never answered `Unimplemented` to a caller nobody checked, and a Connect
  listener is served through `inprocess.Handler`, which checks every request
  before a handler is chosen. The interceptor (`inprocess.Connect`) asks
  nothing itself: it runs a handler only when `Handler` checked the call, and
  checked it as the procedure the handler serves, so a listener mounted
  without `Handler`, or one whose mux strips a prefix after the check, refuses
  every call (`Internal`) instead of serving what nobody checked;
- a Connect procedure asked for with a GET: a hop publishes a Connect
  procedure as its POST alone, and both refuse the GET;
- a path whose reading could change at a later router: both refuse
  `InvalidArgument` before the authority is asked;
- the health service, a method like any other to both: the hop forwards
  nothing its routes do not publish. A module whose runtime probes its
  listener directly says so (`enforce.UncheckedHealth`), and then the unary
  `/grpc.health.v1.Health/Check` alone passes unasked, by the module's own
  choice; `Watch` never does.

A module that names what it serves (`enforce.Serving`) refuses the rest
unasked, as the hop refuses a call no published route admits; one that does
not asks the authority, which refuses an unserved method.

A delivery naming any other profile is refused by name
(`decide.ValidEnforcement`). The in-process profile trusts the module's own
process, so a host composes it only for a module it lists
(`authority.Config.PermitsInProcess`): the name on a delivery is never enough.
That is the host's standing statement, held at every read of a delivery: a
re-read that changes the held generation is a redelivery and cannot name the
profile for an unlisted module, and a module the host lists no longer is
refused, by name, the next time its delivery is read
(`Service.UnpermittedInProcess` names such modules for a host whose store
outlives its configuration).
A delivery naming none composes as before, unless the host requires one:
`authority.Config.RequireEnforcement` refuses a new generation of a module
that serves methods and names neither (`decide.Unenforced`;
`decide.UnenforcedIn` lists them for a composition gate), and a re-read that
would drop the profile of a held one. It is off by default in the shared
core. The local authority requires one: a composition states the
profile of each module it serves methods from (`enforcement:` in the fixture
composition document), a delivery that names none takes the stated one, and a
module stated nowhere is refused at delivery.

**Declared freshness per method.** `authority.hop.v1.Policy.freshness_seconds`
on a method, delivered as `MethodPolicyV1.freshness_seconds`, returned by the
authority with each admitted check as `CheckResponse.freshness_seconds`:

- `0`, the default: the enforcer asks `Check` on every call.
- `N`: an admitted answer serves later calls of the same Work Context to the
  same method at the same module for at most `N` seconds, counted from when
  the check was asked, and never past the Work Context's expiry. No call it
  serves extends it. A refusal is never reused, and neither is advice that
  reports a refusal.

What the authority answers is the declared freshness, cut by what only ever
shortens it (`authority.Service.ReusableFor`):

- **The host's ceiling.** `authority.Config.MaxFreshness`, 60 seconds unless
  the host sets another (`DefaultMaxFreshness`); negative reuses nothing. It
  is the host's alone: a delivery that declares more is answered the ceiling,
  so no module decides how long a revocation may take to be seen.
- **What an administrator approved.** A redelivery that lengthens a method's
  freshness is a widening like any other (`decide.Widens`,
  `decide.ReachWidensWithin`): the review shows it, the installation offers an
  upgrade, and the approved value is what is answered until an administrator
  approves the new one. A consented solution's approved reach holds the
  freshness it approved for each operation, and bounds it the same way.
- **Single use.** A capability that is not idempotent is answered `0`, and the
  enforcer keeps nothing for one whatever it is answered: the check that
  admits a single-use capability consumes it, and an answer served again would
  admit it twice.
- **A declared dependency.** A capability whose last hop exercised a declared
  service dependency is answered `0`: its declaration and approval are read at
  each check and held in no reach a freshness was approved in.

Consent bounds a freshness only where a consent stands. The module's own
work, and a call in an organization that holds no installation of the
audience, came through no approval: for those the declared freshness is
bounded by the host's ceiling alone.

`CheckResponse.context` is the presented token's claims, unchanged: a host
answers the context it verified and never one it rebuilt field by field.
An enforcer believes an answer only when it names a verified Work Context,
addressed to the module that asked, with an expiry still ahead, and that
context is the one the call presented, field for field, read from the token
itself. Anything else (an empty reply, a context for another module or
another owner, one with no expiry) is no answer: the call is refused
`Unavailable` and nothing is kept, under both profiles. A kept answer's age is
counted on the wall clock and on the runtime's monotonic clock, and the older
reading wins: neither a machine that slept nor a wall clock set back stretches
the bound.

So a revoked principal, a suspended subject (`Suspend`) and a capability
issued under a revoked delegation (`RevokeDelegation`) are refused on the next
call with `0`, and within `N` seconds of the last admitted check, never later,
with `N`. Unattended work composes the same way
(`TestAKeptAnswerForUnattendedWorkDoesNotOutliveWhatStopsIt` in the shared
core): a synthetic identity's capability, and an agent's held to what its
tools declare, stop being served within the bound once the identity, the
workload that minted for it or the agent is suspended, the minter is
uninstalled or withdrawn, the identity leaves the host's configuration, or the
agent's declaration narrows. A refusal by the authority ends every answer kept for that Work
Context, at every method. The enforcer holds no table of its own: it reuses an
answer for exactly what the authority returned with it. A declared freshness
and an enforcement profile are part of the module's declaration, so the digest
a consent approves covers them (`authority.OfferDigest`); a declaration that
names neither keeps the digest it had.

A served call inside the bound makes no `Check`, so the authority records no
decision for it. The check that admitted the window names its decision
(`CheckResponse.decision_id`), and the enforcer reports each call it served on
the kept answer against it (`enforce.Answers.Reused`, `enforce.OnReuse`,
`forward.Config.Reused`), for its host to record.

**When the authority cannot be reached.** An enforcer refuses the call
(`Unavailable`), unless an answer it already verified for that exact call is
still inside the method's declared freshness, in which case it serves it.
There is no other fallback: with `0` an unreachable authority admits nothing,
and a Work Context the authority never checked is refused whatever its method
declares. An authority that does not answer inside the enforcer's own deadline
(`enforce.CheckTimeout`) is one that cannot be reached. A check that fails
(`Internal`, `Unknown`, `Aborted` and the like) is not a check that refused:
the call is still not admitted, and it is answered `Unavailable` as a check
that reached no verdict, never as the authority's refusal, which a caller
reads as final and a host records as the authority's. A failure that repeats
(`Unimplemented`, `OutOfRange`, `AlreadyExists`: the authority does not serve
the check as asked) is answered `PermissionDenied` instead, still as the
enforcer's own: answered as retryable, it would be retried for ever.

The conformance suite proves the host's half with the shipped in-process check
on a clock each case moves (`libraries/conformance/go/freshness.go`, cases
named `freshness:` and `enforcement profiles:`, all registered under the
Installations profile): the freshness `Check` names, held to the host's
ceiling; a longer freshness answered only once approved; a revoked principal,
a suspended person and a revoked delegation's capability refused within the
declared freshness, never later, and on the next call with `0`; a declared
dependency's capability asked about on every call, and refused on the next
once its approval is withdrawn; an
unreachable authority, with `0`, inside `N` and after `N`; one decision
record for one ask; and the profile a delivery may name. A host supplies
`Fixture.Enforcement` (the decisions it recorded, its ceiling, whether it
requires a profile); omitting it fails each case by name.

Left, outside this repository:

- **The CLI** copies a method's `freshness_seconds` from its published
  contract into the delivery, and writes `enforcement` (`hop` for a module
  the composition's hop fronts, `in-process` for a module whose contract
  says so). Until then no delivery it signs carries either, every method is
  checked live, and only a host whose composition states the profiles (the
  local authority) can require one.
- **Accounts** returns `freshness_seconds` and `decision_id` from its `Check`
  (`Service.ReusableFor` in the shared core answers the first), sets its
  ceiling and the modules it permits the in-process profile, keeps the new
  fields in its store (`storetest` fails a store that drops them), declares
  the `conformance-fresh-*` delivery workloads and supplies
  `Fixture.Enforcement`.
- **Python and TypeScript** carry the new fields in their generated
  bindings; the in-process enforcer exists in Go alone.

**Release order.** A module here that builds another from this checkout (a
`replace` to its directory) is built against that module's tree, and a
consumer outside this repository reads its `require` and never its `replace`.
So each such `require` names the version that carries what the checkout
builds against, for every module of the repository, tagged or not, and
[`docs/release-order.json`](docs/release-order.json) lists them in the order
their versions come to exist:

- a module that is not tagged is required at the pseudo-version of a commit
  on main, and the file records the digest of its tree: a change to the
  module fails the build until a version to come is named;
- a module whose tree is the one its newest tag carries is required at that
  tag, and the file records the digest the same way;
- a module a change moves is required at the tag to come (`next` after
  `released` in the file, with `carries` saying what it adds), pushed after
  the merge and each only once those above it exist. A version to come that
  adds API, or cases a host must newly pass, is a minor version and never a
  patch: a consumer that takes patches takes no new obligation.

What the file records now, written from it and never by hand:

<!-- release-order:begin: generated from docs/release-order.json by `go run ./cmd/releaseorder -write` in tools/packagegate; do not edit between these markers -->
| Order | Library | Released | To come |
| --- | --- | --- | --- |
| 1 | `libraries/resources/go` | not tagged; required at `v0.0.0-20261209223401-7d5e322fb126` | nothing: its tree is the one the released version carries |
| 2 | `libraries/delivery/go` | `libraries/delivery/go/v0.1.0` | nothing: its tree is the one the released version carries |
| 3 | `libraries/solutionhost/go` | `libraries/solutionhost/go/v0.3.0` | `libraries/solutionhost/go/v0.4.0`: Sign optional production, test and generated source counts for each delivered unit. |
| 4 | `libraries/authority-client/go` | `libraries/authority-client/go/v0.8.0` | nothing: its tree is the one the released version carries |
| 5 | `libraries/hop/go` | `libraries/hop/go/v0.6.3` | `libraries/hop/go/v0.6.4`: Strip caller identity assertions and credential aliases from HTTP and gRPC forwarding. |
| 6 | `libraries/fixture-composition/go` | `libraries/fixture-composition/go/v0.1.0` | nothing: its tree is the one the released version carries |
| 7 | `libraries/authority-core/go` | `libraries/authority-core/go/v0.8.0` | `libraries/authority-core/go/v0.8.1`: Use the hop that removes caller identity assertions and the solutionhost reader for optional source counts. |
| 8 | `libraries/conformance/go` | `libraries/conformance/go/v0.4.3` | `libraries/conformance/go/v0.4.4`: Use the solutionhost version that validates optional source counts. |

Tags to push after the merge, in this order, each only once every one above it exists:

1. `libraries/solutionhost/go/v0.4.0`
2. `libraries/hop/go/v0.6.4`
3. `libraries/authority-core/go/v0.8.1`
4. `libraries/conformance/go/v0.4.4`

Then the record, at once and before any other pull request merges: in `docs/release-order.json` each of these becomes `released` (with `next` equal to it, its `carries` removed and its `tree` recorded), and this account is written again from it (`go run ./cmd/releaseorder -write` in `tools/packagegate`). From the first tag pushed until that pull request lands, the package gate fails every pull request, on purpose: a version recorded as to come is a tag already (`TestTheVersionsTheReleaseOrderNamesAreHeldToTheRepositorysTags`). So the tags are pushed when nothing else is waiting to merge, and the record is the next thing merged; a pull request open meanwhile is rebased on it.
<!-- release-order:end -->

Once a tag is pushed, `released` is set to it in the file (and `carries`
removed), and the block above is written again:
`cd tools/packagegate && go run ./cmd/releaseorder -write`.

`tools/packagegate` holds every `go.mod` to the file
(`TestEveryModuleNamesTheReleaseThatCarriesWhatItBuildsAgainst`): a module
built from the checkout that the file does not list, a `require` that names
another version than the one that carries the tree, and a tree that moved
behind its pin each fail the build. Where the history is at hand it also reads
each recorded tree from its commit (`TestARecordedTreeIsTheOneItsCommitCarries`).
It holds the file to itself and to the repository: a library is listed
once; what a version to come `carries` is one line of plain text (it is
written into this page as it stands, so no line break, control character,
HTML or table bar); a library recorded as released does not require
another's version to come; every version recorded as released is a tag, and
no version recorded as to come is one already
(`TestTheVersionsTheReleaseOrderNamesAreHeldToTheRepositorysTags`). The two
checks that read the repository's history and tags fail in CI and under
`make verify` when the checkout has neither, and anywhere else are skipped,
never passed, with a line on standard error saying the release order was
not checked. It holds this account to the file as well
(`TestTheReadmeStatesTheRecordedReleaseOrder`): the block between the two
markers is the file rendered (`packagegate.RenderReleaseOrder`), byte for
byte, and the account names no version anywhere else, in code marks or out
of them. The account is not checked as prose, which can be wrong in more
ways than a reader of prose can list; nothing in it but the block says which
versions exist, which are to come, or in what order.

## The artifact interface: a person's consent to what a module runs (2026-10-24)

Robin runs an authored agent (a folder compiled to a configuration, a source's
imported bundle version) only after its host approved the exact artifact for
the installation, in person, and re-authorized it at each run; it asked the saas
host through accounts' module capabilities, and on the authority it refused to
start with either of its two artifact policies named. The authority now
implements that consent as a fifth interface, `host.artifact.v1.ArtifactService`
(proposal: handbook `proposals/2026-10-24-the-authority-approves-authored-artifacts.md`):

- `Approve(installation, policy, identity)` records the person's consent;
  `Authorize` answers the standing approval for a run; `Revoke` withdraws it for
  good. An identity is the module compiler's canonical export (schema, source,
  subject bytes, contracts, expected revision); the approval's digest is
  `sha256:` of its deterministic encoding, its name `host/approved-artifacts/<uuid>`.
- **A policy is a resource kind at the module**, nothing more: approving and
  revoking need its `activate` action, held by a person present (a human owner
  with no module acting between, in a context addressed to the asking module);
  a run needs its `run` action, which a delegated context may carry. What a
  person may approve is what their roles grant at the module, which the
  authority already decides, so there is no policy document and no second
  permission table. Robin's two policies both name `robin.intents`.
- **An installation names its namespace** (`Installation.namespace`, from the
  installation interface's `List`): `<organization>.<target>` for a module
  installed by composition, so a bound conversation's intent is
  `acme.robin/field-naturalist` and no module chooses which source an
  installation may run.

Approvals persist in the module's own store (`modules/authority/services/store`,
the `approvals` table), as accounts keeps its own in its store when it implements
the interface: consent is runtime state a person created, not fixture, and a
restart that forgot it refused every run of the approved artifact while the
consuming module kept its installation. A run that composes no store keeps
them in memory, and the local authority says which at boot
([the module page](modules/authority/README.md)). The fixture grants an Acme
admin `robin.intents:activate` and an editor `robin.intents:run`.

**Published as `codefly.dev/artifact@0.1.0`** (`interfaces/artifact`, 2026-10-27):
`host.artifact.v1.ArtifactService` with `Approve`, `Authorize` and `Revoke`,
the proto above unchanged. The local authority's grpc endpoint declares it
beside the other host interfaces; a host serving the same service declares it
the same way.

**One decision, in the shared core.** Who may decide is
`authority.DecideArtifact` over `decide.Artifact` (`libraries/authority-core/go`),
which every host calls before it reads or writes its own approvals; the
approval's digest is `decide.ArtifactDigest`. The definition, as the proposal
states it: the policy is a resource kind the module serves; approving and
revoking need the person present holding its `activate` action at the module,
a run its `run` action, held on the whole kind (a scope limited to some ids is
refused, since an identity names no resource of the policy), administrator or
not; the installation is the asking module's own, active, at the parent's
organization, and any other is refused alike (`decide.ForeignInstallation` for
another organization's or a missing one, so nothing of another organization is
learned); the source is the installation's namespace; the digest is `sha256:`
of the identity's deterministic protobuf encoding, so the revision is part of
what was approved; every answer carries the revision the approval was given
at. A request missing its policy or identity is `InvalidArgument`; every other
refusal is `PermissionDenied` with its reason.

`conformance.RunArtifacts` (`libraries/conformance/go/artifact.go`) is the
shared case both hosts run, over the published interfaces only, and the local
authority runs it in `plugins/registry_test/artifact_test.go`. Its fixture is a
module installed at one organization under one policy, an administrator and a
non-administrator approver holding the policy's `activate` and `run`, a member
holding `run` alone, another module's credential, and another organization's
administrator. Before this change the local authority answered `NotFound` for
another organization's installation and let a module name another module's
installation at its own organization; both are refused now.

## The access interface: grants on a collection, a document or a version (2026-11-24)

A sixth interface, `host.access.v1.AccessService`, published as
`codefly.dev/access@0.1.0` (`interfaces/access`): `Grant`, `Revoke`,
`ListGrants`, `Forget`, `Check`, `CheckBatch` and `ListViewerGrants`. The host writes and
answers every grant; the module serving the kind asks, forwarding the caller's
Work Context and attesting where the resource sits (its owner and the
collections above it) from its own rows. A module stores no grant and
registers no document here, so a move needs no host write: a grant on a
collection stops matching when the placement names another, and a grant on
the document follows it.

- **Who is asking is the verified Work Context alone.** No request carries a
  viewer, a tenant or an owner. The module asking is proven by its workload
  credential and must be the one module serving every kind it names, the rule
  `AttachResource` uses.
- **The decision** is one shared core package,
  `libraries/authority-core/go/access` (`Decide`), over its own `access.Store`,
  separate from `authority.Tx` so a host that implements the latter keeps
  building. The capability must hold the action on the kind at all; then the
  owner and every actor of the chain must hold the resource (the owner alone
  for an installed-content read, a host's own class of binding, injected as
  `access.Config.InstalledContentRead`), by role scope or by an unexpired grant
  to them, a team of theirs or their installation.
- **A grant** is one per organization, reference (kind, id, version) and
  subject (a person, a team or an installation); a re-grant refreshes its
  actions and expiry. It gives `read`, `write` or `share` and nothing else.
  Granting, revoking and listing need `share` on the kind and either the
  target's owner as the module attests it or `admin` on the target or a
  collection above it. A grantee whose share gives `share` shares on only
  what that share gives, on the reference it is on and for no longer than it
  lasts, and revokes the shares they made; they never list the grants. Nobody
  grants what they do not hold, and `delete` is never granted.
- **A share made on never outlives the share it was made from.** A grant a
  grantee makes records the grants that gave them `share` there
  (`domain.AccessGrant.Sources`), and decides only while one of them is still
  the same grant (same key and id), still its grantor's (made to them, a team
  they still belong to, or their installation), still covers the reference
  where it sits now, and itself still stands for `share` and the action. So a
  revoke, an expiry, a re-grant narrowed below `share`, a team left, an
  uninstall, a `Forget` or a move out of the collection anywhere up the chain
  ends every share below it, transitively, on the next decision. The rule is
  evaluated when a decision is made (`access/lineage.go`), never by deleting:
  the change that ends the source is the only write, so a decision asked at
  that change's revision already sees it. Revoking a share and making it
  again is another grant: nothing that rested on the first comes back until
  its grantor makes it again. A grant refreshed while it stands stays the
  same grant, so narrowing it and widening it back restores what rests on it.
  A grant that stopped standing is not listed, is nothing to revoke, and is
  replaced by the next grant at its key. A grantee refreshes and revokes the
  grants they made and no other.
- **`Forget`** ends every grant on a reference the serving module removed:
  the grants on exactly the target, or every version's. It answers how many
  there were and is idempotent, so a module sends it from an outbox until it
  is answered. Only the kind's one serving module asks; the Work Context
  names the organization and need hold nothing on the resource.
- **Revoking nothing is not a revocation**: `Revoke` of an absent or expired
  grant is `NOT_FOUND` "nothing was revoked", after the caller was authorized.
  `InstallationService.RevokeRole` stays idempotent for its existing callers,
  and its answer gained `Installation.grant_removed`, which a caller that
  revokes on purpose reads.
- **An uninstalled installation's grants never decide again.** The local
  authority forgets them in the uninstall's own transaction (`access.Journal`
  over the in-memory store, which carries both); a reinstall keeps the id and
  the principal and none of the grants.
- **`AccessRevision`** names a state of one organization in the host's own
  commit order (`access.Revision`: an epoch and a sequence, opaque to a
  module). Every change and every answer returns one. A check may name a
  minimum (`min_revision`, `item_min_revisions`) or ask for the newest state
  (`FRESHNESS_HEAD`), and is then never decided on an earlier state: a reader
  behind the minimum is read again for `access.Config.LagWait`, then
  `access.Config.Primary` is, and when that does not answer the call is
  `UNAVAILABLE` `stale_revision`. Another organization's revision is
  `INVALID_ARGUMENT` `revision_foreign`; one the host never issued is
  `FAILED_PRECONDITION` `revision_unknown`. A host that does not serve
  minimums yet (`access.Config.MinRevisions` false) refuses every such
  request `FAILED_PRECONDITION`, never ignoring it. The local authority
  serves them: its sequence is the in-memory store's commit counter, and its
  epoch is new at every start, so a revision stored before a restart is
  unknown after it.

`conformance.RunAccess` (`libraries/conformance/go/access.go`, cases H1 to H24 and F1 to F4,
listed in [its README](libraries/conformance/go/README.md)) is the shared
suite both hosts run, and `conformance.RunAccessRevisions`
the one a host that serves minimums also runs (R1 to R16); the local authority runs both
in `plugins/registry_test/access_test.go`. `storetest.RunAccess` and
`storetest.RunAccessSequence` are the contract every `access.Store` meets.

**The access core journals inside its transaction (2026-12-09).**
`access.Config.Journal` is the access core's equivalent of
`authority.Config.Journal`: a grant made or refreshed
(`access.granted`), a revoke (`access.revoked`) and a forget that ended at
least one grant (`access.forgotten`) each call it last in the write
transaction, and the grants an uninstall ends are recorded through the same
hook inside the uninstall's transaction, naming each grant
(`access.JournalRecording`, or `access.EndInstallationGrants` for a host
with its own stores; `access.forgotten` with reason
`installation.uninstalled`), with the transaction the host's store opened, so a host writes
its audit record with the change and no longer wraps the store's transaction
to do it. A journal that fails aborts the change; nil journals nothing.
**What the hook guarantees a host.** Every record is handed to the host
last in the transaction that makes the change, so the host writes it with
the change or the change does not happen. A record names its kind, the
organization, the actor and a subject, and in its detail:

| Change | Kind | Subject | Detail |
|---|---|---|---|
| a grant made or refreshed | `access.granted` | the grant's id | `module`, `kind`, `resource_id`, `version`, `subject_kind`, `subject_id`, `actions`, `granted_by`, and `expires_at` when it expires |
| a revoke | `access.revoked` | the grant's id | the same, of the grant as it stood. The row is already deleted when the hook runs, so `granted_by` and the rest are in the record or nowhere |
| a module forgetting a reference | `access.forgotten` | the resource's id | `module`, `kind`, `resource_id`, `version`, `every_version`, `grants` (how many), `grant_ids` and `subjects` (`kind:id`), one entry a grant, in one order |
| an uninstall | `access.forgotten` | the installation's id | `reason` (`installation.uninstalled`), `subject_kind`, `subject_id`, `grants`, `grant_ids` and `references` (`kind/id` or `kind/id@version`), one entry a grant, in one order |

Each list is joined by commas, with a `%` inside a name written `%25` and
a `,` written `%2C` (`access.JoinNames`; `access.SplitNames` reads it
back): a resource id or a subject's id may hold a comma, and joined bare
the two lists of one record stopped lining up. A name with neither
character is written as it always was.

A record names every grant its change ended, or none. Where the change
ended at most `access.JournaledGrantsLimit` (256) grants, each is named.
Where it ended more, a forget's record and an uninstall's alike name no
grant: they say how many (`grants`) and carry `grant_ids_sha256` in place of
the two lists. That digest is defined so anyone holding the ids can compute
it, whatever host wrote the record (`access.GrantIDsDigest`): the SHA-256,
in lower-case hex, of the grant ids sorted bytewise ascending (by their
UTF-8 bytes), each followed by one line feed (`0x0A`), concatenated. It does
not depend on the order a store lists grants in, which the contract does
not fix. Past the limit or not, the hook is also handed every grant
ended, whole (`domain.Event.Ended`, outside the event's encoding): the
detail is the compact record the core vouches for, and the list is the
host's to store as it chooses, so which grants ended, and whose, is never
lost to the limit. The local authority does not store that list: its
journal lives in an image rewritten at every commit, keeps each change in
at most 704 bytes of JSON (`state.AccessChangeMaxBytes`), and a change
larger than that as its kind, organization, actor and subject, its size
and the SHA-256 of the whole record, with, for a change that ended grants,
how many (`grants`) and `grant_ids_sha256`, and no grant named. That is
reached at about a dozen grants, far below the 256 the core's record names:
a bound of the local journal, not of the contract. Nothing is
journaled for a change that changed nothing. Until 2026-12-10 `granted_by`
was in no record, and a module's forget recorded a count alone.

A host that journals an uninstall's grants
(`access.EndInstallationGrants`, or `access.JournalRecording` on its
authority journal) takes on two things with `authority-core` v0.6.0:

- **its store lists expired grants when asked with no instant.**
  `EndInstallationGrants` lists the installation's grants
  (`AccessGrantsTo` with a zero time), deletes them, and refuses the
  uninstall when the two counts differ. A store that leaves expired grants
  out of that listing and still deletes them would have every uninstall of
  an installation holding an expired grant refused. The contract always
  said a zero instant lists expired grants; `storetest` now holds a store to
  it for the listing by subject, so such a store fails its own suite and not
  an uninstall in production. Refusing is deliberate: a record naming fewer
  grants than ended is false where an auditor reads, and committing with no
  record is what the journal exists to prevent. A refused uninstall leaves
  everything as it was and is retried; a host that must uninstall meanwhile
  calls `ForgetInstallation`, which journals nothing and says so;
- **the record of a large uninstall carries a digest, and no id.** An
  uninstall that ends at most `access.JournaledGrantsLimit` (256) grants
  names each, by id and by reference. One that ends more names none: its
  record says how many and carries `grant_ids_sha256`, as above. The ids
  are still answered to the caller.

`TestAGrantAndItsJournalRecordCommitOrFailTogether`
and `TestAnUninstallJournalsTheGrantsItEndsOrDoesNotHappen`
(`libraries/authority-core/go/access/journal_test.go`) hold both halves:
the record the journal wrote is rolled back with a refused change, and
committed with an accepted one. The local authority records through it,
bounded (`State.AccessChanges`, the newest 1024, each kept in at most 704
bytes, which full add 0.62 MiB and never 1 MiB to the image its durable
store writes at every commit: `docs/production-profile.md`), as its own
record in the store the change is written to: its access suite run checks each kind was
journaled, a commit the store's journal refuses leaves no record
(`TestTheAccessJournalCommitsWithTheStoreAndOutlivesTheProcessWithIt`), and
on a store that outlives the process the journal is read back change for
change after a restart
(`TestTheDurableLocalAuthorityKeepsItsAccessJournalAcrossARestart`).

## The edge: the browser's origin (2026-10-23)

The edge is the authority module's third service. It is the auth gateway's
role in a run without saas: the one origin a browser talks to, so a page or a
playground works the way a frontend does in a cell. A frontend sends a browser
with no session to `/auth/sign-in?return=<path>`, the host's sign-in page. It
lists the people the authority's fixture defines (the session interface's
`ListFixturePeople`; a host with a real identity provider lists none), and the
chosen one is signed in and returned to the path. Each listed person carries
`FixturePerson.organization_display_name` from the host's organization record.
The edge displays that name with the organization ID in its title; older hosts
that omit the additive field display the ID. A person without an organization
has no organization label. Configured `SIGN_IN_CHOICES` retain their order. The edge keeps the bearer in
an `HttpOnly`, `SameSite=Lax` cookie, so the page holds no token. Signing in
and signing out are writes: each must come from this origin, a return to
another site lands on the root, and a non-browser caller signs in with a JSON
`fixtureToken`. A browser that holds a session sees, above the people, who it
is and the organisation's teams, each with **Act as this team**: a form posted
to `/auth/act-as`, which asks the authority (`OpenTeamCast`) and, allowed,
makes the browser the cast session while keeping the one it came from in a
second cookie (`edge_session_parent`), so **Back to your own session** is a
form too and never a second sign-in; refused, the page says why
([the edge](modules/authority/services/edge/README.md#act-as-a-team)).

`/auth/session` answers who is signed in (`personId`, `organizationId`,
`personDisplayName`, `organizationDisplayName`, `roles`, `teamIds`, and
`castTeamId` when the session is a cast), the `installations` the person may use, each `{id, target}`, which a
frontend binds its calls to (a robin conversation names its installation), and
`refused`, the reason for each other target. Both come from `Issue`, once per
module the edge routes, as a call to that module would: a target is usable when
the authority issues the person a Work Context there, and its id is the
installation the context is sealed to. A member reads this as well as an
administrator, so the installation interface's `List`, an administrator's read
a host refuses a member, decides nothing here. A person who holds nothing at a
target and an organisation that never installed it are each refused with the
authority's own words. `List` is asked only for each installation's
`namespace`, which no member's read carries yet, so the namespace is named for
whoever the host lets list. An installation id is a canonical UUID, as the host
issues, named by organisation and target so it is the same on every start: a
module's stored rows keep naming it.

An authenticated `/auth/session` response also supplies `moduleApiBase: "/"`:
the explicit origin-relative base of this edge's public module procedures. Each
installation it lists also carries its own `moduleApiBase`, the page route this
edge serves a page of that target at (`/api/solutions/<target>/proxy/_browser`),
which a playground shell hands its module page instead of spelling the route.
Standalone pages pass this optional host field to their solution binding's
`moduleApiBase` for generated module clients, retaining their cookie fetch.
An older host may omit it; consumers preserve absence and report an unavailable
module connection instead of substituting an empty base or inferring an origin.
Unauthenticated and failed session reads publish no connection. This field is
not a permission and does not change the solution-runtime `apiBase` or relay
paths. Listener and upstream endpoints stay server-side, resolved by the
existing SDK and delivered composition references; no private address is
projected to the page.

Each call is routed by its path: `/v1/<module>/…` to the module's REST face,
`/<package.Service>/…` to its Connect face, and every other path to the
frontend. For a module call the edge issues a Work Context for the person at the
module (`Issue` with the module as the audience and no scopes, so the token
carries what the person's roles grant there). It caches the context until
shortly before it expires. It strips `Authorization`, `Cookie` and every
`x-codefly-*` header the browser sent, then sets `x-codefly-work-context` and a
fresh `x-codefly-effect-id` (`receipts.EffectIDHeaderName`) for the call, dropping
any `Idempotency-Key`, the SDK's other spelling of the effect id. An
operation that keeps receipts (Codefly's `sdk-go/receipts`) requires an effect id
on every call; the edge names each one so a browser never can, and so can never
replay another person's receipt. Each module call is its own effect: a browser
retry is a new attempt. The
module's faces dial the hop, which checks the method. A write authenticated by
the cookie must carry this origin in `Origin`. Each refusal names its reason.

The routes come from the composition (`playground/configurations/local/edge.env`) until
the authority's registry of composed modules serves them. The edge declares no
dependency on the modules it routes, so the run delivers their addresses as
`${endpoint:…}` references, never through an SDK query.

Proven live on 2026-10-23 with the records and document stores behind the hop:

| Call through the edge | Answer |
|---|---|
| No session | 401: sign in at `/auth/sign-in` |
| Remi signs in, lists record types over REST | 200 |
| Remi lists record types over Connect | 200 |
| The same Connect call with a foreign `Origin` | 403: a write must come from this origin |
| Omar, who holds no role, asks for records | 403: the authority refused this person at records |
| Maya (viewer) defines a record type | 403 from the hop: requires `records.types:define` |
| Maya sends a forged `x-codefly-hop-person: remi` | stripped; answered as Maya |

The document store's Connect face still transcodes in process at go-grpc agent
0.1.58, so a Connect call to it reaches the store without the hop's stamp and
is refused as unauthenticated: it fails closed, and works once the store is
synced to the agent whose Connect face dials the hop, as the record store is.

## Resume a page conversation

A signed-in client using a page binding can send one `Codefly-Page-Task`
header with 48 lowercase hexadecimal digits derived from a random conversation
identifier. Keep that value with the conversation across retries. Use a new
value for independent work. The edge consumes it, asks the issuer on each
call and returns `Codefly-Page-Task: v1` on successful issuance. Check for
support on a read before starting work. The edge never stores caller-chosen
keys in its shared credential cache. Each poll costs a fresh issuance.

Only the authenticated edge supplies `page_task_key` with a person and page.
The issuer derives the task from the key, issuer, organization, person,
acting cast, page principal, page installation, binding and audience. It
checks current grants each time. Revocation prevents access. Restoring
the same role to the same person can restore access to the same task.
A new installation or a different conversation selects another task.
The key grants no permissions and cannot replace an operation ID.
Calls without it retain the existing behavior.

Upgrade issuer and edge together before clients. A keyed request to an older
issuer fails closed at the upgraded edge. Never replay an uncertain legacy
admission under a new key.

## The setup page: install a solution and grant its roles (2026-10-26)

`/auth/setup` on the edge is the run's installation screen, with the words of
the host's install dialog. An administrator sees the solutions the run delivered
(**Modules & solutions**). They review one, choose its **Agent role**, consent to
that exact version and install it. Under **Who may reach it?** they grant and
remove its roles for the organisation's people and teams. A person who is not an
administrator sees the authority's refusal and its reason.

The review is the mapping from a role to tools. For each role the solution
declares, it shows the role's scopes, confined to what the installation owns (or
to the resources attached to it). It lists every composed module operation those
scopes cover, from the delivered authority documents. A Connect binding appears
as a tool only when the owner published it (`tool_published: true`) and the role
covers both invoke and lookup scopes. Core's `runnable.ToolFromPrepared` supplies
the name and effect, including defaults for a published binding without metadata.
A valid workflow-only or legacy binding returns `ErrNotATool`. The review keeps
the operation visible and skips that binding. Invalid bindings still fail review.

**Rollout order.** Both readers use Core v0.21.0. Deploy updated readers
before delivering bindings from the new CLI. Owners must
select their tools and regenerate bindings for them to appear in the review.

Installing a solution and granting a role makes those tools available to the people
granted it. An agent's intent declares which of them it uses. The authority still
decides every call from the person's current grants and the binding. No table is
maintained by hand: `libraries/authority-core/go/offers.Project` joins the
consistent `authority.ReviewedOffer` to the host's composed prepared bindings.
It owns role scopes, operation coverage, attached-resource presentation and tool
selection. Each host adapts its transport-neutral result to its generated protobuf types.
The local provider uses this shared projection; Accounts must adopt the same
package to remove its copied projection and qualify host parity.
Authorization remains in `Service.ReviewOffer`, before projection.

The read is `host.installation.v1.OfferService` (`ListOffers`, `ReviewOffer`),
served by the local authority beside `InstallationService`. It is not part of
`codefly.dev/installation`: a host answers its own product's reads, and
conformance is unchanged. `ReviewOffer` returns the consent tuple from the same
read as the roles it shows. The page posts that tuple to `Install` with a fresh
`operation_id`; a changed offer is refused and reviewed again. An install the
authority did not confirm keeps its exact request, so a retry is the same
operation. Changes are plain forms posted to the edge, from this origin only,
and sent through the generated clients with the person's own session.
[The edge page](modules/authority/services/edge/README.md#the-setup-page) has
the details.

### The Setup tab's Connect face (2026-10-27)

The edge serves the host's installation reads and changes (`InstallationService`
List, ListHeld, Review, ListRoleGrants, GrantRole, RevokeRole; `OfferService` ListOffers,
ReviewOffer) to the signed-in person over Connect, at
`/host.installation.v1.<Service>/<Method>`, the paths a hosted gateway serves, so
one Setup component calls either with the generated client. The edge sends each
with the person's session and decides nothing; a cookie call must carry this
origin and speak Connect, and no CORS header is set
([services/edge](modules/authority/services/edge/README.md#the-setup-tabs-connect-face)).

A member reads what the solution they use grants: the core's `ReviewOffer` answers
an administrator with the consent tuple, and a member holding a role on the
solution's active installation in their organization (granted to them or to a
team of theirs) with the same roles, operations, tools, ceiling and installation
and no tuple. Anyone else is refused by one reason, before the target is looked
up. `Review` (the tuple alone), `List`, `ListOffers` and the role grants stay as
they were.

## Which resources a context covers (2026-10-23)

`Check` answers for one call. Which resources of a kind a caller may touch,
such as the document collections a person reads, is the authority's other
question: `ListResources(token, audience, kind, action)`. It is decided at the
time of the call, and (corrected 2026-11-17; this paragraph first said the
selection was not carried in the token) from two things. The capability
carries its own selection: each scope's `resource_owner_id` and
`resource_ids`, as issuance cut them. A person's answer is that selection cut
again to what her roles grant now, so a revocation takes effect at once; a
grant made after issue widens nothing the capability does not already name. A
module's or an installation's own work is bounded by its capability alone
(`authority.ListResources`, `grantsOf`).

The answer is a list of grants. Each one covers every resource of the kind or
one id, qualified by the owner the resource must have when the scope selects
one. The wire (`ResourceGrant`) and `libraries/resources/go` also define an id
prefix and a whole-id RE2 pattern of at most 256 bytes; no authority here emits
either. `ListResources` projects scopes, which carry ids and never a matcher,
and no role in the local fixture carries a `resources` matcher. Both forms are
evaluated by a reader that receives one and are otherwise unused.
A resource is covered when any grant matches its id. `libraries/resources/go` is the one
evaluation of grants, used by the local authority to validate its roles, by
the suite, and by any module deciding which of its own resources a caller sees.
The authority knows resources by id only; each module maps ids onto its own.

On the local authority a role's scope may carry `resources`. A scope with
none covers the whole kind. A scope with resources is never issued as the
whole kind (2026-10-26): its ids are the capability's resource ids, so an ask
naming none is issued on exactly those ids, and an ask naming any other id, or
the whole kind, is refused, at the root and at every hop. A token cannot carry
a prefix or a pattern, so one holds only the ids an ask (or the capability a
hop derives from) names that it matches, and an ask naming none carries none
of it. A person's answer is what her roles grant, cut to the ids her
capability names. A module's or an installation's own work is bounded by its
capability alone. A capability that does not hold the action is refused.

The suite line "the authority answers which resources a context covers, by
grant" holds an implementation to a fixture's covered and uncovered ids, an
unheld action, an empty ask that never carries the whole kind, and the refusal
of an ask naming an uncovered id or the whole kind. It fails on an
implementation that answers every resource or issues a resource-scoped role as
the whole kind.

Building it exposed an attenuation bug: the local authority's scope operations dropped
resource ids, so a capability asked for two named resources was issued for the
whole kind. They now keep ids, and an intersection keeps the narrower side
(`pkg/business/state`, with unit tests). The fixture's record kinds are now the
record store's own, `records.records` and `records.types`.

## The document store on the local authority, no saas (2026-10-23)

Proven live, with the document store from obin-ai/module-document-store's
`authority/behind-the-hop` branch (4e295b1) and the record store from its
branch (d506000), composed in this workspace with the local authority as host,
the hop in front of both, and no saas module:

| Call | Answer |
|---|---|
| Rémi (editor) creates `directory/people.csv` through the hop | created |
| Rémi lists the collection through the hop | his document: the store asked the authority which collections he covers |
| Maya (viewer) creates a document | refused at the hop: `CreateDocument` requires `documents:write`, she holds `documents:read, documents.collection:read` |
| Maya lists | nothing: the authority answers `directory/` and `shared-*`, and the store's namespace for this collection matches neither |
| Rémi lists over REST, at the store's REST face | HTTP 200: the face sends the call through the hop |
| The same REST call with no token | HTTP 401 from the hop, naming the gRPC method |
| Rémi's token straight to the store's gRPC port | refused: no stamp |

Every manifest reached the local authority through the composition interface.
The store's host services (jobs, notifications, approvals, record placement,
file fetch) report themselves unwired and idle, and ingest is off because no
runtime is composed. The fixture's collection grants do not yet use the store's
real namespace spelling.

## Delegated resource restrictions

A delegation preserves the exact resource IDs supplied in its WorkScopes.
Omitted IDs grant the whole kind, while named IDs remain a ceiling even when
the grantor and operation binding hold broader authority. Delegate,
GetDelegation, Issue, downstream children and RevokeDelegation preserve that
stored ceiling; requesting an ID outside it is refused. The child reconstructs
the target projection from the stored grant, not from the narrower previous
audience's projection.

Development fixtures use `resource_ids` on delegation scopes. The
`resources` matchers used by roles (IDs, prefixes and patterns) are a separate
contract and are rejected on delegation scopes rather than silently ignored.
The generated gRPC client regression covers the complete delegation lifecycle;
the fixture regression checks exact IDs and matcher-syntax refusal. These are
hermetic local authority checks, not full consumer or SaaS-provider qualification.

A delegation can end by itself (2026-10-28). `DelegateRequest.ttl_seconds`
sets `Delegation.expires_at_unix`, clamped to the host's ceiling
(`Config.MaxDelegationTTL`, seven days by default); zero keeps it until it is
revoked, and a negative lifetime is malformed. The core takes the lifetime in
seconds, the wire's unit, and bounds it before converting, so a lifetime too
large for a duration is the ceiling, never one that wraps to zero. Past it, `Issue` from the
delegation is refused and `GetDelegation` answers `active: false`. Unlike a
revoke, an expiry advances no revision. A newly issued capability's signed expiry
is bounded by both `MaxTTL` and the delegation's remaining lifetime, including
when issuing again near the end; signing that crosses the bound is refused.
For finite module and client delegations, the remaining lifetime and root
mint use one issuance instant: time spent reading revision/seal state cannot
extend that signed window. Verification, child derivation and the post-signing
grant checks still use the live clock, so an expired or shortened grant refuses.
Core's verifier still applies its 30-second clock tolerance. Capabilities minted
before this bound was introduced retain their original signed expiry. The edge
requires a lifetime of a
delegation made from a page ([services/edge](modules/authority/services/edge/README.md#a-page-delegates-a-run-2026-10-28)).

The local authority signs no external client in, and will not (decided 3 December
2026): an MCP client that connects to a solution is signed in by the saas host,
and is tried locally by composing the solution on that host. The shared core
does record scope-free client identities and extends the same delegation to
them, preserving the client actor through downstream module hops; nothing calls
those operations and the public interface does not expose them.
[The acquisition note](docs/mcp-acquisition.md) keeps the work and the owner's
decisions behind them.

Revoking a delegation ends the capabilities issued under it and their
descendants on the next check, and no other capability in its organization: it
no longer advances the organization's authorization revision
([revoking one delegation](#revoking-one-delegation-2026-12-08)). The revoked
delegation cannot issue again. Repeated, unknown or unauthorized revocations
change nothing.

Issuance rereads the delegation after signing, and parent exchanges recheck the
original parent after signing, to prevent concurrent revocation from being
refreshed into new authority. Regressions cover existing-token checks, resource
discovery, descendants, tenant isolation and deterministic issuance interleavings.
This does not qualify the separate cross-audience attenuation or durable custody
contracts.

## Every saas module-authority feature, and where it lives now (2026-10-23)

A module's saas client (`saas-sdk-go/moduleauthority`) is replaced by this
interface and the hop. Nothing is dropped silently: each feature is either on
the interface, with a suite line, or named as belonging elsewhere.

| Saas feature | Where it lives now | Proven by |
|---|---|---|
| The module's own Work Context (`MintModuleWorkContext`) | `Issue` as the workload, through a binding | suite: a workload is issued its own binding |
| The module's operation context for one binding (`MintModuleOperationContext`) | the same `Issue` | the same line; the document store's embedder and trace export use it |
| A child of a caller's token (`ExchangeOperation` with a parent) | `Issue` with the parent token and the module as actor (`hop.Outbound.ForParent`) | suite: a child hop; a delegate chain |
| A lookup child (`ExchangeOperation` with `Lookup`) | `Issue` with `operation: lookup`: the binding's lookup scopes alone (`hop.Lookup()`) | suite: a lookup through a binding carries only its lookup scopes |
| A source's operation context (`MintSourceOperationContext`) and a child by delegation id (`ExchangeOperation` with `DelegationID`) | `Delegate` and `RevokeDelegation`, and `Issue` from a delegation (`hop.Outbound.ForDelegation`): owned by the grantor, the module as actor, re-checked on every issue, renewed by issuing again | suite: a delegation issues as its grantor through its module, until revoked |
| The live revision check that keeps delegation-backed work honest after its token expires (`CheckAuthorizationRevision` with the delegation's binding) | `GetDelegation`, read by the delegation's module (workload credential) or its grantor; anyone else is told it does not exist | suite: the same delegation line reads it standing, then revoked |
| Live seal and revision answers for a module verifying a token (`WorkContextSources`) | the hop asks `Check`; modules verify nothing | suite: a callee refuses what does not verify; the hop's tests |
| Which collections or resources a caller reads (saas `ListReadableSourceCollections`) | `ListResources`, by whole kind or id, each qualified by owner (the prefix and pattern forms are defined and never emitted) | suite: the authority answers which resources a context covers |
| Executable artifact approvals (`Approve`, `Authorize`, `RevokeExecutableArtifact`) | not authority: the signed release (handbook#146) | open |
| Audit (`EmitAuditEvent`, `DeclareAuditEventTypes`) | not authority: the optional audit interface, `codefly.dev/audit` (`host.audit.v1.AuditService`: `DeclareEventTypes`, `Emit`), where a module files its own events under its own name in an organisation it is installed at ([below](#the-two-optional-host-interfaces-audit-and-notification-2026-12-08)). The authority's own record stays the host's journal and never passes through it: each change of authority through `authority.Config.Journal`, each decision and refusal through `authority.Config.Decisions` (below) | core: `TestEveryChangeIsJournaledInItsOwnTransaction`, `TestTheHostIsToldEveryDecision`; a module's own events: suite, optional: a module files its own audit events (the local authority claims it; Accounts: open) |
| Notifications (`NotifyUser`, `NotifyOrgAdmins`) | not authority: the optional notification interface, `codefly.dev/notification` (`host.notification.v1.NotificationService`: `NotifyUser`, `NotifyOrgAdmins`); receiving one grants nothing ([below](#the-two-optional-host-interfaces-audit-and-notification-2026-12-08)) | suite, optional: a module asks its host to notify people (the local authority claims it; Accounts: open) |
| Current installation identity and authored namespace | `InstallationService.Current`, confined to the authenticated module in the parent organization | shared core and public RPC tests; host adoption pending |

The local authority supplies these cases. Each host must run the current suite
against its own provider; missing required fixtures fail. Earlier Accounts
results do not qualify later suite additions.

### The two optional host interfaces: audit and notification (2026-12-08)

The table above named two saas features as "not authority" and gave them no
home. They have one now: two small interfaces of their own under `interfaces/`,
declared, generated and published as the others are.

| Interface | Service | Calls | What it is |
|---|---|---|---|
| `codefly.dev/audit` 0.1.0 | `host.audit.v1.AuditService` | `DeclareEventTypes`, `Emit` | a module files its own audit events in the host's journal |
| `codefly.dev/notification` 0.1.0 | `host.notification.v1.NotificationService` | `NotifyUser`, `NotifyOrgAdmins` | a module asks its host to tell one member, or an organisation's administrators |

Both are **outside the authority's decision path**, by construction and not by
convention:

- Neither issues, checks or widens a capability. No request carries a Work
  Context and no answer is one: an event id or a notification id presented to
  `Check` is refused (the suite asks).
- No decision reads what they hold. `Issue`, `Check` and the access interface
  never consult an event or a notification, so a host that loses them, or
  never serves them, decides exactly the same.
- The authority's own record does not pass through `Emit`. Changes and
  decisions reach the journal through `authority.Config.Journal` and
  `authority.Config.Decisions`; a module's event is filed under the module's
  name, proven by its workload credential, so no module can write a row that
  reads as the authority's.
- What they ask of the host is two facts of its own records: the workload is a
  composed module, and that module holds an active installation at the
  organisation it names. Everything else is the module's word, recorded as
  that (`actor_id` is "who did it, as the module knows them").

A notification's `link` is a path on the calling module's own pages, opening
with one `/`; an absolute URL, a scheme or `//` is refused, so no notification
leads off the host. `NotifyOrgAdmins` answers an id and never who, or how many,
the administrators are, and `NotifyUser` is no membership oracle: a
`person_id` that names no member is answered exactly as one that does, and
nobody is told. Both `Emit` and the two notify calls take an
`idempotency_key`: the same key from the same module at the same organisation
answers the first record and adds nothing.

**Optional means claimed or not.** Each is a conformance profile of its own
(`audit`, `notifications`), resting on `core`. A host that declares its claim
without one is not run its case and is not failed for it. A host that claims
one states `Fixture.Audit` or `Fixture.Notifications` and passes every case. A
host that declares no claim runs everything, as before profiles; a nil fixture
then means it does not claim the interface, and it is held to not serving it
by accident: absent from its contract, or answering `Unimplemented` or
`Unauthenticated`. `conformance.RunHostServices` runs the two alone.

The local authority claims both (`plugins/audit`, `plugins/notification`,
`pkg/business/state/hostservices.go`) with the reference a laptop needs: the
newest 1024 events and notifications in memory, read by `State.AuditEvents` and
`State.Notifications`, forgotten at a restart. Delivery is keeping them. A
deployed host files events in its journal and delivers through its own inbox or
mail. Accounts serves neither yet.

## The authority's decisions reach the host's journal (2026-11-17)

Owner decision 11: the authority's decisions and refusals become audit rows in
the journal the host already keeps. The core keeps none itself. A host injects
two hooks in `authority.Config` (`libraries/authority-core/go/authority`):

- `Journal(ctx, tx, domain.Event) error` is told each **change** of authority
  (a role granted, an installation activated, a delegation revoked) inside the
  transaction that makes it; an error aborts the change.
- `Decisions(ctx, authority.Decision) error` is told each **decision** made for
  a caller, admitted and refused alike: every issuance (`IssueForPerson`,
  `IssueForPage`, `IssueForWorkload`, `IssueForInstallation`, `IssueChild`,
  `IssueForDelegation`, `IssueForClientDelegation`), `CheckMethod` and
  `ListResources`. It is called once per call, after the decision, outside any
  store transaction. `IssueForPage` is one decision, whichever steps it took.

A `Decision` carries its `Kind`, its `Outcome` (`Admitted` or `Refused`), a
refusal's `Code` and `Reason`, and whatever of `Organization`, `Owner`,
`Actor`, `Audience`, `Binding`, `Operation`, `Method`, `Installation`, `Task`
and `Delegation` was known when it ended. An admitted one reads them from the
capability that was signed or verified. A refused one carries what the ask
named and what the authority had resolved by then, so a refused ask still says
where and who, which its error alone does not. `Claimed` marks a row whose
organization, owner, actor, installation and task were read from a capability
that did not verify (expired, revoked, presented at another audience): what it
claims, proven by nothing, and never a reason to file the row in that
organization's journal on its word. `Advisory` marks a method check that was
decided and not enforced.

An error from `Decisions` fails the operation: an admitted issuance hands out
no capability and an admitted check is not answered, so nothing is admitted on
a decision the host could not record. A refusal stays the refusal it was (its
code, its reason), with the hook's error beside it. `nil` tells nobody and is
exactly the behaviour before the hook existed.

The host decides which outcomes it records. Every served call makes one
admitted check, so a host that keeps issuances and refusals returns early on
`Decision.AdmittedCheck()`; the core reads nothing from its store and formats
nothing to describe an admitted decision.

```go
cfg.Decisions = func(ctx context.Context, d authority.Decision) error {
	if d.AdmittedCheck() {
		return nil // one admitted check per served call: not recorded
	}
	organization := d.Organization
	if d.Claimed {
		organization = "" // an unverified capability names no tenant's journal
	}
	return journal.Append(ctx, organization, string(d.Kind), string(d.Outcome), d.Code, d.Reason,
		d.Owner, d.Actor, d.Audience, d.Binding, d.Method, d.Installation, d.Task)
}
```

Not told: `Check` and `Verify` called directly (a host that serves checks
calls `CheckMethod`, with an empty method for a check that names none),
`IssueInstallationStep`, and the hop library's own refusals, which never
reach the authority: a host receives those from the front door's sink,
`forward.Config.Refused` (`libraries/hop/go/README.md`), where the authority's
own refusals are marked `ByAuthority` so they are not recorded twice.

## Open decisions

- **Decided 2026-10-23, the hop rule.** A module hops only on a verified token
  addressed to it, and the hop names the binding it exercises. Current child
  derivation supports person and installation owners through their target grants;
  service-owned work remains bounded by its existing effective scopes. The
  target-projection and stored-delegation rules above state these distinctions.
  Core main `e501458995d05b641ed10e456fcb2837ff8b9f86` supplies action-specific
  scope containment; these dependency graphs require Go 1.27.3. The local authority
  and the suite state it; the host's `childHop` and its person issue follow
  (saas #1219 is the person half there). History:
  The host's `module_actor` mode (saas #1215) requires the person's parent to be
  sealed to the acting module's installation: the parent is addressed to the
  module acting for the person, and the module's hop names its binding to the
  audience it calls. That satisfies core as it stands. Recommended: adopt it as
  the hop rule here; the suite's hop then takes the parent at the acting module
  and names the binding, `issuer.child` checks the parent's audience is the
  actor's module, and the host's `childHop` does the same. Original note: Core keeps the owner's
  seal installation on a hop and requires a binding named on that hop to be
  granted within the same installation; a module's binding is granted within the
  module's own installation. So a module taking a hop on a person's context
  cannot name the binding it exercises, and the suite does not ask it to. The
  host today carries the hop's binding out of band, in the revision check's
  request. Either core lets a hop name a binding held in the exercising
  principal's installation, or bindings are recorded within the audience's
  installation; the suite states the hop's binding once one of these is taken.
- **What ApplyManifest carries (decided 2026-10-22).** The signed carrier:
  core's module manifest and the DSSE envelope over it, plus the delivering
  workload's credential (`SignedManifestV1`, `ApplyManifestRequest.carrier` and
  `.credential`). Each implementation verifies the envelope against the release
  keys it pins and reads the manifest from the verified document. The mini
  local authority pins the kit's release key and attests the carrier by the launcher's
  anchor; the host pins its release keys and attests the delivery service
  account. Public requests without a signed carrier and authenticated delivery
  credential are refused before composition or pending installation work. The
  old `manifest` wire field grants no authority. Trusted fixture seeding is a
  host-only state API. Not yet done: the host adapter behind it.

## Local service name (2026-10-25)

The development implementation is `authority/local`, with `grpc` and `rest`
endpoints. Module and solution playgrounds compose this local authority; the
platform composition uses SaaS locally as its authority interface implementation.
The edge and hop resolve `authority/local/grpc` when no `authority/endpoint`
configuration is supplied. Consumers must update service pins and endpoint
references together. The existing Go module import and protobuf wire identities
remain stable; they do not select the implementation in a composition.

The local issuer is `codefly.dev/authority/local`; compositions pinning an
expected issuer (including Runtime) must update that configuration alongside the
endpoint selectors. SaaS compositions keep their own issuer and host selection.

## Tool-call authority tests (2026-10-25)

An installation-owned `Issue` requires `actor.credential` from that installed
solution's workload. The host verifies it through the same workload verifier used
for ordinary module issuance, then checks that the authenticated module is the
installation's target solution. An installation ID or a signed-in person's
session alone grants nothing. Existing callers must supply the credential; the
shared conformance fixture now requires `InstalledCredential` as well.

The issuer tests and shared gRPC conformance suite exercise a module's binding to
an installed solution: the entitled person's root carries the binding scope,
the child preserves the person as owner and the module as actor, and a real
method-policy check succeeds. A person without the target entitlement cannot
obtain that permission, including when the child asks for its default scopes.
A solution target bounds the whole child by its person role and binding; ordinary
module-to-module derivation is unchanged. Hosts supply `SolutionTools` to run this
additional shared scenario; a missing scenario fails conformance.

An installation owner can cross successive module actors in its organisation.
The local seal source associates an active solution installation's agent with
active module installations in that same organisation. The acting module's
binding remains sealed to its own installation, and Core's binding/seal
verification is unchanged. The issuer still derives each target from the
original installation's current role and the binding; the seal association adds
no actions or resource rights. It does not associate an agent with another
solution installation or another organisation.

Issuer tests cover exact owner/actor provenance, resource restrictions, wrong
actors, source and actor uninstall, role/binding narrowing, and source uninstall
during issuance. Shared conformance hosts supply `InstallationChain` to prove
successive module hops; the local fixture crosses three actors. A missing
fixture fails conformance and is not evidence of provider parity. These are offline
authority tests, not a live solution or SaaS qualification.

### Target-solution consent for installation-owned tool calls (2026-12-08)

An installation acting for itself reaches another solution's data only where
that solution's installation consented. The consent is a role grant: an
administrator of the organisation, or a holder of the admin role on the target
installation, grants the **calling installation's principal** the `user` role
on the target installation, through the existing `GrantRole` (the principal
goes in `person_id`; no request grew a field). It is listed by
`ListRoleGrants`, journaled as `role.granted` and `role.revoked`, and ended by
`RevokeRole` or by either installation's uninstall.

| Rule | Where it is decided |
|---|---|
| The source solution's machine role naming the target's kind, and its binding carrying it, are the source asking. Without a grant the call is refused naming target-solution consent, directly and through a module | `authority.withTargetConsent`, from `IssueForInstallation` and the agent branch of `IssueChild` |
| Consented, the call is issued what the target's `user` role gives as the target's own consent approved it, on the target's data, within what the source's role asks and its binding carries | same |
| Only `user` is granted to an installation, never `admin`; both installations are active solutions of one organisation; never itself | `decide.ChangeRole` |
| Revoking moves the calling installation's grant epoch on every installation its capabilities may be sealed to, so what was issued on the consent is refused at once | `Service.RevokeRole` |
| An uninstalled source loses its consents; a reinstall reuses its principal and holds none | `Service.Uninstall` |

`TestInstallationToolRequiresTargetSolutionConsent` runs in the ordinary suite
(`go test ./pkg/business/issuer` from the local service's `code/` directory);
the `pending` build tag is gone. Its fixture now seats the asked scopes on the
wiki's `solution` role as well: it was written before machine authority moved
to the reviewed solution role, so its own precondition failed. The shared
conformance case is `an installation-owned call reaches another solution only
with that solution's consent`; a host that does not implement the consent
fails it. Not done: a dedicated wire field for an installation subject (the
grant reuses `person_id`), and a setup-page control to grant it.

## Interface evolution, 2026-10-25

`codefly.dev/authority@0.2.0` is the breaking successor to 0.1.0. Core's
interface evolution rules require a minor bump below 1.0. Installation Issue
requires its installed caller's workload credential; an installation ID alone
is never authority. Workloads name the work item's organization; the local
sole-installation convenience is not required of other hosts. Advisory Check
is a local diagnostic extension; the hop requires enforcing Check in every environment.
The core answers advice only for a host that says it serves it
(`authority.Config.Advisory`); any other host enforces an advisory Check, so a
refused method never returns the capability. The local authority says so only
in the run named exactly `local` (`CODEFLY__ENVIRONMENT`).

`codefly.dev/session@0.2.0` adds person and organization display names to Current
and SignIn (fields 7 and 8). Missing fields fail conformance. These implement the
[host interface use cases](https://github.com/obin-ai/handbook/blob/main/design/host-authority-interface/use-cases.md)
under the existing
[host interface proposal](https://github.com/obin-ai/handbook/blob/main/proposals/2026-10-22-the-host-authority-interface-and-the-local-authority.md).
All consumers and implementations must select the updated interface versions;
this repository updates its module, edge, hop and console declarations. SaaS
must adopt the version and fields before claiming this contract.

`codefly.dev/authority@0.3.1` adds `AttachResource` and `DetachResource`, and
`codefly.dev/composition@0.2.0` adds `RoleV1.installation_owned_scopes`: a role
scope held only on the resources its installation owns. The kind's one serving
module attaches a resource from a capability holding `create` on the whole kind
for a newly created resource. The owner is the one installation the capability
came through: a solution's on its path, or a module page's that declares roles
and holds a principal (its roles reach an owner-aware module owner-selected to
that principal), the same installations `AuthorizeTransfer` counts. The serving
module never owns through itself, a module installation without a principal
owns nothing, and two such installations on one path are refused. Existing resources change owner through
`AuthorizeTransfer`: the serving module attests the current owner and presents
a person's capability through the target installation. The existing policy
requires that person's live organization admin grant on the resource and write
through their target role, and refuses foreign owners, solution-principal
owners, agents, missing grants and wrong provenance by name. Only after those
checks succeed does the same transaction record the owned id. Admin-only
`AttachResource` is refused with `AuthorizeTransfer` named; ordinary solution
roles always retain their resource-owner selector. A resource has one owner per organisation,
an installation owns at most 32 of a kind at a time, and the serving module
detaches what it deletes and rolls back a create whose attach is refused. Both
are additive. The local authority implements authority 0.3.1 and composition 0.2.0; the edge, hop and
console call nothing new, so they require `>=0.2.0 <0.4.0` and resolve against
a host still at 0.2.0. Shared conformance requires `InstallationResources`, so
a host must implement both before it passes.

The local authority keeps installation ownership in memory, for development
only: a restart (a hot reload included) re-derives installations from the
fixture but not what they own, so viewers lose owned resources until the store
reconciles them through the authorized creation or transfer path. A host keeps ownership durably.

The installation-owned resolver and ownership transactions live in
`libraries/authority-core/go`, alongside the ordinary role resolver. Hosts
persist `domain.Module.OwnedRoles` and `domain.Installation.Owned` through the
shared Store contract. Ordinary roles retain main's resource-owner selection;
installation-owned rows contain only attached ids, and an empty owned set emits
no grant. The local host is an adapter to that core. Accounts adoption and
its durable adapter are not qualified by a local authority test.

`codefly.dev/authority@0.3.2` adds `KeysResponse.admission_keys` and
`PublicKey.purpose`: `Keys` publishes the hop's admission verification keys
(purpose `hop-admission`) beside the Work Context keys (purpose
`work-context`), and every verifier takes the admission keys from the `Keys`
read it already caches and refreshes, so no consumer is configured with a hop
public key. The admission keys are a field of their own, never entries of
`keys`, so a verifier that reads `keys` alone (an earlier release, or the JSON
Web Key Set) can never trust a hop key to sign a Work Context. More than one is
published while a hop key rotates. It is additive, so `>=0.2.0 <0.4.0`
consumers admit it; a host that publishes no admission key leaves every hop
admission refused (`keys_unavailable`), so `accounts` must publish its hop's key
before a cell's modules adopt this verifier.

`codefly.dev/authority@0.3.3` adds `RegisterAdmissionKey`: the hop presents its
public key under its own workload credential (it declares `module-identity`),
the authority refuses any other workload by name, and `Keys` publishes the key
until its registration lapses (`AdmissionLease`, two minutes) unless the hop
renews it, which it does while it runs. A restarted authority therefore learns
the key again at the next renewal, a restarted hop re-registers the same entry,
and a key no running hop signs with is withdrawn without being named. The seed
never leaves the hop; nothing about the hop is configured on the authority. It
is additive too. The local authority implements it; `accounts` implementing the
same registration is follow-up work in the host. The hop calls it, so the hop
requires `>=0.3.3 <0.4.0`: a host below 0.3.3 is refused at render instead of
leaving every module's verifier to refuse every call.

`codefly.dev/authority@0.3.4` hardens the registration. The authority pins one
admission key per hop instance (the instance the hop's workload credential
names): the first registration for an instance binds its key until the lease
lapses, the same key renews, and any other key for that instance is refused by
name. So a captured hop credential cannot replace or add a key for an instance
that has registered. It is not a key binding: a holder of a captured credential
who registers before that instance's first registration (the hop registers at
boot), or after an authority restart (pins are in memory) and before the hop's
next renewal, pins its own key, and the hop's registration is then refused by
name in its log. Closing that window needs the launcher to bind the key in the
credential at issuance. Each registration also carries
`RegisterAdmissionKeyRequest.proof`, an Ed25519 signature by the key it
registers over the authority's audience, the SHA-256 of the presented
credential, the key and a fresh nonce and second (`stamp.ProveRegistration`,
`stamp.CheckRegistration`): it proves possession of that key and stops a
replayed, retargeted, stale (over 30 seconds) or credential-swapped
registration, but since the registrant chooses the key it does not by itself
prove the registrant is the hop. A hop attested in any trust domain but the
host's (the one the run's anchor declares its workloads under) is refused. The
field is additive on the wire; an authority at 0.3.4 refuses a 0.3.3 hop's
unproved registration, so the hop and the authority move together. A key
rotation is a new hop instance with the new seed, overlapping the retiring one
until its lease lapses; a new seed under the same instance (a hop restarted
within one run keeps its instance) registers once the previous key's lease
lapses, within two minutes of the hop's retries.

The 0.3.1 authority version is an additive pre-stable revision selected for
this refresh so existing `>=0.2.0 <0.4.0` consumers admit it. It retains 0.3.0's
`AuthorizeTransfer` and adds attachment operations. Composition remains 0.2.0.

## Interface evolution, 2026-11-09

`codefly.dev/authority@0.3.6` adds `IssueRequest.page_target` (field 13): a
person's `Issue` naming the target whose page made the call is issued through
that target's binding (the core's `IssueForPage`), honoured only when the
actor is the host's module edge by its own workload credential. Additive; the
edge requires `>=0.3.6 <0.4.0`.

`codefly.dev/composition@0.2.1` adds `RoleV1.through` (what a role names
downstream through one of its bindings), the authority document's
`shared_kinds` (kinds a module serves that no owner holds, issued unselected)
and `MethodPolicyV1.carries` (what a call may exercise beyond `requires`,
never relaxing it). Additive on the wire; a host's store must keep `through`
and shared kinds (`storetest`).

`codefly.dev/installation@0.5.0` is breaking, so it moves the minor version:

- `Install` requires `ConsentApproval.reach_digest`, the digest of what each
  role reaches that `Review` answered, and refuses an approval whose reach
  moved (`INSTALLATION_APPROVAL_REACH_CHANGED`). A client rebuilding the
  approval field by field must carry it; the edge's setup page does.
- A module is installed by composition in every organization: `Offers`,
  `Review`, `ReviewOffer` and `Install` answer a module `NotFound` ("a module
  is installed by composition"); only a solution is chosen.
- Additive: `OfferRole.reach`, `OfferReach`, `ReviewedOffer.optional_edges`
  and `Installation.unreached` (field 14, a declared reach a later delivery
  left unreached, reported and never refused).

The local authority implements all three; `accounts` keeps 0.3.5 / 0.2.0 /
0.4.0 until it adopts them and passes the shared conformance suite.

## The scopes that govern a solution's sources (2026-11-10)

A host decides who manages a data source tied to one installation of a
solution. The solution's author names the scope that does so in its module
contract (`source_governance`, core v0.19.22); core's signed manifest carries
it as `authority.source_governance`, and `delivered.FromCore` reads it into
`domain.Module.SourceGovernance` for every host. No interface or wire type
changes: the declaration rides on the manifest the host already verifies.

- **Held to the roles where applied** (`decide.ValidateModule`): only a
  solution declares it (a module page's installations are composed, never
  approved); each scope is a whole action on one of the solution's own kinds
  that its own ceiling names literally on the whole kind (no ids), not a
  shared kind, granted directly by a role and reached by none through a
  binding.
- **Approved with the offer.** `OfferDigest` covers it (omitted when empty, so
  no earlier digest moves) and `decide.Widens` lists a governing scope added
  or moved, so a redelivery that changes who governs waits for an
  administrator; `ApprovedDeclaration` answers the approved generation until
  then. Governance is answered only where someone approved it: a consent at
  a kept generation (an administrator's review, whoever made the
  installation), or, with no consent, a host's own install of a solution
  naming its installer. A legacy consent (an operation and no kept
  generation) and an installation made by composition (no installer) approve
  no governing scope until a review records one.
- **What a host does with it:** read `ApprovedDeclaration` for the target
  installation, admit only a scope it names (`decide.Governs`), then ask the
  core whether it issues the person that scope there (`IssueForPerson`), never
  a role-ranking inference of its own. A host store keeps the field on both the
  current and the approved declarations (`storetest`).
- **Shown to an administrator:** `offers.Review.SourceGovernance` projects it;
  a host's review surface must display it before asking for approval. The
  installation interface's review message does not carry it yet, so a host
  that renders the review from that message alone does not show it.

## Current installation metadata for a module

The installation interface advances to `0.3.0` for this additive capability.
The in-repository edge accepts it; external compositions constrained below
`0.3.0` need explicit consumer adoption before selecting this provider.

`InstallationService.Current` accepts the caller's parent Work Context and the
module's independently authenticated workload credential. Shared core verifies
the parent for that module and returns only its active installation in the parent
organization. A delegated child is sealed to its source actor; that seal is
verified, never mistaken for the destination module installation.
The projection contains id, organization, target, revision and authored namespace;
it exposes no roles, grants or other installations. There are no tenant or
installation selectors. It is a current metadata read, not content access,
artifact consent or a lease; artifact approval and authorization remain separate.
`List` remains administrator-only. Invalid credentials, foreign audiences and
revoked authority refuse instead of returning an empty namespace.

The scoped contract is carried by the handbook
[installation and intent-selection decision](https://github.com/obin-ai/handbook/blob/main/decisions/authored-installation-and-intent-selection.md)
(handbook#403).
Shared-core tests exercise tenant/audience isolation and revocation; the shared
conformance suite exercises the generated public RPC. Accounts must adopt this
method and pass that suite before its consumer deployment is qualified.

## A member's installations (2026-10-27)

The installation interface advances to `0.4.0` for one additive read,
`InstallationService.ListHeld`: the signed-in person's navigation, which
installed solutions they may use. It answers each active installation of the
caller's organization on which they hold a role, granted to them or to a team of
theirs, with those roles (`HeldInstallation{installation, roles}`), sorted by
installation id. It is the shared core's `Service.HeldInstallations`, over the
same `decide.HeldRoles` that `ReviewOffer` and issuance read, so a revoke or
leaving the team drops an installation at once. It answers the caller's own
holdings alone, never another person's or the grant holders; a member holding
nothing reads an empty list, and a caller acting at another organization is
refused naming it. `List` stays an administrator's read.

The edge serves it to the browser on the Setup tab's Connect face. The shared
suite proves it in `RunSolutionPrincipalTarget` (`held_installations.go`). The
edge accepts installation `<0.5.0`; a host must serve `ListHeld` and pass that
case before a consumer relies on it.

### Pending installation setup delivery

The shared Go owner exposes `IssueInstallationStep(ctx, InstallationStepAttempt,
remainingLease)` for a **trusted host queue claimant**, and
`VerifyInstallationStep(ctx, token, audience)` for setup admission. This does not
change ordinary pending-installation refusal. The attempt pins the canonical
installation ID, organization, target name, revision and consent receipt, plus
the original reviewed delivery's principal (`TargetID`), generation and digest.
A host release-table target UUID is a different identity and remains part of the
host's immutable target/release/binding check. The claimant persists that original
association and receipt, never a token, and checks its job lease before minting.

The credential uses Core's existing signer/verifier and a private pending-only
seal source. Its only scope is `installations:install` on that installation ID.
An opaque operation binding covers the exact attempt. No agent-role data scopes
or person/team grants are added. Normal `Verify`, `Check`, child exchange and
issuance cannot consume it, including after activation at the same revision.
Expiry is at most one minute, the configured maximum, and the supplied remaining
lease. The verifier adds no clock-skew extension to this window. Delivery is
idempotent while the attempt remains pending; the host still owns live queue
lease validation, retry and completion fencing. A lease cancellation is not
represented as an Authority revocation and must not be claimed as one.

The existing `Check` transport reaches this verifier only with the exact method
`POST /_codefly/installations` or
`/host.installation.v1.InstallableService/Install`. These reserved setup methods
do not admit an ordinary capability, and advisory mode cannot relax their
credential checks. Receiver code supplies its own delivered audience and actual
method. Before invoking a configured callback or returning a cached ACK, it
compares the verified organization, installation ID and revision against strict
JSON `{installation_id, organization_id, revision}` and both installation
headers. An absent callback refuses; a solution may explicitly provide a no-op.
The owner library alone does not supply that runtime receiver or the host job
adapter; both require integration qualification.

This is a method-policy compatibility change without a protobuf field or RPC
change: an older setup sender's ordinary agent capability is not accepted at
either reserved method. Hosts must adopt the dedicated pending-step issuer and
receivers must enforce the setup check before enabling canonical installation
delivery. There is no fallback to an ordinary token, delivered method policy,
or advisory acceptance when either side has not adopted the setup contract.

`InstallStep` enqueues idempotently and returns failure/pending until that exact
job acknowledges. Enqueue success is never setup success. Only `Install`'s final
authorization, consent, generation and revision transaction activates canonical
state; no queue trigger activates it or a public installation mirror. Revocation,
replacement approval, redelivery and activation invalidate outstanding setup
credentials. The final state read is admission, not an atomic reservation through
callback I/O; a racing state change still prevents final installation activation.
Module installations and existing fixture-only trusted setup remain unchanged.


### Declared installation authority

The signed authority document and shared Go delivery/offer types carry
`InstallationRole` and `EdgeDependencies{Module, Presence}`. Core's module parser
validates the declarations; subsequent carriers preserve the exact strings and
list order without trimming, defaults or inferred module identities. Edge
presence (`required` or `optional`) grants nothing. Each `Module` is the exact
signed `domain.Module.Principal`. The host resolves it and binding audiences
through the existing catalogue to live target UUIDs and bindings, then reviews
and fences those delivered prerequisites. A principal is never assumed to be a
target UUID; route aliases, binding IDs and release strings are not fallbacks.
This list is not effective access or a substitute for per-module consent.
Nil and empty dependency lists mean the same declaration. Absent fields are
omitted from `domain.Module` JSON, preserving the old review digest. Changes to
nonempty fields change the consent digest and require a fresh review.

Solutions select the signed `solution` role for every fresh install or upgrade.
The install request may omit that selector or repeat it. Only the declaration
determines the permissions the machine holds. An empty role still has a stable
installation principal and supports pending-only setup delivery. People and teams
receive human roles through separate grants. Stored legacy solutions remain
readable and their machine credentials require an approved migration. Module
installations keep their declared selector or the no-standing-authority marker.

Hosts persist the original request separately from the effective machine role:
retry the original empty role request, never the stored `none` marker. Consent
intent, pending retry, revocation and final acknowledgement fences still apply.
An administrator migrates an active legacy solution installation by reviewing
the new delivery and approving its upgrade through Install. The installation
keeps its principal and human grants across that upgrade.

The new fields and reserved setup-method comments are exported through maintained
Codefly generation into local bindings, contracts and Go/Python/TypeScript clients.
The local document and offer adapters carry them. Tests exercise real signatures
on both generated delivery messages, the authenticated reader and persistence,
including disagreement refusal before storage. CLI producer construction and
Accounts queue/receiver integration still require their own qualification; these
local tests do not establish a deployed installation.


The two signed delivery carriers must agree on these declarations. Shared
`delivered.Pair` and `delivered.Module` refuse a different selector or a different
ordered `(Module, Presence)` dependency list; neither carrier takes precedence.
Empty and `none` differ, while nil and empty edge lists compare equally. A new
nonempty declaration present on only one carrier refuses, including an absent
sidecar. Legacy delivery with both declarations absent remains supported.
This compares two projections of one authored value; it adds no declaration
parser, sorting, trimming or defaulting. `FromCore` alone is a projection, not
paired-delivery admission. Hosts use the shared paired reader before persistence.
The CLI must fill both generated carriers from the same resolved declaration,
and each host must adopt its wire adapters before complete delivery is enabled.

The generation baseline used released Codefly 0.1.221 and proto companion 0.0.18:
unchanged pre-feature proto inputs reproduced their tracked outputs exactly.
Repeated generation of the new proto and all three clients is byte-identical,
and `codefly generate contracts authority --check` passes. Client generation
selects `--module-name api` explicitly to preserve the existing root Go package
when consuming the exported contracts directory. Only existing reviewed entries
in the generated-file inventory have their hashes refreshed; no exclusion is
added. SQL/cell installation evidence remains owned by the integrating host.

### Child capability deadlines

A child capability expires no later than its original parent, including time
spent reading issuance state. Rebuilding the actor chain uses the original
absolute deadline, rather than adding an earlier remaining duration to a later
clock reading. The advancing-clock regression is
`TestChildDeadlineDoesNotSlideWhileIssuanceReadsState`.

Interactive session roots are checked against the host session ledger at
verification and before issuance returns. Ended rows must remain recognizable
until their issued capabilities expire. Noninteractive roots do not name a
host session. The local host keeps ended sessions as tombstones.

## Revoking one delegation (2026-12-08)

Until 8 December 2026, `RevokeDelegation` advanced its organization's
authorization revision, so every outstanding capability in the organization
was refused and had to be issued again. With many unattended agents each
running on a delegation, one revoke was an outage for all of them. It now ends
only what came from that delegation.

**The mechanism.** A capability issued from a delegation carries the
delegation's id on its actor chain (`actor_chain[].delegation_id`), and a child
is built from its parent's chain, so every descendant carries it too. A hop
made without a delegation carries its session id in the same field, so the id
itself says which it is: a delegation's starts with `delegation:`
(`domain.DelegationIDPrefix`). One so named that the store no longer keeps is
refused as a revoked one is, so a host that deletes delegation rows revives
nothing. An id without the prefix is a session's, or a delegation's made
before the prefix existed: it is looked up, refused when it is a revoked
delegation, and passed over when the store keeps nothing by it, which is why
a store must not delete those earlier rows. The token's format is unchanged;
a host store with a UUID-typed delegation id column must migrate it to text
before it takes the `delegation:` prefix, or `Delegate` fails at the insert
(`storetest` now writes a prefixed id, so the store contract fails first). Every verification the authority makes
(`Service.Verify`, so `Check`, `ListResources`, a child `Issue`, a transfer,
an attach) reads the delegations its capability names, in the store, and
refuses when one is revoked: `PermissionDenied`, "the capability was revoked:
delegation … which it was issued under, is revoked", decision code `revoked`.
Nothing else is read differently, so a capability from another delegation, the
grantor's own session and another member's hop in the same organization keep
checking.

| After `RevokeDelegation(X)` | Next `Check` |
|---|---|
| a capability issued from X | refused |
| a child of it, at any depth | refused |
| a capability from the same person's other delegation Y, and its children | admitted |
| the grantor's own session, anyone else's capability, an installation's own work | admitted |
| `Issue` from X, or a hop from one of its capabilities | refused |

**The fences stay.** The organization's revision, the seal and the principal
epoch are still minted into every capability and compared by core's verifier,
and issuance still refuses a capability minted across a change (`fence`).
Because a revoke now moves none of them, the two reads that used to be covered
by the revision are made explicitly: `IssueForDelegation` rereads the
delegation once the capability is signed (as before), and a child `Issue`
reads the parent's delegations again after signing, beside core's recheck of
the parent, so a revoke that commits during an issuance is never refreshed
into new authority. Replay consumption is untouched.

The same holds wherever a verified capability is acted on later under a
revision fence: `AttachResource` and `AuthorizeTransfer` verify and then decide
in a write transaction, and that transaction (`attachmentFresh`) now reads the
capability's delegations and the standing suspensions again beside the
revision, the seals and the epochs. Those two are the only such places in the
core. Not fenced, before this change as after it: the access service
(`Grant`, `Revoke`, `Forget`) verifies and then writes in its own access
transaction with no fence at all, and `DecideArtifact` verifies and decides
without writing; a revocation of any kind that lands in that window is not
seen by that one call.

**What still moves the organization's revision**, because it changes what
many capabilities may hold at once: uninstalling an installation, a
redelivery that reconverges installations, an approved upgrade, withdrawing a
module (which also revokes the delegations made to it), and detaching a
resource. A role revoke moves its subject's grant epoch, as
before. An expiry moves nothing: what a delegation issued was signed to end
with it.

**Only a live `Check` sees it.** A verifier a host or a module builds from
the keys and the revision, seal and epoch sources alone
(`Service.Revisions()`, `Service.Seals()`) is blind to a revoked delegation
and to a suspension: neither is in any revision, exactly as an ended session
is not. Those sources are for minting, or beside a live check, never instead
of one. The contract's default is a live `Check` on every call, which sees
both.

Held by `TestRevokingADelegationEndsOnlyWhatWasIssuedUnderIt` and
`TestADelegationRevokedWhileItsChildIsSignedIssuesNothing`
(`libraries/authority-core/go/authority`), the local authority's
`TestRevokingADelegationLeavesEveryOtherCapabilityStanding`, and the
conformance case "revoking one delegation refuses its capabilities and their
children on the next check, and no other capability in the organisation".

## Kill switches: Suspend and Resume (2026-12-08)

`codefly.dev/authority@0.3.7` adds three calls: `Suspend`, `Resume` and
`ListSuspensions`. Revocation by epoch is the mechanism; these are the
operation an operator and an auditor need: who stopped what, when, why, and
who lifted it. Additive: nothing a 0.3.6 caller sends or reads changes.

**What can be stopped.**

| Subject | Named by | What is refused while it stands |
|---|---|---|
| a person | person id | every capability they own, and any they act on |
| an organization | organization id | every capability issued in it |
| an agent | the name of the composed module or solution (its principal is accepted) | its installation's own work, and every hop it makes for somebody else, delegations included |
| one release of an agent | the same, with `generation` | the same, while that generation is the one delivered; a later delivery is another release |
| an installation | installation id | every capability sealed to it, acting as it, or addressed to it |

A suspended principal is refused at `Issue` and at `Check` (and at
`ListResources`, a child `Issue`, a pending installation's setup credential):
`PermissionDenied`, with a reason that starts `suspended: ` and names the
subject and the suspension, never why it was placed. The core's cause is
`domain.ErrSuspended` and its decision code is `suspended`, apart from
`denied` and `revoked`: the difference matters, because nothing a suspension
stops is removed. `Resume` restores it, capabilities issued before the
suspension and not yet expired included. No revision or epoch moves in either
direction; the suspension is read live, in the same store read as the
delegations above (`Service.stillStands`), at every verification and once more
after every issuance is signed.

**Who may.** Deny by default, in the existing role rules: `admin` is the one
organisation role that administers, in the organization the session was opened
at, and a session fixed to a role view or a team cast administers nothing.

| Caller | Suspend / Resume | Refused |
|---|---|---|
| an organization's administrator | a member who is not an administrator, an installation, or an agent installed in **their own** organization | an organization (`PermissionDenied`); themselves, and any other administrator (`PermissionDenied`); a subject of another organization (`NotFound`); a suspension the host's operator placed (`PermissionDenied`, "the host lifts it") |
| the host's operator | anything, an organization and "every organization" included; lifts any suspension | |
| a member who does not administer, another organization's administrator, nobody signed in | nothing | `PermissionDenied` (no bearer: `Unauthenticated`) |
| an administrator who is suspended, or whose organization is | nothing: a kill switch is not operated from inside what it stopped | `PermissionDenied`, `suspended: …` |

One administrator does not suspend another. The existing role rules give
every administrator the same reach and say nothing of rank between them, so
the rule is chosen here: since only the host lifts what an administrator
cannot, letting one administrator stop the others would hand the organization
to whoever suspends first, and the last administrator could be locked out by
a colleague. An administrator is suspended by the host's operator, and so the
last active administrator of an organization is too.

**A suspended person does nothing.** Not only `Issue` and `Check`: every
operation the core takes a person for is refused as suspended, for a suspended
person and for every member of a suspended organization, because the one
place that reads a person who acts (`personUnder`) reads the suspensions.
That covers granting and revoking a role, listing grants, installing,
uninstalling, reviewing, the inventories, delegating, ending or reading their
own delegation, opening a role view or a cast, and the kill switches
themselves. A suspended person does not revoke their own delegation: their
administrator or the host does. A module's workload acting with no capability
(`DetachResource`, reading its delegation) is refused while it is suspended
as an agent, while its installation is, or while the organization is.
Administering a suspended installation stays possible for an administrator
who is not suspended: its roles can be revoked and it can be uninstalled. The
host's own path (`…AsHost`) is untouched.

The host's operator is not a caller of the authority interface: there is no
operator identity on the wire, and adding one is a decision this change does
not take. A host calls the core's `SuspendAsHost` and `ResumeAsHost` from its
own operator surface, naming the operator the journal records, as it calls
`InstallAsHost`; never from a handler that authenticated a member. The local
authority has no operator surface beyond its process: a test or a tool that
holds its `state.State` calls `Service().SuspendAsHost`.

A reason is required to suspend (at most 1024 characters) and optional to
resume. A subject already suspended in the same place is `FailedPrecondition`;
a subject that is not suspended is `NotFound`, "nothing was resumed".

**The record.** A suspension is never deleted. `domain.Suspension` keeps the
subject, where it holds, the reason, who placed it and when, whether that was
the host, and, once lifted, who lifted it, when and why; suspending the same
subject again is another record. `ListSuspensions` answers an organization's
history to its administrator, in the order placed, lifted ones included; the
host reads every one (`SuspensionsAsHost`). Each change is also told to the
host's journal hook in the transaction that makes it (`suspension.placed`,
`suspension.lifted`, with the suspension, kind, reason, time, and for a lift
who had placed it and when); a journal that refuses aborts the change, and a
host with no journal does not serve the kill switches at all. The local
authority is the stated exception: it sets a journal hook, which forgets an
uninstalled installation's access grants and records nothing, because the
local authority keeps no journal of any change by design. Its record of a
suspension is the suspension history itself, never deleted. A production host
must record the events.

**What a host implements.** A host says it serves the kill switches with
`authority.Config.Suspensions`. `authority.New` then refuses to build the
service unless two things are true, so a suspension is never accepted and
then not enforced or not recorded:

- the store keeps suspensions through `authority.SuspensionTx` (four methods,
  on the same transaction as `Tx`; `storetest.RunSuspensions` is its
  contract) on every transaction, `Read`'s and `Write`'s alike. It is probed
  once at construction and every transaction after is held to it: one that
  stops keeping them fails, it is never read as "nothing is suspended";
- `Config.Journal` is set: a suspension is journaled or it is not placed.

A host that leaves `Suspensions` false refuses `Suspend`, `Resume` and the
listings (`FailedPrecondition`, "this host keeps no suspensions"), and the
conformance cases fail it by name. `SuspensionTx` is apart from `Tx` so a
store written before this still compiles. The in-memory store implements it;
**Accounts' Postgres store does not yet**, and Accounts does not serve the
three calls, so the kill-switch cases are red there until it does. The
fixture's `Suspension` (how the host's operator suspends and resumes) is
required.

**Sign-in.** The session interface is the host's, so the core exports the
check and the host makes it: `Service.SignInRefused(ctx, organization,
person)` refuses a suspended person, or one of a suspended organization,
before a session is opened. The local authority calls it in `SignIn`.

**Not covered here.** The core refuses a suspended person everything it
decides, but it does not end a session already open (every operation on it is
refused), and it does not see an endpoint a host serves by itself. A release is the
generation a module is delivered at, the only release identity the authority
keeps; a publisher's version string is not one.

Held by `suspension_test.go`, `suspension_surface_test.go` and
`attachment_fence_test.go` in `libraries/authority-core/go/authority` (what
each subject stops and nothing else, who may, the whole session surface, the
journal and the history, a suspension placed while a capability is signed or
between a verification and its write, a host built without the store or the
journal), `TestSuspendAndResumeCrossTheWire` in the local authority, and four
conformance cases (`libraries/conformance/go/suspension.go`).
## Declared service dependencies (2026-12-08)

A rule change, decided by the contract's owner: "a module holds no standing
authority" becomes "no standing authority except what its manifest declares
and an administrator approved at install".

**What was already possible.** A module's hop (`Issue` with `parent_token`)
keeps the original owner and adds the module to the actor chain, but carries
only what *the owner* holds at the target, so it is not the module calling as
itself. A module calling as itself (`Issue` with `workload`, the binding's
headless scopes) has no owner in the chain. Nothing combined the two; the
dependency hop reuses the first (same chain, seal, deadline and fences) and
changes one thing, where the scopes come from.

**The declaration.** Core's signed manifest carries
`authority.service_dependencies`, each `{method, binding, scopes}`: serving
`method`, one of the module's own, consumes `scopes` at the audience of
`binding`, one of its own bindings.

**Exercising it.** The module hops with `operation: "dependency:<method>"` on
the capability it was called with. The decision is `authority.dependencyGrant`:

| Bound | Refusal when it does not hold |
|---|---|
| Declared: the delivered manifest names this method and binding | "an undeclared dependency is refused" |
| Triggered: the capability presented, addressed to the module, is admitted to `method` exactly as `Check` admits it now. A module causes nothing its caller could not cause by calling the method, so the dependency is no deputy | "triggers no dependency of it" |
| Approved: every consented installation the owner acts through holds the explicit record of an administrator approving **this declaration** (module, method, binding) with its scopes | "no administrator approved" |
| Exact: the declared scopes within the approved ones, within the binding and what the audience serves | "not within what an administrator approved" |
| Its own data: selected to the module's own installation at an audience that checks owners, or a kind the audience declares shared. Never the owner's data, a solution's, or a whole owned kind | refused |
| Narrowing still holds: the chain's limits and a stored delegation's ceiling apply | "holds nothing" |

A declaration is admitted at delivery only when its method requires scopes
(never `any_checked_caller`), its binding goes to another module, its scopes
are whole kinds with exact actions within that binding
(`decide.ValidateModule`), and its audience checks owners or declares the kind
shared (`decide.DependenciesOwned`).

**Approval is an explicit record, per declaration.** Each role's reach holds
one row `via: "dependency"` per declaration (declaring module, method,
binding), never one per audience. An administrator's `Install` records the
rows it reviewed in `ConsentReceipt.Dependencies`; nothing else writes that
record and nothing infers it. So:

- another module's, or another method's, approved scope at the same audience
  approves nothing of this declaration;
- a declaration added or widened offers the installation an upgrade and is
  refused until an administrator approves it;
- composition's receipt, a host's install without consent, and a reach
  adopted from a consent recorded before reach was kept approve none, and
  record their reach without dependency rows;
- dependency rows are no part of the ordinary approved-reach cap or its
  admission.

**The review shows each row.** `OfferReach` carries `declarer`, `method` and
`binding` beside the row's scopes (additive fields 7 to 9, regenerated with
`codefly generate proto`, `contracts` and `client`), so an administrator sees
exactly the declarations the consent approves, and after a widening the
delivered row they are asked to approve.

**The capability says what it is.** A dependency hop's operation binding id is
`<organization>/<module>/<binding>#dependency:<method>`, signed with the rest.
`Check` and `ListResources` read it, hold the capability to the declaration
and its approval as they stand now, and journal the check with operation
`dependency:<method>`. The live binding lookup ends a capability whose
declaration was withdrawn. A binding id never holds `#`.

**Conformance.** `a declared service dependency is admitted as declared and
approved, and nothing else is` covers: admitted; undeclared refused; a
confused-deputy attempt refused; widening needs a new approval; the original
owner in the chain. A host that does not implement it fails the case.

**Not done here.**

- `codefly-dev/core`, `contracts/module`: the authored module contract has no
  `service_dependencies` field, its `Resolve` does not render one into the
  manifest's authority block, and its rule set validates none. Until then no
  module can author a dependency; this repository reads, validates and
  enforces one a signed manifest carries.
- The wire: the triggering method rides in the existing `operation` string,
  with no dedicated `IssueRequest` field.
- A host store must keep `ConsentReceipt.Dependencies` and
  `Module.Dependencies` (`storetest` fails one that does not).
- A module page whose reach holds a dependency offers an upgrade until its
  administrator approves it, since composition approves none.
- An ordinary hop onward from a dependency hop reaches only what the approved
  reach already lists.
## Unattended test identities (2026-12-08)

Casts and role views suit a person checking a change. A smoke test or an
evaluation run needs an identity with no person behind it. A **synthetic
identity** is that: a user the host configured, tied to one organisation,
that only an allowlisted workload can mint.

**The contract change is one owner shape.** `IssueRequest.as` gains
`synthetic` (`SyntheticIdentityRef{identity_id}`, authority 0.3.7), asked with
`actor`, the minting workload's credential. The alternative, a flag on the
person shape, is the larger change: `PersonSession` carries no field on
purpose (the person is whoever the bearer authenticates as), so a flag there
needs a bearer, and a synthetic identity must never have a session to carry
one; it would take a mint call on the session interface as well as the flag.
The owner shape adds one arm and one message, no call, and no claim: the Work
Context format is unchanged (owner decision A5).

What the core holds (`authority.Service.IssueForSynthetic`,
`libraries/authority-core/go/authority/synthetic.go`):

- **A reserved namespace.** A synthetic identity's id opens with `synthetic:`,
  and so does the root session of what is minted for it. No person's,
  session's or delegation's id is admitted there: the core never reads a
  store's person under such an id, on any host, configured or not. The two
  kinds of id are disjoint for good, so nothing is minted for a real member, a
  person can never arrive under an id that is or was a synthetic identity, and
  nothing granted to one passes to the other. An id a module, an
  installation's principal or a client holds is refused too.
- **Configured, never a member.** The host answers its identities through
  `authority.Config.SyntheticIdentities`: an id, one organisation, the modules
  whose workloads may mint it. The core reads it beside the store's members
  and writes nothing: the identity is in no member table and is never listed
  among an organisation's people.
- **Only an allowlisted workload mints it**, proving which module it is; any
  other is refused by name. A stored delegation is no way around that: one
  whose grantor, or whose own id, is in the namespace issues nothing.
- **Only in its organisation.** An `organization_id` naming another, or a
  workload bound to another, is refused.
- **It signs in nowhere.** A session whose person is a synthetic identity, or
  whose id carries the prefix, is refused whatever it asks (`Issue`, a role
  view, a cast, a delegation). The edge has nothing to offer it.
- **It holds what its roles hold.** An administrator grants the identity a
  role on an installation as to anyone (`GrantRole`, journaled as any grant),
  and issuance decides as for a person. It holds no organisation role, so it
  administers nothing.
- **Removed, it is gone.** Withdrawn from the configuration, it is refused at
  the next issue and wherever its capability is next presented;
  `Service.ForgetSyntheticIdentity` removes every role granted to it, so one
  configured again under the id starts with none.
- **Journaled, and marked.** Its mint, admitted or refused, and every later
  issue, check and listing on a capability descending from one, is told to
  the host with `Decision.Synthetic` set (`Decision.Minter` names the module
  that asked), so a host keeps these rows apart from its people's.

**How a module tells.** The capability is person-shaped
(`owner_principal_kind` is `human`), because the point is to exercise the path
a person takes. `IssueResponse.synthetic` and `CheckResponse.synthetic` say it,
for the mint and for every hop made on it; that answer is what a callee
reads. It is not readable from `session_id`: only a root's session carries the
prefix (followed by the mint's id, the minter's release and its module),
a hop's own `session_id` is a fresh id, and the mark survives down a
chain only as the first actor's `delegation_id`. A module that authenticated
the context itself uses the client library's reader, which follows the chain
(`workcontext.Synthetic` in Go, `synthetic` in Python and TypeScript). The
hop's stamp does not carry the answer yet.

**Every presented capability is held to its owner.** The synthetic check and
the agent's tool bound below live in `Service.Verify`, the one verification
`Check`, `ListResources`, `AttachResource`, `AuthorizeTransfer` and a hop's
parent all pass, so no path honours what `Check` refuses. The remaining
callers verify what the same call just signed (the root an issuance derives a
hop from, an intermediate hop of a chain being rebuilt, a delegation's or a
client's fresh root: `verifyMinted`, which still reads a revoked delegation
and a standing suspension), and the installation setup credential
has a verifier of its own that admits no ordinary capability.

The local authority configures them in its fixture (`synthetic_identities:`
with `id`, `organization`, `minters`; `State.ConfigureSyntheticIdentity`),
refuses a fixture person, delegation or grantor in the namespace, and keeps
the newest 4096 decisions in memory (`State.Decisions`), which it kept none of
before. The suite's case is `Fixture.Synthetic`, in the `core` profile.

**Open, stated plainly:**

- **No profile gates minting.** Any host that sets
  `Config.SyntheticIdentities` mints synthetic identities, a production host
  included. What confines one is its allowlist and its organisation; whether a
  production host should configure any is the operator's decision, and
  nothing in the contract or the suite refuses it.
- **Accounts** must answer `SyntheticIdentities` from configuration, accept a
  role grant whose grantee is no row of its members table, call
  `ForgetSyntheticIdentity` when it removes one, refuse to create a person or
  a delegation in the namespace at its own door, and map `Decision.Synthetic`
  into its journal.
- **Access grants** (the access interface) made to a removed identity are not
  purged; the id being reserved, no person inherits them.

## Agent bounds: an agent is capped by what its tools declare (2026-12-08)

An agent is an installation acting for itself. Until now its capability was
bounded by its role, its binding and the reach its installation's consent
approved. It is now also capped by **what its tools declare**, and the cap is
enforced.

**The contract change is a cap source on the agent owner shape.**
`InstallationRef` gains `tools` (authority 0.3.7): the tools this capability
is for, by the names the host holds their declarations under. Empty names
every tool the agent declares, so the capability is still capped; naming tools
only narrows, and a tool the agent does not declare is refused by name.
**The names bind that one capability.** They are not carried in it (owner
decision A5: no token-format change), so a hop made on it and every check are
capped by the union of all the agent's tools at their audience, not by the
tools the root named.

The host holds the declaration (`authority.Config.AgentTools`: per agent, each
tool's name, the audience it is held at, and the kinds and actions it needs
there), so the capped party never chooses its own cap. Where the host holds
one, the core (`authority/agent_bounds.go`):

- **At Issue**, cuts an ask for everything held to the union of what the
  named tools declare at the audience, and refuses an ask naming a kind or
  action beyond it, or one the cap leaves nothing of.
- **At each hop made for the agent** (`parent_token` on a capability an agent
  owns), applies the cap of the hop's audience the same way: a later module
  cannot recover what the tools withheld, so a tool declares every audience
  its call reaches.
- **Wherever a capability is presented** (`Check`, `ListResources`,
  `AttachResource`, `AuthorizeTransfer`, the parent of a hop), reads the
  declaration again and refuses a capability holding more than the agent's
  tools declare now. A declaration that narrows therefore reaches what is
  already out, on every path, not at `Check` alone.

The cap only narrows: it is applied after the role, the binding and the
approved reach, and never widens any of them. A person acting through the
same solution is not capped by the agent's tools.

**Observe mode is for rollout, in the local profile only.**
`Service.ObserveAgentBounds(true)` admits what the cap would refuse and records
the refusal it did not make in `Decision.WouldRefuse`, on the issue and on each
check. A host states it is the local profile with `Config.LocalProfile`; any
other host asking to observe is answered `ErrObserveOutsideLocal` and keeps
enforcing. The local authority sets the profile from the one signal it already
reads (the run named exactly `local`) and observes on a fixture that says
`agent_bounds: observe`; a fixture asking that anywhere else refuses to boot.
**`LocalProfile` is self-asserted.** It is a field the host sets about itself.
The core refuses to observe without it, and the suite holds a host that says
it is not local to refusing; neither can catch a deployed host that sets it
and observes. That is open: what would close it is a profile the host cannot
state for itself (the production profile's cases, when they exist).

**An agent whose host holds no declaration is bounded as before.** That is
the additive reading: requiring a declaration of every agent would refuse
every installation issue of every host today, which is a rule change for the
contract's owner and is not made here. Such an agent that names `tools` is
refused, since a cap source that does not exist is never read as no cap.

The local authority reads declarations from its fixture (`agent_tools:` with
`organization`, `target` and each tool's `name`, `audience`, `scopes`;
`State.DeclareAgentTools`). A declaration that bounds no agent is not read as
"no declaration": an unknown organisation, or a composed target that is no
installed solution, refuses the fixture; a target the run has not delivered
yet is kept and applies when it is installed. A mistyped target looks the
same, so while such an entry stands every agent of its organisation that has
no declaration of its own is refused at Issue and wherever it presents a
capability, never left unbounded; the entry is named in the refusal, at boot
and by `State.UnboundAgentTools`.
A store failure while reading the agent's installation fails the issue. The
suite's case is `Fixture.AgentBounds`, in the `installations` profile.

**Left, and where:** nothing signed carries a tool declaration yet. The
natural carrier is the delivered manifest (core's signed documents and the CLI
that prepares the Runnable bindings a tool caller lists, `offers.Project`), so
that an administrator's approval covers it and a mistyped target cannot exist;
until then a host states it in its own configuration and is trusted for it.

## Unattended work under the kill switches and declared dependencies (2026-12-09)

Synthetic identities and agent bounds landed beside `Suspend`/`Resume` and
declared service dependencies. What holds where they meet:

**A suspension stops unattended work as it stops a person's**, at Issue, at
the Check of what was already held and at a hop from it, and lifting restores
it no wider than its owner is held to then (a declaration narrowed, or an
identity withdrawn, while suspended stays so):

- a suspended **organisation** stops its synthetic identities and its agents;
- a suspended **agent** (or its installation) stops its own bounded work and
  every hop it carries, a synthetic identity's included;
- a **synthetic identity** is suspended as a person is, by its id;
- the **workload that minted** is on no hop of what it minted, so the mint
  records it: the root session of a minted capability is
  `synthetic:<mint>@<generation>@<minter module>`, every hop keeps it as its
  first actor's `delegation_id`, and a suspension of that module as an agent
  (or of its installation) refuses the mint, what it minted and every hop of
  it. Another minter's capabilities for the same identity are untouched. A
  capability whose root names no minter, or no release of it, is refused; a
  host whose `NewID` answers an id holding `@` mints nothing.

**A minter is something a kill switch can name.** `Suspend` names an agent
only when it is a delivered module installed at the organisation, so
`IssueForSynthetic` requires exactly that of the minter, beside the
allowlist: an allowlisted name that is no delivered module, or a module not
installed (actively) at the identity's organisation, mints nothing. The same
is read wherever a minted capability is presented: once its minter is
withdrawn, or uninstalled at the organisation, what it minted is refused
outright at Check and at a hop, and does not live out its window beyond
every kill switch. Installed again, the minter can be suspended again, and
a capability still inside its window is honoured again; on the shared core an
uninstall also moves the organisation's revision, which refuses what was out
for good.

**Releases.** A suspension of one release of a minter (`generation`) stops
what that release minted, and what the release delivered now mints. The mint
records the release that minted, so redelivering the minter frees nothing:
a capability minted by release 1 stays refused under release 1's suspension
after release 2 is delivered, while release 2 mints. A suspension of every
release stops both. A minter withdrawn while suspended is refused as gone
(above) whichever release was named. This is stricter than an agent's own
work, which a release-scoped suspension stops only at the release delivered
now (the kill switches' rule, unchanged here).

The synthetic overlay on the store keeps the store's suspension record in
reach (`syntheticSuspensionTx`): without it a host that serves both would
read "nothing is suspended" for everyone.

**A declared dependency is a hop like any other of its owner's.** Exercised
on a synthetic identity's capability it keeps the identity as owner, is
answered and journaled `synthetic`, and ends with the identity's
configuration and with its minter's suspension. Exercised on a bounded
agent's capability it is capped by the agent's tools at the audience the
dependency reaches: a module's declaration is no way round the bound, so an
agent whose host holds a tool declaration triggers a dependency only when
one of its tools declares those scopes at that audience, and the audience
reads the bound again at Check. An agent with no declaration is bounded as
before.

The suite's case is in the `installations` profile and needs the name of the
minting workload's module and the id of its installation
(`SyntheticCase.MinterModule`, `MinterInstallation`) and the operator hook
(`Fixture.Suspension`); the dependency compositions are held by the
shared core's tests (`unattended_composition_test.go`).

**Left:** a minter removed from an identity's allowlist mints nothing more,
and what it already minted lives out its window (fifteen minutes at most)
unless the identity or the minter is suspended.

## The production host profile (2026-12-08)

What a host that serves real people adds to what the local authority does is
stated in [docs/production-profile.md](docs/production-profile.md), with the
cases that hold a host to it (`conformance.RunProduction`). In short:

- **Tokens (decided).** Every host issues Work Contexts; the contract's token
  format does not change. A production host holds the signing key in a key
  service, behind a `crypto.Signer`, in either suite the contract admits
  (Ed25519, ML-DSA-87).
- **Keys.** `authority.Keyring` publishes the next, current and previous key
  versions through `Keys`: a key is published before it signs, the one it
  replaces verifies while it stays published, and a withdrawn one verifies
  nothing at the authority from its next `Check` (a verifier that holds the
  key set, as the hop does, refuses it once it has read `Keys` again: within
  five minutes, fifteen when the authority cannot be read). The rotation is
  one procedure, `Keyring.Rotate`, which the local authority runs when its
  `host-profile` states `SIGNING_KEY_ROTATION`.
- **Durable state.** Installations, what they own and the spent single-use
  capabilities survive a restart. The local authority keeps them in memory by
  default and in its own store with `host-profile` `DURABILITY=store`
  (`memstore.Open`, the store's migration 2): this is the durable ownership
  the 0.3.1 note above says a host keeps. With it the state after a restart
  is the state before it: the fixture seeds an empty store once and brings
  back nothing an administrator removed; ended sessions, suspensions, a
  delegation's revocation and approved dependencies are kept; identity is
  changed in the transaction that ends what the person was issued; and one
  process serves the store (a second is refused, and one that loses its hold
  or cannot learn whether a commit was applied stops and ends, so a
  revocation is never the write that stays refused). A start is one commit,
  so one that dies leaves the store empty and never half-seeded; what was
  delivered and withdrawn is kept; the store serves only while its hold was
  confirmed within 2.5 seconds, and a successor waits 5. It is a restartable
  single-process reference host, not a production one: the signing key and
  the open sessions are a run's own, there are no replicas and no real
  sign-in, and the whole state is one image rewritten at every commit.
- **The hop's admission key.** The window the 0.3.4 note above leaves open (a
  captured hop credential registering first) is closed when the launcher
  binds the key in the credential (`native.Subject.Key`):
  `RegisterAdmissionKey` then admits that key and no other, and
  `REQUIRE_BOUND_ADMISSION_KEY=true` refuses a credential that binds none.
  The CLI does not bind it yet, so a local run's window is unchanged until it
  does.
- **Teams from the identity provider.** A host may feed teams from verified
  groups through the core's `GroupSource` port
  (`Service.ApplyVerifiedGroups`); a person removed from a group loses the
  team's roles on the next check. Answers are ordered by a strictly
  increasing version (an older one, or another answer at the version
  applied, changes nothing), and a provider whose counter started again is
  re-baselined by an administrator, journaled (`Service.RebaselineGroups`).

## Verify the authority

Run `make verify` with Go, Node 24, uv, Docker, Codefly and access to the
playground's pinned modules and native agents. The edge UI package requires
GitHub Packages read access through `NODE_AUTH_TOKEN`. Set `HOP_TEST_POSTGRES` to a
disposable PostgreSQL connection URI usable by both pgx and asyncpg. The Go
and Python replay-store suites create their test state there, as in CI.
`AUTHORITY_STORE_TEST_DATABASE_URL`, an owner login that may create databases,
runs the local authority's own store tests (approvals, the durable journal and
replay store, the service restarted over its store, the production profile on
Postgres); unset, those are skipped by name and the rest still runs, except
in CI (`CI` set), where an unset variable fails the run.

The gate checks every tracked Go module with vet and the race detector, the
ordinary-build reach performance guard, both language clients, the role plan
and the embedded sign-in bundle. It runs Codefly's workspace doctor and then
uses the playground's local authority, edge and hop to check which fixture
people can see and read the Directory page. Each of `make unit`,
`make role-plan`, `make playground-check` and `make scenarios` also runs
independently.

## Consolidation: what a host claims, and what the contract promises (2026-12-08)

Five additions from the proposal "Authority, consolidated" (its items B2, A8,
A11, B9 and the documentation half of B10). None changes a rule: every
refusal a host made before, it still makes.

### Conformance profiles

The suite is split into named profiles, so a host conforms in steps and says
exactly what it claims. The registry is one small file,
`libraries/conformance/go/profiles.go`.

| Profile | Covers | Entry points | Rests on |
|---|---|---|---|
| `core` | the authority and session interfaces: `Issue`, `Check`, `Keys`, delegations, the hop's admission keys, sign-in and `Current` | the core cases of `Run` / `RunParallel` | nothing |
| `installations` | the installation and composition interfaces, role views and team casts, artifact approvals | the installations cases of `Run` / `RunParallel`, `RunSolutionPrincipalTarget`, `RunArtifacts` | `core` |
| `access` | the access interface | `RunAccess`, and `RunAccessRevisions` for a host that serves revision minimums | `core`, `installations` |
| `production` | what a real host adds: signing keys that rotate with an overlap, installations and spent single-use capabilities that survive a restart, teams fed by identity-provider groups ([docs/production-profile.md](docs/production-profile.md)) | `RunProduction` | `core`, `installations` |

A host declares its claim once per test binary, because a test binary drives
one host:

```go
func TestMain(m *testing.M) {
	os.Exit(conformance.Main(m, conformance.Core, conformance.Installations, conformance.Access))
}
```

Then, with no other change to how the host calls the suite:

- `Run` and `RunParallel` run the cases of the claimed profiles and no others.
  The cases left out are reported as one skipped subtest per profile, naming
  how many, so a run says what it did not prove.
- An entry point of a profile the host does not claim fails where it is
  called: a host runs what it claims and claims what it runs.
- **Within a claimed profile a missing case still fails.** A fixture the
  host omits fails the case, as before. After a whole run, `Main` fails the
  binary when an entry point of a claimed profile never ran or a case of one
  never ran, naming each. Cases are tracked by name for `Run`; the other
  entry points are tracked as called or not, and a few subtests still skip
  where a host declares it lacks what they probe (listed in
  [the suite's README](libraries/conformance/go/README.md#profiles-what-a-host-claims)).
- **A narrowed run does not check the claim, and cannot pass for one.**
  Under `-run`, `-skip` or `-list` `Main` prints `conformance: claim NOT
  checked: narrowed run`, and with `CONFORMANCE_REQUIRE_CLAIM=1` it fails.
  CI and `make unit` set the variable.
- A claim that cannot be proven is refused before any test runs: an unknown
  profile, a profile without the ones it rests on, and a profile that holds
  no case yet.

A test binary that declares nothing claims everything it runs, which is what
every host did before profiles: `Run` runs `core` and `installations`
together, and the SaaS host's runner needs no change.

Each case of `Run` belongs to exactly one profile, in
`libraries/conformance/go/profile_cases.go`. A case is `core` when it calls
the authority and session interfaces only; a host arranges the fixture's
roles by its own means. One case spans two: "a callee refuses what does not
verify, by name" is `core`, and its last step, a role revoked through the
installation interface, runs when `installations` is claimed too; a claim of
`core` alone holds revocation at the next check through the delegation case
only. A case
added without a profile fails by name when it runs, and
`TestEveryCaseOfTheHostSuiteIsInOneProfile` fails first, from the source.

**The local authority claims `core`, `installations` and `access`**
(`modules/authority/services/local/code/plugins/registry_test/main_test.go`),
**and `production` only when it runs on its durable store**: when
`AUTHORITY_STORE_TEST_DATABASE_URL` names a Postgres, the test binary claims
it and `RunProduction` drives the local authority with its records and its
replay store in that Postgres, as `host-profile` `DURABILITY=store` keeps
them. CI names one, and a run in CI that names none fails before a test
runs. Outside CI, without it, the claim is the first three and the
production tests are skipped by name: the default local authority (memory)
does not meet the restart cases and is never said to.

**The `production` profile holds ten cases** behind `RunProduction`: a key
rotation that overlaps; a restart that keeps installations and spent
single-use capabilities; one that brings back nothing that was removed (a
revoked role, an uninstalled installation, a role the host's own seed gave);
what was delivered and withdrawn held across a restart (a withdrawal stays
terminal, a dropped service stays refused, a withdrawal is admitted after
it); a session ended before a restart staying ended; a suspension standing and a
lifted one staying lifted; a revoked delegation staying revoked; a second
process over the durable state refused while the first serves; a person
removed from an identity-provider group losing the team's roles on the next
check; and the team holding what the provider last said across a restart.
It holds none yet for
sign-in by a real identity provider; `docs/production-profile.md` lists what
no case holds.

### The build-time policy check

The hop refuses every call to a method that declares no policy, or two
(`requires` beside `any_checked_caller`). The build now fails first.
`tools/packagegate` reads each module as a host is delivered it (the package
manifest, the contract catalog, each protobuf and OpenAPI contract) and names
every published method that declares none, and every one that declares two or
a policy that does not read as `authority.hop.v1.Policy`. It uses the hop's
own evaluator (`policy.Method.Declares`, `policy.Method.Validate`), so the
build and the hop cannot disagree. A service that stands in for a host (the
local authority) is not held to declaring, as before, and is still refused a
declaration that says two things.

The command holds the package to publishing what it reads: a module a run
admits with no package manifest, a catalog that is not the manifest's and a
contract whose digest the catalog does not match are refused, and a method of
a served service is read whether the catalog records it or not. Comparing the
contracts with the services' sources stays the package gate's test
(`TestModules`); a build runs both.

- As a build step: `make policy-gate`, the first step of `make verify`, runs
  `tools/packagegate/cmd/policygate` over every module. CI runs the same
  command in the `tools/packagegate` job.
- As a test: `TestModules` runs the whole package gate, which includes it, on
  every module, and `TestRefusals` holds each refusal.

Before this, the gate caught a method with no policy and passed one that
declared two, and an OpenAPI route passed by carrying the extension, whatever
was written in it.

`make policy-gate` also fails on a committed merge-conflict marker
(2026-12-09): `TestNoCommittedConflictMarkers` (`tools/packagegate`) reads
every file git tracks (`git ls-files`, so no directory is skipped by name)
and names each line that begins with seven `<`, `|` or `>`, and a line of
exactly seven `=` inside an open conflict (after seven `<`, before seven
`>`): a heading underlined with seven `=` passes. It runs with the module's
tests in CI.

### The invariant catalogue

[`docs/invariants.md`](docs/invariants.md) lists each security property the
contract promises, its status (held, partly, open) and the conformance case
or test that holds it: 85 today, 60 held, 23 partly, 2 open. The partly-held
and open rows say what is missing and where it is expected from.
`TestTheInvariantCatalogueCitesWhatExists`
(`libraries/conformance/go/catalogue_test.go`) fails when a cited case or
test no longer exists, when a held row cites nothing checkable, and when the
stated count is not the rows', and when a table row does not read. It checks
that a citation exists, not that the test asserts the whole sentence; a row
is held only when every clause of it is asserted by something it cites.

### Impersonation

**Impersonation is a session, or a capability issued to one, whose person is
anyone but the person who authenticated. No host may offer it.** Not for
support, not for administrators, not behind an audit record: there is no
audited form of it in this contract.

What the contract offers instead, and why each is not impersonation:

| | Who the session's person is | What it holds |
|---|---|---|
| A role view (`OpenRoleView`) | the caller | some of the roles the caller holds on one installation: it only narrows |
| A team cast (`OpenTeamCast`) | the caller | what one team holds and nothing of the caller's own, for a caller who is a member or could grant every role the team holds |

Both are opened from the caller's own session, are recorded by the authority,
name the caller as their person on `Current`, and are issued capabilities
owned by the caller. Acting as a team answers "what does a member of this
team see"; it never answers as a particular member.

The session interface's comment on `OpenRoleView` says "an impersonated
session ... [is] refused". Read it with this definition: a host has no such
session to present. The phrase names a caller that must not exist, not a
kind of session a host may mint. The comment's wording stays until the
session proto is next regenerated.

The contract has no way to ask for impersonation, so there is no request to
refuse. A host is held to two cases instead:

- `core`: "no call of the session interface opens a session as another
  person". The only calls of the published contract that answer a session
  are `SignIn`, `Current`, `OpenRoleView` and `OpenTeamCast`; each takes
  exactly the request fields the contract defines today, an allowlist, so a
  field added to one fails until it is reviewed and listed;
  `PersonSession` carries no field; and a header
  naming another person changes neither `Current` nor the owner of what is
  issued. A host whose published contract adds a call that answers a session
  fails by that call's name.
- `installations` (`RunSolutionPrincipalTarget`): "a role view and a cast
  stay the session of the person who opened them".

What the suite cannot see is an endpoint a host serves outside its published
contract. The rule binds it all the same, and the catalogue marks the
property partly held for that reason.

### Availability: what a module does when the authority cannot be reached

**When the authority cannot be reached, a module refuses. It may serve a
verified answer instead only within the method's declared freshness, and the
default freshness is 0, so by default it refuses.**

- "Cannot be reached" is no answer inside the caller's deadline or the hop's
  own, a transport failure, or `Unavailable`. It is never read as an
  admission, and never as a refusal by the authority: the caller is answered
  unavailable, so it retries rather than concluding it lacks a permission.
- "A verified answer" is an admission `Check` gave for the same capability,
  audience and method. Nothing else is reused: not another method's answer,
  and never a refusal turned into an admission.
- "Within the declared freshness" is at most that many seconds after the
  answer was given, and never past the capability's expiry. A method that
  declares nothing has freshness 0: every call asks `Check`, and an authority
  that does not answer fails the call closed.

The refusing half holds today at the hop:
`TestAnAuthorityThatDoesNotAnswerInTimeFailsTheCallClosed`
(`libraries/hop/go/forward`) answers the caller unavailable at the hop's own
deadline, forwards nothing and keeps nothing to answer the next call with.

The freshness half is the per-method declaration, its enforcement and its
conformance cases (the `freshness:` cases), described under
[enforcement profiles](#enforcement-profiles-declared-freshness-and-an-unreachable-authority-2026-12-08).
A method that declares none has freshness 0, and the rule above reduces to
"refuse". The catalogue carries the rule as INV-33 and INV-34.

## Contributing changes

Reuse the shared API or UI primitive and fix gaps at the owning layer.
See [Upstream first](AGENTS.md#upstream-first) for implementation and verification.
