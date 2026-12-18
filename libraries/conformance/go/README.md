# Authority conformance

`Run` exercises the published authority, composition, installation and session
interfaces over a host's gRPC connection. It uses descriptors, so the host can
link its own generated package. Both the local authority and Accounts must run
the same suite against their actual providers.

Required fixture omissions fail. They are fixture failures, not evidence that a
host implements the behaviour. Missing interface fields fail, just like missing fixtures. Expiry always checks past Core's clock skew; `SlowChecks` remains only for
source compatibility. Refusal assertions check the public code and named
reason; the comparison records the complete returned reason, including any
implementation prefix.

## App and operation checks

The same cases run against local Authority and Accounts. The suite signs
deliveries, issues real credentials and calls the public RPCs. For example,
giving someone read on source A and invoke on source B must never authorize
invoking A. These tests cover authorization at the service boundary. A
provider still needs to enforce ownership when it loads the selected object.

| Profile | Cases | What the suite checks |
| --- | ---: | --- |
| [installations](delegation_operations.go) | 3 | Direct, bound and delegated requests preserve the resource and method, keep grants on separate objects apart and stop after role withdrawal. |
| [installations](solution_tools.go) | 1 | A tool and its bound endpoint agree on the owner, selected resource and action. |
| [apps](delegation_apps.go) | 4 | Activation closes earlier paths, only admitted calls support lookup, team changes take effect, and reinstall invalidates the old approval. |

To claim `apps`, include `core` and `installations`. Supply the host's edge
credential, delivery signers and `Fixture.Apps`. Its `AppFixture` names a
non-administrator's `MemberToken`, a current `Team` and a `SetMember` callback
that changes membership through the host. Missing fixtures fail the claim.

1. Call `AppAccess` through the edge with a personal session. Pass the reviewed
   `installation_revision`, policy revision and candidate digest to
   `ChangeAppAccess` for activation. Reinstalling the identical release still
   requires a new review and fresh team grants.
2. Call `IssueForApp` as a team member. Admission checks the signed method.
   A suspended app, a different app or a removed membership must fail.
3. After admission the authenticated destination can repeat `Current` to
   resolve the installation and namespace. It cannot admit the call twice.
   Revocation also stops lookup.

## Isolated parallel runs

Use `RunParallel(t, factory)` for the shared `Run` scenarios. The factory is
called **after** each scenario's `t.Parallel()`, with that scenario's `*testing.T`
and a new `*Clock`. It returns the connection, descriptors and `Fixture`. Build
the real host with `clock.Now` in its existing issuance and verification clock
configuration, and register teardown with that scenario's `t.Cleanup`.

Each invocation owns its store, organizations/tenants, installations, delivery
state, sessions, launcher and signing keys. Identical fixture names are safe
only in separate stores; a new organization alone does not isolate host-wide
module generations or release trust. The local runner demonstrates this with a
fresh state, launcher, release key, authority key and gRPC server per scenario.
No fixture factory may mutate process environment, shared server singletons or
another scenario's database. Go's `-parallel` bounds the number of live fixtures.
Nested assertions remain ordered within their stateful scenario: redelivery,
revocation and reinstall checks still exercise the same transitions.

The controlled clock is frozen while RPCs run. The expiry scenario checks that a
capability is accepted inside Core's skew allowance, then refused with the same
`Unauthenticated` / `expired` assertion after the allowance. The delegation
scenario also moves the clock past its carried end and keeps both refusal and
inactive-read assertions. Clock changes restore at scenario/subtest cleanup.

`Run(t, conn, descriptors, fixture)` remains compatible with existing host
adapters and live services. It uses `fixture.Clock` when supplied; without an
injected clock it retains the real waits and serial execution. It never skips
expiry. Accounts must migrate its fixture before selecting `RunParallel`: its
current runner uses `t.Setenv`, package-wide server singletons and one database.
Move environment/dependency setup outside parallel cases, inject host services
instead of shared singletons, and give each factory invocation its own database
and clock. Merely wrapping its current setup in the factory is unsafe. The
separate `RunArtifacts`, `RunAccess` and `RunSolutionPrincipalTarget` entry points and
Accounts-only tests retain their existing execution order.

A host driven through `Run` is one host for every case, so a case owns the
names it delivers: a module another case delivered is an installation approved
at that case's generation, and a later generation of it is an upgrade the host
holds back until an administrator approves it. A case that redelivers a name
approves the upgrade itself (`Review`, then `Install`), as the redelivery
cases do. The local runner drives both modes:
`TestTheLocalAuthorityPassesTheSuiteOnOneSharedHost` runs every case in order
against one host, beside the isolated `RunParallel` run.

Measure the local shared run with `go test -json -count=1 -run
'^TestTheLocalAuthorityPassesTheSuiteEveryImplementationMustPass$'
./plugins/registry_test` from `modules/authority/services/local/code`. Use the
package elapsed time or the parent's run-to-pass timestamps: Go excludes time
spent in parallel children from the parent's reported `Elapsed`. Compare all
subtest names as well as failures/skips. Validate isolation with `go test -race
-count=3 -parallel=16 -run
'^Test(TheLocalAuthorityPassesTheSuiteEveryImplementationMustPass|ConformanceFixturesIsolateKeysSessionsAndClocks)$'
./plugins/registry_test`.

A host that bounds its run of the suite calibrates that ceiling without the race
detector and passes it through `conformance.Ceiling`: the ceiling as calibrated
in an ordinary build, `RaceFactor` (8) times it in a binary built with `-race`,
where the same cases take several times as long. The ceiling is never raised
for every build to make room for the detector, and `go test -timeout` still
bounds the binary: raise it as well for a run under `-race`.

The local fixture contains Acme and Globex; Alex and Zoe administer them, and
nobody else holds an organisation role. The local kit seats Maya as the user
and Remi as the admin of the module pages it composes (records, the directory,
evaluation, the model); Dev and Omar are seated on none of them. Omar's ops team does hold a Globex wiki installation
role, so the no-entitlement case uses the existing `fixture-no-roles` person.
`admin` is the one organisation role that administers. A host whose membership
has another name for an administrator (an organisation's creator called
`owner`, say) hands the core `admin` for that person; the suite no longer takes
an `OwnerToken`.
Host fixtures map these behaviours to their own person and organization IDs;
providing different labels does not remove an obligation.

Every solution and module page the suite delivers declares exactly two person
roles, `admin` and `user`; where a case needs a holder who only reads, it uses
a declaration whose `user` only reads. No case requires a host to accept a
third role, and the suite requires a host to refuse one: a delivery declaring
any role but `admin` and `user` is refused by that name
(`module_page_roles.go`: `declares role "viewer", which is neither "admin"
nor "user"`). The shared core holds the rest, in its own tests: nobody is
granted another name, and a stored grant of one is held as nothing. No former
name (`installer`, `editor`, `viewer`, `steward`) stands for either role; the
one-release `installer` alias and its crossover are deleted.

| Behaviour | Shared case / fixture |
| --- | --- |
| Delivered solution roles at their own audience, binding roots and children; no-role refusals; ceiling enforcement | `SolutionRoles`: a signed wiki user role grants Maya documents write, which she lacks independently. Replayed deliveries use deterministic authority-document bytes. |
| Rule A: current owner grants intersected with each target binding; canonical `<org>/<module>/<binding>` identity; named hop refusals | `Chain`, `ChildScopes`, and the individual binding-refusal cases |
| Enduring narrowing through two hops | `ChildScopes` and `ParentLimits`: stored delegations retain complete ceilings; parent action/resource limits and entirely dropped kinds remain capped across target changes. Multiple action/resource rows must not become a cross product. |
| Installation-owned role scopes: a role scope limited to what the installation owns, created through verified installation provenance with `create` on the whole kind, or recorded after the existing `AuthorizeTransfer` policy authorizes the change of owner; admin-only attachment, missing personal admin, unknown current owners, and an id another installation owns are refused by name; a user reads its installation's resources only, is refused another's with a named reason, and a narrowed child never widens; a detached resource leaves its owner and may be attached again; an installation's own capability is issued to its own solution's workload and to no other solution's that declares the same binding (held with nothing else wrong: A and B declare the same binding to the store; **precondition:** each of the two installations the host seeds is consented at the surface the suite delivers at `Generation`, the `solution` role's `create`, `read`, `admin` and `write` on `Kind` through the `store` binding included, or its own capability at the store holds nothing and the case fails naming this); and, with A no longer listed for the in-process profile it is delivered under, a capability that came through A attaches nothing and hands nothing over (`AttachResource`, `AuthorizeTransfer`: `PermissionDenied`) while B's attaches as before, and both do once A is listed again | `InstallationResources`: two installed solutions, A (the user's) and B, each serving its own kind, a store module serving the shared kind, and two existing unowned resources; the suite delivers all three modules, A under the in-process enforcement profile, so the case also needs `Enforcement.ListInProcess` (2026-12-11), which it calls for A's solution before delivering it |
| A solution's roles and permissions are identical on every host | `solutionDeclaration` (no host fixture beyond `UnentitledToken`): the suite delivers `conformance-declared` (exactly two roles: `admin`, reaching `conformance-declared-store` through its binding, and `user`, holding the store's items only attached) and installs it as `AdminToken`. `ReviewOffer` must equal one golden offer on every host (host ids, the opaque digest and `tools_composed` left out); a grant of each role to `UnentitledToken` issues exactly its declared scopes within the ceiling, every other ceiling action refused; a redelivery narrowing both roles changes both answers to exactly the new declaration and refuses the capabilities issued before it; a role the declaration does not name is refused. A host that does not serve `OfferService` yet names why in `ReviewOfferNotServed`, which skips the offer comparison alone and fails once the host serves it. |
| A module page is installed by composition; its roles decide who is listed for it and who may use it | `modulePageRoles` (no host fixture beyond `UnentitledToken`, `ViewerToken` (a member of at least one team, its first `team_ids` entry is used), `AdminToken`, `OtherAdminToken` and `Audience`; the delivery workloads `conformance-page-module` and `conformance-headless-roles`; `PagePayload` when the host applies a page only from its prepared signed payload; `InstallModule` is called for it as for every module): the suite delivers a module whose core manifest declares a frontend with an admin and a user role and `installation_role: none`, serving its own kind and `ReadKind`; delivered, it is installed active at `Organization` and at `OtherAdminToken`'s organization, holding no standing authority; neither it nor `Audience` (a module without roles) is listed by `ListOffers`; `ReviewOffer`, `Review` and `Install` refuse `Audience` `NotFound` naming composition, while the page's active installation is reviewed by an administrator (its consent tuple, for the upgrade it offers, as a solution's held at its approved reach) and an approval of an offer it never made is refused `FailedPrecondition` naming `INSTALLATION_APPROVAL_`; installed, nobody is listed for it or entitled at it; the user role granted to `ViewerToken`'s team lists it in that member's `ListHeld` with `[user]` and issues exactly its scope, and the revoke unlists it; granted to `UnentitledToken`, it is listed and issues exactly its scope, owner-blind, and `ListResources` answers by that role (every resource), nothing once revoked; `ViewerToken` holds no role there, its organization's read on `ReadKind` included; an undeclared role is refused; a redelivery widening the `user` role keeps the installation, the grant and the capability, the holder is issued the approved (read-only) `user` until an administrator approves the upgrade, and the wider one after; a redelivery narrowing the `user` role re-converges by itself, keeping the installation, the grant and the holder (issued the narrower `user`), and the same declaration again offers nothing; a module declaring roles and no page is refused; redelivered without roles, the installation stays, gated by the standard `admin` and `user` derived from what it serves, the holder listed holding `user`; last, a new generation declaring `admin` alone, or a third role beside `admin` and `user`, is refused `PermissionDenied` naming why. |
| Consent covers what a role reaches through the solution | `reachConsent` (no host fixture beyond `AdminToken` and `UnentitledToken`; the delivery workloads `conformance-reach` and `conformance-reach-store`; `DeliveryCredential("conformance-reach")` is the solution's actor for its hop to the store): the suite delivers a store with `Get` (read) and `Purge` (admin) and a solution whose user reaches it through one binding; `Review` names a `reach_digest`; installed, the user's reach at the store lists `Get` alone, `Get` is admitted through the solution and `Purge` refused; the store redelivered admitting `Purge` with write sets `upgrade_available` on the solution's installation, the holder's `ReviewOffer` still reads the approved reach (`Get`), the administrator's reads the delivered one (`Get`, `Purge`), `Purge` through the solution is refused naming the approved reach, to the holder and to the installation's own agent (its solution role, issued for the installation with `DeliveryCredential("conformance-reach")`), and an approval reviewed before is refused; a fresh `Review` and `Install` upgrade the same installation and `Purge` is admitted to both. The golden offers of `solutionDeclaration` render each role's reach too, and the install tamper cases include `reach_digest` (`INSTALLATION_APPROVAL_REACH_CHANGED`). |
| Consent covers the scopes a role names through a binding, not the operations they open | `reachThroughConsent` (no host fixture beyond `AdminToken` and `UnentitledToken`; the delivery workloads `conformance-through`, `conformance-through-relay` and `conformance-through-vault`; `DeliveryCredential("conformance-through")` and `DeliveryCredential("conformance-through-relay")` are the actors of the solution's hop to the relay and the relay's hop to the vault): the suite delivers a vault serving read with `Get` (read), a relay binding to it with read and write, and a solution whose user holds an audience-addressed turn grant on the relay. A sibling serving the same turn is denied, to a root naming the sibling's binding and to the solution's hop over it from a root naming the relay's; a root naming the relay's binding carries none of the relay's `turn` kind, and a root asking for it is refused. Once the user role is revoked, a new root, a hop to the relay from a root issued before the revocation and the relay's hop to the vault from a token issued before it are each refused `PermissionDenied`; granted again, the reach is admitted again. The user names, through its binding to it, the vault's read and write; installed, `Get` is admitted through the solution and the relay; the vault redelivered serving write with `Put` (write), a widening within what the user names through the binding, sets `upgrade_available` on the solution's installation, the holder's `ReviewOffer` still reads the approved reach at the vault (`Get`), the administrator's reads the delivered one (`Get`, `Put`), `Get` stays admitted and `Put` is refused; a fresh `Review` and `Install` upgrade the same installation and `Put` is admitted. |
| Installation identity, installed caller, explicit organization, pending, active and revoked states | `InstalledSolution`, `InstalledCredential`, `Lifecycle` |
| An installation survives delivery | `installationSurvivesDelivery` (no host fixture beyond `AdminToken` and `UnentitledToken`; the delivery workload `conformance-redelivered`): the suite delivers a solution, installs it as `AdminToken` and grants its `user` to `UnentitledToken`; a redelivery narrowing `user` re-converges the installation (active, `approved_generation` advanced, revision moved, the grant kept, the earlier capability refused, a fresh `Install` refused as already installed); a redelivery widening `user` leaves it on its consent (`approved_generation` unchanged, `upgrade_available` true, the grant and the earlier capability kept, the holder issued exactly the approved `user`'s scopes); a fresh `Review` and `Install` upgrade it in place (same id, active, `approved_generation` current, the grant kept, the earlier capability refused, the holder issued the delivered `user`'s scopes); a redelivery narrowing `user` to the page alone re-converges with the grant kept, and widening it back leaves the installation on its consent, the holder issued the narrower `user` until a fresh `Review` and `Install` upgrade it; a binding added, then widened (invoke read to read and write on `ReadKind` at `Audience`), each offers an upgrade the same way, and a binding cut back re-converges. |
| Absent installation versus no entitlement | `FailedPrecondition` with the absent-installation reason versus `PermissionDenied` with the holds-nothing reason |
| Inventory access | Admin and owner allowed; ordinary member, anonymous and foreign-organization reads refused |
| Resource discovery and whole-kind policy admission | `Resources`, plus resource-limited method admission without widening resource authority; the delivery workload `conformance-resource-method`, the case's own module |
| Delivered method policies and advisory | Signed methods cover required scopes, any checked caller, unmarked and missing methods; local-only `LocalAdvisory` returns the same checked context/revision and the exact refusal, and still rejects an invalid capability. A delivery whose method carries (`MethodPolicyV1.carries`) an action the module's scope ceilings do not list, or a kind it does not serve, is refused `PermissionDenied` naming the method and the permission, and the module keeps the policy it had: a host that drops the field on the way in accepts it and fails. |
| Solution route policy | Signed GET/POST routes distinguish `requires` from `any_checked_caller`, including template paths and an unknown route. |
| Delivery and installation lifecycle | Manifest/role ceilings, forward generation, mismatched signed documents, blocked acknowledgement, then team exposure |
| Session identity and display names | Current requires person and organization IDs plus nonempty `Session.person_display_name = 7` and `Session.organization_display_name = 8`. Listed fixture people carry the same organization display name as their signed-in session through `FixturePerson.organization_display_name = 7`. |
| Revocation and expiry | Revoked delegations and installations stop existing and fresh work; expired capabilities fail after skew. |
| Declared freshness (`freshness:`) | `freshness.go`. `Enforcement` (required: `Decisions`, the host's recorded decisions; `MaxFreshnessSeconds`, its ceiling on a declared freshness, at least 45 for the reuse scenarios, or zero with `NoReuse` for a host that always checks live; `RequiresEnforcement`), `ViewerToken`, `AdminToken`, `ReadKind`, and the delivery workloads `conformance-fresh-*`, of which the host lists `conformance-fresh-declared`, `-approved`, `-revoked`, `-revoked-live`, `-down`, `-suspended`, `-delegated`, `-dep-vault` and `-listed` as permitted the in-process profile; `UnentitledToken` and `Lifecycle.Revoke` for the dependency case. `Check` names the freshness a method's delivery declares (`CheckResponse.freshness_seconds`), held to the host's ceiling whatever the delivery declares, zero unless one is declared and for advice that reports a refusal; a redelivery that lengthens it offers an upgrade and is answered at the approved value until an administrator approves it. Driven through the shipped in-process check (`libraries/authority-client/go/enforce`) on a clock the case moves: a principal whose role is revoked, a person an administrator suspends, and a capability issued under a delegation its grantor revokes are each refused on the next call to a method declaring none, served on the admitted answer inside a declared 30s without the authority being asked (and no served call extends the 30s), and refused by the authority's own reason when it is asked at 30s; lifting the suspension restores. A capability whose last hop exercised a declared dependency is answered freshness 0 at a method declaring 30s, the enforcer asks about it on every call, and once the host revokes the installation that approved the dependency it is refused on the next call. With the host made unreachable, a call is refused `Unavailable` with no declared freshness, served inside it, refused after it, and refused for a Work Context never checked. A host whose contract lacks the fields fails by name. |
| Enforcement profiles (`enforcement profiles:`) | `Enforcement` (as above) and the delivery workloads `conformance-profiles`, `conformance-enforcement`, `conformance-unlisted` and `conformance-unprotected`: the in-process check and a direct ask of the host's `Check`, which is what the hop's decision sends, are answered with the same code (admitted, a missing permission, an undeclared method, an unserved method, a revoked principal), and the host records one equal decision for each ask, each with an id of its own that `Check` answers (`decision_id`); a delivery names `hop`, `in-process` or no profile, any other name is refused `PermissionDenied` by name, `in-process` is refused from a module the host does not list, a refused delivery consumes no generation, and a host that requires a profile refuses a module that serves methods and names none. The two shipped enforcers are compared with each other, the real hop against the in-process check, in `libraries/hop/go/forward` (`TestTheInProcessCheckDecidesWhatTheHopDecides`), not here: the hop's decision links the client's binding and cannot run beside a host's own. |
| A module the host stops serving (`enforcement profiles: a module the host stops serving…`, 2026-12-10; more shapes and entry points 2026-12-11) | `unserved.go`. `Enforcement.ListInProcess` (required: lists a module for the in-process profile or stops listing it, as the host's composition does). **The listing is each process's own configuration** (`authority.Config.PermitsInProcess` on the shared core): the hook changes the process the suite is connected to, and the suite asks no other. A host served by replicas applies a change of its listing to every replica by its own means (shared configuration, a rollout); the replica form of the production profile does not hold a second process to it, and a replica that still lists a module the first stopped listing still serves it. **What the hook owes:** on return the host decides by it, on the process the suite is connected to, for any module the suite names (three today: `conformance-fresh-unserved` here, `InstallationResources.A`'s solution, and `AccessCase.B`'s in `RunAccess`). The suite keeps one connection, so a host whose listing is boot configuration makes it settable while it runs, for its conformance fixture at least; a hook that restarts the host loses the connection and fails the case. The suite delivers `conformance-fresh-unserved` under the in-process profile, as a module page on which the viewer holds a role, serving a kind of its own (`conformance-fresh-unserved.item`), with a binding to a page of its own, `conformance-fresh-unserved-target`, which has one onward to `conformance-fresh-unserved-onward` and one back to the module; the host declares their delivery workloads as it does the other `conformance-fresh-*` ones. The module obtains a capability at the target in each way the suite can make with what every host declares: for the viewer on their delegation, for the viewer by a hop on their own capability at the module, and for itself on its workload credential (the binding's `headless` operation). No longer listed, the module is not served, and nothing of a capability is spent on being refused for that: the rule is applied once the token is authenticated and before it is consumed, so a single-use capability refused while the module was held is admitted, once, when it is served again (held by the shared core's test at every entry point; the suite mints no single-use capability in this case). Each of those is refused `PermissionDenied` at the target at `Check`, enforced and advised, and at `ListResources`, and no hop is issued on it (`Issue` with it as parent); the module's own is asked at `Check` alone, since it holds no person's role. It is issued nothing new, in any of the three ways. On its workload credential alone it is answered `PermissionDenied`: `GetDelegation` of a delegation made to it (its grantor still reads it), `DetachResource` of a kind it serves, and, where the fixture states `Audit` or `Notifications`, `DeclareEventTypes`, `Emit` and `NotifyOrgAdmins`. Detaching only ever ends authority and is refused all the same: nothing vouches for the process that asks. At the module itself, the viewer's own capability, authentic there, is refused `PermissionDenied`; a token nobody signed and a capability addressed elsewhere are answered `Unauthenticated`, exactly as when the module is served, so a caller that proves nothing learns nothing of the module. The viewer's own capability at the target, which no module obtained, checks, lists and is hopped on as before. Listed again, all of it works again, each capability obtained before included. Last, nothing is set up at it: the module is delivered again with a wider role, the administrator's approval of that upgrade (`Install`) is refused `PermissionDenied` while the module is not served, and the same approval installs once it is. A host that refuses an unserved module at its own audience alone fails here, as does one that reads the modules a capability came through off its actor chain alone. The case also holds one thing of bindings, because it has the cast for it: the target's two bindings lead to two audiences serving the same kind, the viewer holds it at both, both hops are issued, and a hop naming one binding at the other's audience is refused `PermissionDenied`, for that alone. **Held elsewhere, each where the cast can reach it:** an attachment and a transfer on what came through an unserved solution, in the installation-owned case (`InstallationResources.A` is delivered under the in-process profile for it); the access service's questions, in `RunAccess` (H25). **Not held over the wire:** a synthetic identity's capability with its minter not served (the minter is the host's own allowlisted workload, which the suite has no way to stop the host serving), and an artifact approval. An artifact approval's parent does come through a module, the page the person is present on, and the module asking is its audience; holding either refuses the approval and the run (this row once said the parent had no module between, and that the core's tests held it, when none did). `RunArtifacts` does not ask it: its module and its page are the host's own, `ArtifactCase` has no way to stop the host serving either, and that would be a new hook. The shared core's tests hold both: `TestWhatAnUnservedModuleMintedIsRefusedUntilItIsServedAgain` and `TestAnArtifactApprovalIsRefusedWhileThePageItCameThroughOrTheModuleAskingIsNotServed`. A host with its own verification is not held to either by this suite. **The admitted limit:** a capability a signed-in person was issued for an audience, with no hop made on it, names no module it came through; it is refused where its audience is the unserved module and is otherwise its person's until it expires. A host built on the shared core applies the rule by stating which modules it does not serve (`authority.Config.Unserved`, beside `PermitsInProcess`) and gets it at every entry point of the core. For its own services that admit a module on its workload credential alone, it asks `authority.Service.ServedModule` once the credential is attested, and re-implements nothing. |
| Grants on a collection, a document or one version (`codefly.dev/access`) | `RunAccess` with `AccessCase`, its own entry point: cases H1 to H25 and F1 to F4, [below](#access-grants-on-a-collection-a-document-or-a-version-runaccess) |
| A revoke of a role says whether it removed a grant | `RunSolutionPrincipalTarget`: `RevokeRole` stays idempotent and answers `Installation.grant_removed`; the suite's revokes that a case rests on (`revokeHeld`) require it true |

`Lifecycle.PauseInstall` pauses the host's real install step, and returns an
idempotent resume function. The suite first removes administrator status after
Review and proves Install refuses that reviewed request at apply. After restoring
the role, it starts Install concurrently, observes the
pending row through administrator List, proves it cannot issue or be exposed,
then removes the approving administrator's live role while keeping their
membership and session. `Lifecycle.SetAdministrator(ctx, false)` performs that
host-store mutation; `true` restores the original roles. Acknowledgement must
return `PermissionDenied` naming the administrator requirement, issuance must
remain pending, and exposure and retries must be denied. Once restored, the
unchanged reviewed approval resumes to active. This exercises the existing
shared authority-core `Install` transaction recheck through each real host;
a local pass alone does not establish Accounts parity. `Lifecycle.Revoke` calls the host's existing
uninstall path. These hooks arrange state; the assertions use the public
interfaces. No synthetic issuer or parallel permission resolver is allowed.

`UnexposedTeam` is a real team of the organization that `InstalledSolution`
does not reach when the run starts; the host's own fixture creates it or finds
one. The staleness probe exposes the installation to it to move the
organization's authority, so a host that validates team ids sees an id it
issued, never one the suite invents. A team the installation already reaches,
as a fixed id does on a second run against a long-lived authority, moves
nothing; the probe checks the installation's teams first and fails it as a
fixture error, never as missed staleness.

The authority interface returns an advisory decision, not a hop stamp. The hop
transport additionally must preserve it while forwarding: the local hop's
`TestPermissivePolicyUsesTheAuthorityAdvisoryIdentity` checks the decision and
signed stamp round trip, and its proxy tests check forwarding. A shared Check
pass alone does not certify a deployed hop, browser, or SaaS provider.

Run locally from `modules/authority/services/local/code` with
`go test -race ./plugins/registry_test`. Accounts' runner and dependency setup
are documented in its `module/services/accounts/HOST_INTERFACE.md`. Use an
external Go modfile to select this checkout of the suite when the Accounts
checkout must remain read-only. Missing Accounts fixtures must be implemented
by that host; they must not be converted into skips here.

Empty workload organizations are required refusals when the module has multiple
active installing organizations or none, naming “must name the organization of
the work item”. `WorkloadOrganizations` supplies these two fixtures. Successful
single-organization inference remains a local convenience, not a shared promise.

## Access: grants on a collection, a document or a version (`RunAccess`)

`conformance.RunAccess(t, conn, descriptors, AccessCase)` is the suite of
`codefly.dev/access` (`host.access.v1.AccessService`), run by both hosts. It
plays the module serving the kinds: it delivers `Store` serving `Kind`
(documents) and `CollectionKind` (collections), holds `StoreCredential`,
forwards the Work Context of whoever asks and attests each resource's
placement (its owner and the collections above it). Nothing about a document
is registered at the host.

`AccessCase` embeds `SolutionPrincipalCase` (the cast and the host's own
`Uninstall`, `RemoveFromTeam` and `RemoveFromOrganization`; a host that serves
the session interface's `RemoveFixtureTeamMember` names no `RemoveFromTeam`,
and the suite removes its member through the call, as `Admin`; a host that
names `RemoveFromTeam` names `AddToTeam` beside it) and adds
`ListInProcess` (required since 2026-12-11, by `RunAccess` and by
`RunAccessRevisions` alike, since both deliver the same cast: the same hook
as `Enforcement.ListInProcess`, which the suite calls for B's solution
before delivering it under the in-process profile, and again in H25),
`CollectionKind`, `Advance` (the host's clock moved forward; nil waits in real
time) and `InstalledRead` (a host's class of installed-content read bindings;
nil when it has none). The suite delivers its own declarations for A, B, C and
Store, so a host gives it a fixture of its own, never the one
`RunSolutionPrincipalTarget` runs on. A owns the two collections; on A and B
the `user` role reads and shares documents and names no collection, so a person
through one holds a document by a grant and never by their role; C is the
sibling installation, and its `user` role holds no read on `Kind`.

The rule the cases hold a host to. The Work Context must hold the action on
the resource's kind at all (the ceiling: `PermissionDenied` naming kind and
action). Then every required subject must hold the resource: the owner and
every actor of the chain, or the owner alone for an installed-content read. A
subject holds it by the scopes it contributes selecting the resource or a
collection above it (`BASIS_ROLE_SCOPE`; an installation holds what its
principal owns), or by an unexpired grant to it, a team it belongs to now, or
its installation: on a collection above (`BASIS_ANCESTOR_GRANT`), on the
resource following its versions (`BASIS_RESOURCE_GRANT`), or on exactly the
version asked (`BASIS_VERSION_GRANT`). A resource the viewer does not hold is
a decision, `DECISION_DENIED`, whose reason names no resource.

| # | Case | What it proves |
| --- | --- | --- |
| H1 | a document shared with a person | allowed at every version with `BASIS_RESOURCE_GRANT`; its sibling in the same collection denied |
| H2 | a share pinned to one version | that version allowed with `BASIS_VERSION_GRANT` alone; another version, and a question naming no version, denied; the pinned grant is its own row |
| H3 | a share to a team | its members allowed; after `RemoveFromTeam` the leaver is denied on the next check and the other member is not: the capability they were issued before the change is still allowed, as a fresh one is |
| H4 | a grant expiring at T | allowed before with `valid_until_unix` at most T; denied once the clock passes T; an expiry in the past refused; an expired grant is nothing to revoke |
| H5 | a grant on a collection | covers a document under it with `BASIS_ANCESTOR_GRANT`; under another collection denied; only the collection's owner or administrator grants it |
| H6 | a grant on the document | still allowed after the document moves to another collection |
| H7 | revoking a grant that exists | answers the grant removed and a revision; the next check is denied |
| H8 | revoking a grant that never existed, another version's, or twice | `NotFound` "nothing was revoked" |
| H9 | a revoke by a person who neither owns nor administers | `PermissionDenied`, the same message whether the grant exists; a grantee whose share gives no `share` neither revokes nor grants on |
| H10 | a module acting for a person | denied while only the person is granted (the viewer's bases still say they hold it); allowed once the acting installation is granted too; the installation's grant is no other person's |
| H11 | a reader through an installed binding | allowed while the binding is live; refused once the solution is delivered without it. The owner-alone leg runs when the host declares `InstalledRead`, and is skipped by name otherwise |
| H12 | a share to an installation | its agent allowed with `BASIS_RESOURCE_GRANT`; a sibling installation's agent denied; an installation's agent reads its own collection by `BASIS_ROLE_SCOPE` |
| H13 | uninstall, then reinstall | the old capability decides nothing; nothing is granted to an uninstalled installation; the reinstalled one (same id and principal) is denied and the grant is gone from the ACL |
| H14 | sibling audiences and kinds | a capability addressed elsewhere is `Unauthenticated` by its audience; a grant on another kind with the same id decides nothing and is not listed |
| H15 | two organizations, and a leaver | a grant to another organization's person is refused naming the granter's organization only, as an absent person is; another organization's capability holds and lists nothing of this one's grants; a person who left is refused |
| H16 | the ceiling | a share without read on the kind is `PermissionDenied` naming kind and action, never the resource; nobody grants an action they do not hold, nor one no grant gives |
| H17 | a derived document | shared by itself, without its source; its source's share does not cover it |
| H18 | `CheckBatch` | the point checks' answers, in order; an unknown id is denied, not an error; none and more than 1000 placements refused |
| H19 | `ListViewerGrants` | the viewer's own grants in order across pages; a page token from before a revoke is `Aborted` `stale_revision`; a restart omits the revoked reference |
| H20 | `ListGrants` | the owner and the collection's administrator read the ACL; the grantee and a stranger are refused, the same whether grants exist |
| H21 | a revision precondition (`min_revision`, `item_min_revisions`, `FRESHNESS_HEAD`) | never ignored: a host that declares `AccessCase.MinRevision` answers each with a revision; one that does not refuses each `FailedPrecondition`, on `Check`, `CheckBatch` and `ListViewerGrants` |
| H22 | caller-supplied authority | only the kind's one serving module asks, on every method; a kind it does not serve, a malformed id, a duplicate or a ninth ancestor are refused; no decision request carries a field naming who is asking (descriptor assertion) |
| H23 | a share that gives `share` | its grantee shares on the actions it gives, on the reference it is on (a pinned share shares its version, never the document), ending no later than it does; `delete` is never granted by anyone; the grantee revokes the shares they made, is answered `NotFound` "nothing was revoked" for anyone else's as for an absent one, never lists the ACL, and shares nothing on once their share is revoked |
| H24 | a share made on, three deep | revoking the first share ends every share below it on the next check, in `ListViewerGrants` and in the ACL; what stopped standing is `NotFound` "nothing was revoked" and shares nothing on; restoring the revoked share revives none of them until each grantor makes theirs again; a grant narrowed below `share` still reads and gives nothing on; a grantee changes only the grants they made |
| H25 | a capability that came through a solution the host stops serving (2026-12-11) | B is delivered under the in-process enforcement profile and listed (`AccessCase.ListInProcess`). No longer listed, `Check`, `ListViewerGrants` and `Grant` on a capability that came through B are `PermissionDenied`, errors and not denied decisions; the same person through A is decided as before, and the refused `Grant` made nothing. Listed again, the capability obtained before decides, lists and grants |
| F1 | `Forget` of one reference | ends the grants on exactly it (a version's, or the ones following versions), answering how many and a revision; the next check is denied, the others stand, and the ACL is empty once both are forgotten |
| F2 | `Forget` with `every_version` | ends every grant on the resource and no other resource's; the viewer's grants no longer list it; naming a version with `every_version` is `InvalidArgument` |
| F3 | `Forget` twice, or of what was never granted | zero forgotten, no error |
| F4 | who forgets | only the kind's one serving module, for a kind it serves and a usable id; the Work Context names the organization and need hold nothing on the resource |

### Revisions: `RunAccessRevisions`

A host that serves revision minimums sets `AccessCase.MinRevision` and also
runs `RunAccessRevisions(t, conn, descriptors, AccessCase)` (which needs
`AccessCase.ListInProcess` too: it delivers B under the in-process profile
as `RunAccess` does) on a fixture of its
own. `AccessCase.Lag` freezes the host's access reader at its state now, as a
replica that stopped replaying, until the function it answers is called; a
host with one store leaves it nil and the cases that need a reader held behind
are skipped by name. The suite treats a revision as a module does: bytes it
stores and returns, compared only for equality.

| # | Case | What it proves |
| --- | --- | --- |
| R1 | grant, revoke, grant, forget | each answers a revision of the organization, none the same; a check at the forget's revision is denied |
| R2 | a check asked with a revision just returned | answered, and the revision it names is itself a minimum the host serves |
| R3 | revoke, then a check at the revoke's revision | denied |
| R4 | reader behind a revoke, no minimum asked | the host may still allow, and then does not name the revoke's revision |
| R5 | reader behind a revoke; the publisher asks `FRESHNESS_HEAD`; the revoked reader asks at that revision | denied, and denied at the head |
| R7 | reader behind; a member leaves the team; the same sequence | the leaver denied, the member who stayed allowed |
| R8 | `CheckBatch` with a minimum per placement | one state at or past the latest, every result naming the batch's revision, answering as point checks do; a minimum for some placements and not all is `InvalidArgument` |
| R9 | `ListViewerGrants` at a revoke's revision, reader behind | the revoked reference is absent |
| R10 | another organization's revision | `InvalidArgument` `revision_foreign`, the same whether that organization exists |
| R11 | bytes the host never issued | `FailedPrecondition` `revision_unknown` |
| R13 | a grant with an expiry, asked at an old revision after the clock passes it | denied: expiry is by the clock |
| R15 | a grant read back at its own revision, reader behind | allowed |
| R16 | a share made on, reader behind, the share it rested on revoked | denied at the revoke's revision and at the publisher's |

R6 (the store holding the newest state does not answer: `Unavailable`
`stale_revision`), R12 (a sequence past the newest state) and R14 (interleaved
revokes, head checks and readers) need a hook the suite does not have; the
shared core proves them over its own stores
(`libraries/authority-core/go/access/revision_test.go`), R14 under the race
detector.

## Reason texts a host is held to

The contract specifies a refusal by its status code. What a host writes
beside the code is its own wording, and the suite holds no host to it: a
case requires the code, and that the call failed (an ask is refused, never
trimmed and served). Where this document says a call is refused with a
quoted word ("revoked", "holds no role", "widens") it names the refusal the
case expects, for the reader; the text is not matched.

Until 2026-12-10 the suite matched some sixty such texts, the widening
ask's among them: `authority.proto` says a widening ask is
`PermissionDenied` and nothing of its wording, the shared core itself words
it three ways, and a host with its own decision text failed cases for its
prose while one built on the core passed by construction.

The reason texts a host **is** held to are the ones the contract states,
and no other (`reasons.go`; `TestEveryReasonAHostIsHeldToIsStatedByTheContract`
holds that list to the documents below, and this table to the list):

| Reason text | Code | Where the contract states it | Held by |
| --- | --- | --- | --- |
| `suspended: ` (the reason contains it, followed by the subject and the suspension, never why it was placed) | `PermissionDenied` | `authority.proto`, `Suspend` | the kill-switch cases; the production profile's suspension case |
| `nothing was resumed` | `NotFound` | `authority.proto`, `Resume` | stated, and required by no case yet |
| `nothing was revoked` | `NotFound` | `access.proto`, `Revoke` | H8 and the access cases that revoke what is not there |
| `revision_foreign` | `InvalidArgument` | `access.proto`, `AccessRevision` | R10 |
| `revision_unknown` | `FailedPrecondition` | `access.proto`, `AccessRevision` | R11 |
| `stale_revision` | `Aborted` (a grant moved past the token), `Unavailable` (a state the host cannot reach) | `access.proto`, `Grant` and `AccessRevision` | the access case that checks a stale revision |
| `INSTALLATION_APPROVAL_` and the name that follows it (`REQUIRED`, `GENERATION_CHANGED`, `REVISION_CHANGED`, `DIGEST_CHANGED`, `REACH_CHANGED`) | `FailedPrecondition` | `installation.proto`, `ConsentApproval`, which names `REACH_CHANGED`; the four others are named here and by "Reviewed installation consent" below, and by no proto comment yet (adding them to the proto is a change of the contract's text, regenerated into every binding, and is not in this change). The core also answers `INSTALLATION_APPROVAL_OPERATION_CONFLICT` (an `operation_id` reused with other inputs); no case requires it and a host is not held to it | the reviewed-consent cases |

Three things the suite does with a refusal's text that are not a wording it
requires: two refusals that must not tell a caller whether something exists
are compared with each other (the access cases' non-disclosure); a refusal
must not contain a name it would disclose, or the reason a suspension was
placed for; and the suite's own enforcer and client libraries
(`libraries/authority-client/go`, not the host) are held to what they say.

Where a case has to tell refusals apart, it compares two of them and
requires no wording of either (`sameRefusal`): a caller who must not learn
whether an installation exists is refused the same on one of another
organisation's and on one nobody has, once the id they named is taken out;
a member who administers nothing is refused the same on their
organisation's installation, on another's and on none. Where a row makes one
thing wrong, a control beside it asks the same with nothing wrong and is
served, so the refusal is for that thing: a transfer to a principal the
capability is not through (on resources nobody transferred yet, by a person
who holds write on both principals' data), and an installation's capability
asked for by another solution's workload (two solutions that declare the
same binding). With the core's check for each removed, the case fails.

One row is not isolated: a hop naming a binding that is addressed to
another audience (`binding_refusals.go`) is refused, but at that audience
the viewer holds nothing through the binding either, so a host that never
compares the two audiences refuses it too. Holding the comparison alone
needs a second audience where the viewer holds the same kind, which the
fixture does not have.

Otherwise a case cannot, today, tell two refusals of one code apart: a
capability refused as revoked and one refused for holding no role are both
`PermissionDenied`. If cases come to need that, the fix is a structured
reason on the wire (a status detail or an enum), proposed in the handbook as
any contract change is; it is not in this change.

## Fixture rule: a person reaches a module through a role on an installation

Organisation roles decide administration only. A person's own session holds
what their role on the audience's installation holds: at a solution or a module
page declaring roles, that role; at a module that declares no roles, nothing,
refused by name. So a host's fixture puts each case that starts from a person's
own session (Audience/ReadKind, Chain, ChildScopes, Lookup, Delegation,
ParentLimits, Resources and the Matrix's allow rows) on a module page declaring
roles, with the person seated on a role there, and where the chain goes on
through a binding the page's role names the kind it reaches. The cases that
reach an installation's data (SolutionRoles, InstallationChain,
InstallationResources) stay on modules that check owners. A Matrix deny row at
a module that declares no roles, and for an organisation administrator at a
page they hold no role on, states the rule for the host. ParentLimits refuses a
fixture whose dropped kind the person does not hold at the root, since its
refusal would then prove nothing.

`Fixture.OrganisationRoles` is required: an administrator of the organisation
holding no role on any installation, the role-gated audiences they are refused
at, and at least one composed module declaring no roles, where nobody's own
session holds anything. A host that lets an organisation role reach a module
fails there.

## Target: solution principal (not yet part of `Run`)

`RunSolutionPrincipalTarget` specifies solution identity before any host
implements it. The model, in full, is the doc comment on
`SolutionPrincipalCase`. In short:

- an installed solution is a principal U of its organization: a stable UUID,
  reused by a reinstall, disabled by an uninstall, distinct per organization;
- the installation acting for itself is U, with the install request's role;
- the solution's roles are levels on U's data, and role names carry no rank;
  they are granted, revoked (both idempotent) and listed by an administrator
  of the installation's organization or a holder of that installation's
  admin role (`GrantRole`, `RevokeRole`, `ListRoleGrants`); a request
  naming another organization's installation is refused;
- a member of two teams granted different roles on one installation holds
  both roles and the union of their scopes at every audience; a session cast
  onto one team holds that team's alone; revoking one team's role leaves the
  other's and ends the capabilities issued while both stood (`SecondTeam` and
  `TwoTeamMember`, required);
- the role union, `role_union.go`, each case asserted through a capability
  the member was issued, at the store (`Check` answers exactly the actions
  still held) and at the hop in front of it (`Check` naming the store's Read
  and Write methods); a capability issued before the change is refused
  "revoked" in both places and when the store hops on it, never only when the
  member asks again:
  - "two teams' roles on one installation, either revoked": whichever team's
    role is revoked, the member holds exactly the other's;
  - "a role held directly and through a team survives losing either": the
    direct grant revoked while the team's stands, then the member removed
    from the team (`RemoveFromTeam`) while the direct grant stands; the role
    ends only with its last source;
  - "deleting a team ends, by the next check, what its role gave its
    members" (`DeleteTeam`, required: the host's own path): the member's
    capabilities and the session cast onto the team are refused, the team is
    cast onto and granted no more, and its grant stays revocable.
  The suite removes `TwoTeamMember` from `Team` and deletes `SecondTeam`;
- already pinned, not repeated there: a session cast onto one team holds only
  that team's (the two-team case above and `team_cast.go`), a direct grant
  survives the team's revoke and a member removed from a team loses what only
  the team gave (case 16, `team_removal.go`);
- a new grant leaves existing capabilities valid; a revoke, leaving a team or
  the organization, an uninstall or a withdrawn `owner_aware` invalidates them
  permanently; an uninstall clears the installation's role grants, and an
  install never does;
- a capability through the solution, a person's or U's own, is confined to U's
  data by owner-selected scopes (`WorkScopeV1.resource_owner_id`, field 4),
  issued only to audiences declaring owner-aware checking, solutions included;
- Check with a method admits an owner-selected scope by kind and action, and
  the module enforces owner == the resource's owner (`AllowsOwned`,
  `allows_owned`, `allowsOwned`);
- an existing resource owned by the organization or a person of it joins U
  only by `AuthorizeTransfer`, with the person's own admin on that resource
  and write on U's data through their current roles, read live.

The contract has no `GrantToTeam`, `team_ids` or `agent_principal_id`, and the
installing person holds no role unless granted one.

The suite first names what the published contract lacks and still carries,
then runs these cases, each making its own grants:

1. install creates the solution principal and its roles; a reinstall keeps its UUID; another organization's is another principal
2. the install request's role is the agent's, and no person's; the agent is confined to the principal's data (eight widening asks refused)
3. without a role on the solution a person is refused, naming the reason
4. a `user` reads exactly what the principal owns, and nothing a person, an installation or another principal owns
5. a route requiring the kind admits an owner-selected scope; the module enforces the owner
6. a capability through the solution is confined to the principal's data; the person's own grants never flow in (the store's kind and the solution's own kind)
7. every audience receiving owner-selected scopes declares owner-aware checking, solutions included (a person's root, a solution's child, the agent, and a module's hop)
8. withdrawing owner-aware checking refuses the owner-selected capabilities issued before, and re-declaring it revives none
9. a resource created through the solution is owned by its principal, the person its author
10. a role writes when its scopes hold write: `admin` writes, and a `user` who only reads cannot
11. an administrator of the organization or the installation's admin grants, revokes and lists; anyone else (a `user` of the installation, another organization's administrator, another installation's admin, a request naming another organization's installation), and every malformed grant, is refused by name; grants are idempotent
12. another installation's and another organization's members never reach the principal's data
13. a child never widens the owner, the actions or the ids it narrowed to
14. an existing resource joins the principal only by a transfer from the organization or its person, administered on that resource through the person's own grants, by a holder of write on the principal's data (fourteen named refusals)
15. revoking a person's role stops their access at once, theirs alone; their old capabilities stay dead after a re-grant
16. a team's role is its members' access; revoking it or leaving the team stops them at once; a direct grant survives the team's revoke. Its last step, `team_removal.go`, is the host removing a member from the team (the session interface's `RemoveFixtureTeamMember` called by the administrator where the host serves it, which the local authority does; the host's own `RemoveFromTeam` otherwise): the authority reads a person's teams from the host and ends nothing already issued unless the host tells it the person changed, so a host passes only if, by the next call, `Check` refuses with "revoked" what the member was issued through the team's role (their call through A, and the store's own hop on it, sealed to the store's installation), `ListResources` refuses it too, a fresh ask at A "holds no role", the session they had cast onto the team issues nothing and what it was issued is refused, a new cast is refused "could not grant", `ListCastableTeams` offers them the team no more, the capability they held through the role granted to them directly on B is refused with the rest and that role is issued again, freshly, and another member of the team is untouched (the capability they were issued **before** the change still checks and is hopped on after it, and after the leaver is put back: a membership change ends the capabilities of the person it changed and nobody else's, so a host that ends every capability of the organisation on it fails here); where the host serves the membership calls, the member themself, another member, a member who administers nothing, another organisation's administrator and a call with no bearer are each refused and change nothing, and a person put back (`AddFixtureTeamMember`) is issued through the team's role again while nothing issued before they left is revived
17. a person leaving the organization loses the solution's data at once
18. uninstalling disables the principal at once and its data stays owned; old capabilities (a person's, the agent's, a parent's children) stay dead after reinstall and re-grant

### Team membership: the cases registered by name (2026-12-09)

Four cases of `RunSolutionPrincipalTarget` (`team_membership.go`), run after
case 16, are registered by name in `profile_cases.go` (`principalCases`,
profile `installations`): unregistered, one fails by name; claimed and never
run, it fails the claim. Each asserts through `Issue` and `Check` on
capabilities the people were issued, and reads no revision, epoch or store of
the host, so a host that keeps membership in a database or an identity
provider is held to what one that keeps it in memory is. They take
`TeamLeaver` out of `Team` and put them back: over
`RemoveFixtureTeamMember` / `AddFixtureTeamMember` where the host serves them,
and by the fixture's `RemoveFromTeam` and **`AddToTeam`** otherwise (a host
that names `RemoveFromTeam` and no `AddToTeam` fails the three cases that put
a member back, each naming the missing fixture).

| Case | What a host must do to pass |
| --- | --- |
| a member put back in a team is issued afresh, and nothing issued before they left is revived | Putting a member back makes them a member from the next `Issue`, and revives nothing: their call through the team's role, the store's hop on it and the call made as the team (a cast) stay refused at `Check`, at the store's methods and at a hop, before and after the fresh issuance; leaving again ends the fresh capability too. Needs `AddToTeam` (or the wire call) |
| a membership change racing issuance leaves no capability standing | Eight callers are issued capabilities through the team's role while the member is removed, six rounds. The removal starts only once every caller has been issued one, and the callers keep asking until after it has returned. Then every capability any of them was issued is refused `PermissionDenied` at `Check`, no hop is issued on any, and a fresh ask is refused `PermissionDenied` (they hold no role). A host must make the read of membership and the read of what a capability is sealed to one consistent step (or move what it is sealed to after the membership write commits), so an issuance that read the old membership never signs a capability that outlives the removal. An issuance that fails during the race must fail `PermissionDenied`, `Aborted` or `Unavailable`; `ResourceExhausted` is waited out; any other code fails the case, named. Needs `AddToTeam`. **Probabilistic unless the host names the optional `WidenMembershipChange`** (below) |
| a role held through a team is the team's role and no more, for its members and nobody else | A member holds exactly the team's role on the installation it was granted on (`ListHeld`, `Check` at the store and its methods); an ask beyond it is refused `PermissionDenied`, never trimmed and served, at the solution's hop and the store's (the code is what the contract specifies for a widening ask; what the host says beside it is its own wording); the member grants, revokes and lists no role (`PermissionDenied`) and the grants are unchanged; they hold no role on another installation; a person outside the team holds nothing through it and is not offered it to act as. No membership change |
| a team reaches nobody outside its organisation, and a membership change in one organisation ends nothing in another | Another organisation's administrator granting this organisation's team a role on their own installation is refused `PermissionDenied` and lists no such grant, cannot be cast onto the team and is not offered it; a capability of the other organisation, issued first, still checks and is hopped on after a member is put in the team here, removed from it, and after the team's role is revoked and granted again. Needs `AddToTeam` |

**The race case and `WidenMembershipChange`.** The fault the race case hunts
(what a capability is sealed to is moved before the membership is written,
or the two are read apart) shows only when an issuance lands between two
writes of the removal. On a fast host that window is microseconds wide:
measured on the local authority with the two steps deliberately swapped, the
case without the hook passed every time. `SolutionPrincipalCase.WidenMembershipChange`
is an optional fixture hook: `func(pause func()) (restore func())`, by which
a host makes each removal wait in `pause` between its steps. The case then
holds every other round's removal there while the callers keep asking, and
the same swapped host fails every run. A host that cannot offer the hook
still runs the case, as a probabilistic check; INV-101 is `partly` for that
reason. The local authority names it (`State.WidenMembershipChange`) and
runs the whole suite on both membership paths: the session interface's
calls, and its own `RemoveFromTeam` / `AddToTeam`
(`TestTheLocalAuthorityMeetsTheSolutionPrincipalTargetByItsOwnMembershipPath`).
Its removal has since become one transaction of its store (the membership
and the person's epoch commit together, or neither does), so there is no
order left to swap: the steps it holds apart for the case are that commit
and its own copy of the person, which a sign-in reads. It runs the suite on
its durable store too, where each change is journaled before it stands
(`TestTheDurableLocalAuthorityMeetsTheSolutionPrincipalTarget`: on a journal
in memory with every run, and on its Postgres store where the run has one,
which is the host that claims the production profile).

What the suite already held and these do not repeat: removal takes effect on
the next `Check` (case 16, `team_removal.go`); a role held through a team
ends with membership and with the team's grant (case 16, `role_union.go`);
a cast holds its team's role alone (`team_cast.go`).

**Contract change (2026-12-09): a team membership change revokes per
person.** New with this change, and stated here in its own right, since
nothing before it said so: *a change to one person's team membership ends
the capabilities of that person, and of nobody else. It does not move the
organisation's revision.* Until now the contract said what a membership
change must end and was silent on what it must leave; the proto even called
`authorization_revision` a "membership/policy revision", which read as
leave to move it. Both proto comments are corrected with this change
(`WorkContextV1.authorization_revision`, and `AccessRevision`, which is a
different revision and does move on a membership).

- *Why.* Revocation is targeted everywhere else: `RevokeRole` moves its
  subject's epoch and the suite already fails a host where it ends another
  person's capability (case 15, "theirs alone"); revoking one delegation
  ends that delegation's capabilities and no other (INV-21). A team edit
  that ends every capability of the organisation lets any administrator of
  any team interrupt every in-flight capability and agent run in it, by
  adding or removing one member.
- *What kind of rule it is.* Over-revocation fails closed: nobody holds
  authority they should not. This is an availability rule, not a
  confidentiality one, and a host that breaks it is disruptive, not unsafe.
- *How it is held.* Case 16 and H3 check a capability another member was
  issued **before** the change, and it must still check and be hopped on
  (INV-100). A host that moves the organisation's revision on a membership
  change fails both until it revokes per person (the core's `PersonChanged`
  moves the changed person's epoch, which is what the local authority calls).

The modules' side is no longer a target: the readers now honour owners and
their tests run by default. `libraries/hop/go` `owner_test.go` (the stamp never
flattens an owner-selected scope), `libraries/authority-client/go/workcontext`
`owner_test.go` (`AllowsOwned`, `Scopes()` keeps owners, a signed chain dropping
or changing the owner is refused), `libraries/authority-client/python/tests/test_owner.py`
and `libraries/authority-client/typescript/tests/owner.test.mjs` (the same in
Python and TypeScript, through the real decode path).

### Run cases the target supersedes, and how one host passes both

Each asserts the earlier model while the published contract is the earlier
one, and the target's model once it carries `Installation.principal_id`
(`client.solutionPrincipal`):

| Run case | Under the target |
| --- | --- |
| `conformance.go` an installation acts for itself | its owner is `principal_id` (`installationPrincipal`) |
| `conformance.go` the permission matrix | a row at a solution audience asks within the owner the person holds there |
| `conformance.go` a callee refuses what does not verify (staleness) | the viewer's direct roles are revoked and restored exactly (`RevokeRole`), not a team exposure; the fixture viewer holds them only directly |
| `conformance.go` `applyManifest` | a solution delivery declares `owner_aware` |
| `solution_roles.go` [0] own audience, [1] consumed child, [2] binding root, [4] binding ceiling | owner-selected asks and scopes; the delivery declares `owner_aware` |
| `solution_roles.go` [3] no solution role | refused "holds no role" |
| `installation_chain.go` | the agent root's owner is U; every hop is owner-selected |
| `solution_tools.go` | the asks at the solution audience are owner-selected |
| `installation_lifecycle.go` exposure | a team's `GrantRole`, read back through `ListRoleGrants` |

A host fixture under the target grants roles with `GrantRole` (the
installing person holds no role unless granted, so a Matrix row such as the
admin publishing at a solution needs an explicit admin grant), and
declares `owner_aware` on the modules solutions consume.

The local authority runs `Run` and `RunSolutionPrincipalTarget` with every
`go test ./plugins/registry_test` from `modules/authority/services/local/code`;
`Run`'s cases assert the same model the target does.

## Reviewed installation consent

`InstallationService/Review` returns the host's immutable target identity,
current generation, installation revision and authority-offer digest, for a
solution. A module, roles or not, is installed by composition and refused
`NotFound` here, by `Install` and by `OfferService`. The caller
reviews that offer, supplies a fresh UUID `operation_id`, and sends the unchanged
approval with `Install`. Review does not grant authority. An unchanged successful
retry returns the installation without repeating its install step; changed
inputs, a newer delivery, a changed revision or revocation refuse with a named
`INSTALLATION_APPROVAL_*` reason. A refusal requires a fresh review, not a retry
that silently substitutes current state.

The consent records the generation and offer digest approved
(`Installation.approved_generation`). A redelivery whose reviewed surface asks
nothing the approved one did not re-converges an active installation without a
click; one that asks more leaves it on its consent with
`Installation.upgrade_available` true, its holders holding what the approved
offer granted (a host keeps the approved declaration per target and
generation, `Tx.ApprovedModule`), until a fresh Review and Install on the same
installation approve the new offer in place: the install step runs again
(idempotent; the host converges the closure there), the grants are kept but
those of a role the approved offer no longer declares. A fresh approval of the
offer already approved is refused as already installed.

The lifecycle case reads Review through the published contract, checks missing
and mismatched approvals, preserves approval across acknowledgement, and checks
replay after revocation. The local core additionally rechecks the offer and
administrator in the transaction that acknowledges the install step. Its digest
covers the stored authority declarations, including roles, ceilings and bindings;
it is opaque to callers. Host-owned fixture setup stays on `InstallAsHost`.

`InstallationService.Current` is also required: an authenticated module reads its
own current installation without an administrator session. The suite checks
the returned association, namespace, invalid parent and foreign/missing workload
credentials. This is metadata only; the installation inventory remains admin-only.

`InstallationService.ListHeld` is required by the solution-principal target: a
member lists exactly the installations of A and B they hold a role on, directly
or through the team, with those roles; holding nothing, an administrator
included, is an empty list; a revoke or leaving the team drops one at once;
another organization's installation never appears, and a caller of another
organization is refused naming it (`held_installations.go`). A contract without
`ListHeld` fails that case alone.

## Profiles: what a host claims

Every case belongs to a profile (`profiles.go`, the registry): `core` (the
authority and session interfaces), `installations` (installations and
composition, role views and casts, artifacts), `access`, and `production`
(`RunProduction`, [below](#the-production-profile-runproduction)). A host declares what it claims
once per test binary:

```go
func TestMain(m *testing.M) {
	os.Exit(conformance.Main(m, conformance.Core, conformance.Installations))
}
```

`Run` and `RunParallel` then run the claimed profiles' cases alone and report
each profile left out as one skipped subtest. An entry point of an unclaimed
profile fails where it is called. After a whole run `Main` fails the binary
when a required entry point of a claimed profile never ran, or a case of
`Run` in a claimed profile never ran. A binary that declares nothing claims
everything it runs, as before.

What the claim tracks, and what it does not:

- **Tracked by name:** every case of `Run` / `RunParallel`, and the four
  team-membership cases of `RunSolutionPrincipalTarget` (`principalCases`).
  A required fixture a host omits fails its case, as before.
- **Tracked as a whole:** `RunSolutionPrincipalTarget`, `RunArtifacts` and
  `RunAccess`. `Main` knows each was called, not which of its other subtests ran;
  their own fixture checks fail a missing fixture.
- **Not required:** `RunAccessRevisions`.
- **Still skipped inside a claimed profile**, each naming why, where the
  host declares it does not have the thing probed:
  `ReviewOfferNotServed` (the reviewed-offer comparison of the declaration
  case, `solution_declaration.go`); a nil `AccessCase.InstalledRead` (the
  owner-alone subtest of H11) and a host that gives a reinstall a new
  installation id (the last step of H13), both in `access_cases.go`; a nil
  `AccessCase.Lag` (the cases of `RunAccessRevisions` that hold the reader
  behind); and two subtests of `module_page_roles.go` that skip when the step
  before them, which has already failed the case, issued nothing.
- **A claim of `core` alone has no role-revoked-at-the-next-check step.** The
  last step of "a callee refuses what does not verify, by name" revokes a role
  through the installation interface and runs only when `installations` is
  claimed. At `core`, revocation at the next check is held by the delegation
  case alone ("a delegation issues as its grantor through its module, until
  revoked").

**A narrowed run does not check the claim.** Under `-run`, `-skip` or `-list`
`Main` cannot tell a case that was filtered from one that is missing, so it
checks nothing and prints `conformance: claim NOT checked: narrowed run (…)`.
`go test` shows a passing package's output only with `-v`, so the line alone
is not enough: set `CONFORMANCE_REQUIRE_CLAIM=1` and a run that did not check
its claim fails. This repository's CI and `make unit` set it. A job that
shards a claiming package with `-run` therefore fails until it runs that
package whole.

| Entry point | Profile |
| --- | --- |
| `Run`, `RunParallel` | `core`, `installations`, `audit` and `notifications`, case by case (`profile_cases.go`) |
| `RunHostServices` | `audit` and `notifications`, run by a host that qualifies them apart from `Run` |
| `RunSolutionPrincipalTarget`, `RunArtifacts` | `installations` |
| `RunAccess` | `access` |
| `RunAccessRevisions` | `access`, for a host that serves revision minimums; never required by the claim |

A new case of `Run` is registered in `profile_cases.go` in the change that
adds it: unregistered, it fails by name on every host, and this package's
`TestEveryCaseOfTheHostSuiteIsInOneProfile` fails before that. A case of
`RunSolutionPrincipalTarget` added through `sp.run` is registered in
`principalCases` the same way
(`TestEveryNamedCaseOfTheSolutionPrincipalSuiteIsInOneProfile`). A new profile
or entry point is one entry in `profiles.go`.

The composition case "a delivery that is unsigned, or changed after it was
signed, is refused and composes nothing" delivers under the workload
`conformance-unsigned` (`DeliveryCredential("conformance-unsigned")`): a
manifest with no envelope, and one under the envelope of another document,
are each refused with a reason, and nobody is issued anything at the module.

Two cases hold a host to the contract's rule on impersonation (no host may
open a session as another person; see the repository README): the core case
"no call of the session interface opens a session as another person", and in
`RunSolutionPrincipalTarget` "a role view and a cast stay the session of the
person who opened them".

## Kill switches and one delegation's revocation (2026-12-08)

Four cases drive `Suspend`, `Resume` and `ListSuspensions`
(`suspension.go`): a suspended person, installation and agent are refused at
`Issue` and at `Check` with `PermissionDenied` and a reason starting
`suspended: `, lifting restores what was held, and the history keeps every
suspension; an organisation is the host operator's alone; everyone but an
organisation's administrator is denied. They use the fixture's people and
installed solution, and one new required fixture field: `Suspension`, how
this host's operator suspends and resumes, which no caller of the interface
may do. A host whose published descriptors lack the three calls fails each
case at its first call; one that omits `Suspension` fails the operator case
as a fixture failure. None is skipped.

One case holds the finer revocation (`delegation_revocation.go`), stated with
`ChildScopes`' two-hop chain: after one of two delegations is revoked, its
capability and that capability's child are refused on the next check, while
the other delegation's capability and child, the grantor's own session and
their own hop still check, and the other delegation still issues.


## Unattended work, and the two optional interfaces

`Fixture.Synthetic` (profile `core`: a synthetic test identity is minted only
by an allowlisted workload, in its one organisation, never for a real member,
never signed in; Issue and Check answer `synthetic` for it and for a hop made
on it; removed, it is refused everywhere and its grants do not come back) and
`Fixture.AgentBounds` (profile `installations`: an agent capped by what its
tools declare, at Issue, at a hop and at Check; observe mode in the local
profile alone) are required of a host that claims their profile: omitting
either fails, as does a contract without `IssueRequest.synthetic`,
`CheckResponse.synthetic` or `InstallationRef.tools`. Both read the host's
journal of decisions through a `Recorded` hook, mapped onto
`RecordedDecision`. The synthetic case signs a real member in first
(`MemberToken`): on a host whose sign-in does not work that way it fails as
"not exercised" instead of passing because everybody is refused.

One case holds the kill switches to both (profile `installations`,
`unattended_suspension.go`): with the mint and a hop on it, and the bounded
agent's capability and a hop made for it, held open, the operator
(`Fixture.Suspension`) suspends the organisation, the synthetic identity as
a person, the module whose workload mints and that module's installation
(`SyntheticCase.MinterModule` and `MinterInstallation`, two new required
fields) and the bounded agent. Each line a suspension names is
refused at Issue, at the Check of what it held and of its hop, and at a new
hop, with a suspension's own reason; lifting restores it. A host mints only
for a delivered module installed at the identity's organisation, so a fixture
whose minter is not one fails the mint. It runs before the
other two, which end with the identity withdrawn and the declaration
narrowed.

`audit` and `notifications` are profiles of one case each, resting on `core`:
the optional host interfaces (`codefly.dev/audit`,
`codefly.dev/notification`), which are not authority. A host that does not
claim one is not run its case. A host that declares no claim and states no
`Fixture.Audit` or `Fixture.Notifications` is not failed either, and must not
serve the interface (absent, `Unimplemented` or `Unauthenticated`). A host
that claims one passes every case of it. `RunHostServices` runs the two alone.

## The production profile (`RunProduction`)

`RunProduction(t, ProductionCase)` holds a host to the production host
profile ([docs/production-profile.md](../../../docs/production-profile.md)).
It is the one entry point of the `production` profile (`SuiteProduction` in
`profiles.go`): a host that claims
`production` must run it, and a host that does not is refused where it calls
it. It shares no fixture with `Run`, so a host runs it on a host of its own.

What it proves happens behind the interfaces: a key service rotates, a
process restarts or a second one is started, an identity provider changes a
group. Each is a
hook the host's harness implements against the real thing; the suite makes
the change through the hook and holds the host to the result over the wire.
A hook left nil fails its case by name. The suite delivers one module page
of its own (`conformance-production`, kind `conformance.production`) and two
more for what it removes before a restart (`conformance-production-revoked`,
`conformance-production-uninstalled`), so the harness declares those three
delivery workloads, the three modules it delivers and withdraws around a
restart (`conformance-production-withdrawn`, `-narrowed`, which runs a
second service `probe`, and `-late`), and nothing else. A case that skips
itself fails `RunProduction` by name: a passing run does not print which
cases ran.

| Case | Hooks | What the wire must show |
| --- | --- | --- |
| A key rotation overlaps | `Keys.PublishNext`, `Promote`, `Withdraw` | The key that signs is always one `Keys` already published; `Promote` with nothing published fails and changes nothing; a key published as next signs nothing; after the promotion the new key signs and was in the `Keys` answer read before it did; the previous key stays published and what it signed passes `Check`; withdrawn, it is published no more and what it signed is refused `Unauthenticated` naming the verification key, while the current key's is untouched. |
| A restart keeps installations and spent nonces | `Restart.Restart`, `Restart.SingleUse`; `Connect` is asked again | Before: the organization's installations are listed, a capability is held, and a single-use capability (minted by the host's own signer: the interfaces issue none) passes `Check` once and is refused `Unauthenticated` `already consumed` the second time. After, with nothing redelivered or granted again: every installation is listed by the same id, state and principal; the role granted before still issues; the capability issued before still passes `Check`; the spent capability is still refused. |
| A restart brings back nothing that was removed | `Restart.Uninstall`, `Restart.SeededToken`, `SeededTarget`, `SeededRole` (a role the host's own seed grants) | Revoked before the restart: the viewer's role on a page of the suite's, and the role the host's seed gave. Uninstalled before it: another page. After it, with the host's seed applied as at every start: both people are refused `PermissionDenied`, the uninstalled installation is listed as it was and issues nothing, and the role nobody revoked still issues. |
| A restart keeps what was delivered and withdrawn | `Restart.WorkloadCredential` (the credential of one service of a delivered module); `Host.SignManifest`, `Host.DeliveryCredential` | Three modules of the suite's. One is withdrawn before the restart: a later generation is refused before it and after it, and its installation is not active. One drops a service at its second generation: that service's credential is refused `PermissionDenied` before and after, the service it kept is not, and its first generation delivered again is refused both times. One is withdrawn by the first delivery after the restart, which is admitted, and a later generation is then refused. |
| A session ended before a restart stays ended | `Restart.Restart` | A capability issued to a session passes `Check`; the session ends (`End`) and it is refused `Unauthenticated`; after the restart it is still refused `Unauthenticated`, and a capability of a session nobody ended still passes. |
| A suspension stands across a restart, and a lifted one stays lifted | `Restart.Restart`, `Groups.OtherMemberToken` (a second person) | The viewer is suspended, and what they held is refused by a suspension's own reason; the second person is suspended and resumed. After the restart: the viewer's capability is still refused as suspended and they sign in nowhere; the second person signs in; the standing suspension is lifted and its subject is issued again. |
| A delegation revoked before a restart stays revoked | `Restart.Restart` | Of two delegations the viewer made to the suite's page, one is revoked. After the restart its grantor reads it as not standing and the other as standing. |
| A second process is refused while the first serves, or is a replica that decides from what the first wrote | exactly one of `Restart.SecondProcess` and `Restart.Replica` (both, or neither, fails by name); with `Replica`, also `Restart.ReplicaKeysWithin` (more than zero, at most 60 s), `Restart.StopFirst`, `Restart.Uninstall`, `Restart.SingleUse` and `Keys` | **A host one process serves** (`SecondProcess`): the hook starts a second process over the same durable state and answers why it did not start; a nil answer fails. The first still issues and checks. **A host served by replicas** (`Replica`, a contract change for the profile, 2026-12-10): the hook starts a second process over the same durable state and answers a connection to it. Each admits what the other issued. On its next call each answers from what was changed through the other: a role revoked is refused `PermissionDenied` at `Check` and `Issue`, in both directions; a person suspended through the first is refused at the second by a suspension's own reason and signs in at neither, and lifted through the second is served by the first; a delegation revoked through either stands at neither; a single-use capability spent at either is refused `Unauthenticated` at the other; an installation uninstalled through the first issues nothing at the second; a page delivered through the first after the second started is served by the second as by the first, and withdrawn through the first is refused by the second; a session ended through either ends what it was issued at the other, `Unauthenticated`. The two list the organisation's installations alike, each at the same revision, and no revision goes backwards. Each change is asked under a session opened before it as well as a fresh one, and of both processes. A session opened at either process serves at the other, and ended at either is refused at the other. The keys: one published as next, promoted, and the previous one withdrawn through the key service are the second process's within `ReplicaKeysWithin`, the bound the host declares (at most 60 s, whatever the host), and no later; a withdrawn key is refused by both. Before either delegation is revoked both processes read both as standing, and before the first revokes the role the second admits the capability held on it, so a process that answers from its own first answer to a question has one to go on giving. Last, the host stops the first process (`StopFirst`) and the second goes on deciding from the store: a second connection to one process is no replica. The stop is read off the first connection, the one `Connect` answered: a call on it (`AuthorityService.Keys`) must answer `Unavailable`, which is what gRPC answers on a connection whose server is gone, within `ReplicaStopWithin` (5 s, a wait of the suite and not a bound the host declares; the connection is asked every 50 ms, so a process that takes a moment to exit passes). **What `StopFirst` must do, then:** stop the first process serving and have it give up the store: its listener gone, so the connection the suite holds answers `Unavailable`, and whatever it holds of the durable state released (leases, pools, a writer's hold), so the store is the second's and a later process's to use. An operating-system kill is one way and is not required: a fixture whose first start runs inside the test process meets it by closing that start's listener and its hold on the store, and the suite cannot and need not tell the two apart. What is not a stop is a first that goes on serving anything. `StopFirst` must also leave the fixture's connection to it open (a connection the fixture closed answers `Canceled`, which shows nothing of the process, and fails), and not repoint that connection at the second process (behind one load-balanced address the first connection would go on answering, and fails: give `Connect` and `Replica` each a connection to its own process). With the first gone the second still serves what stands and refuses what was revoked, and then takes one change itself: the viewer's role on a page is granted through the second, what the second issues on it is admitted, the role is revoked through the second, and on its next call the second refuses that capability and a new issue, `PermissionDenied`, under a fresh session and one opened before the revoke. So the second process must take writes (`GrantRole`, `RevokeRole`, `SignIn`, `Delegate`, `RevokeDelegation`) with the first stopped. A `SignIn` on the first connection must answer `Unavailable` as `Keys` does: a process that is gone answers no call. **`Replica` is asked a second time, after `StopFirst` (2026-12-11):** it starts one more process over the same durable state and answers a connection to it, never the second's again. With the first stopped the suite makes two delegations through the second and revokes one, grants the role once more and has the second issue on it; the later process must read the one delegation as standing and the other as revoked, admit that capability, issue on the role itself (which the second admits), and refuse the capability whose role was revoked. A second process that served from a copy of the store after the stop, writing the store nothing, passed everything asked of it alone; the later process was not there and reads the store or nothing. A host with real processes starts a third one in that hook, and a fixture that starts its processes inside the test process starts one more there, over the same store and key service, with a listener and a connection of its own; nothing else is asked of it, and it may be stopped when the case ends. Before the stop, and for the delegation after it, a delegation and the listing are read twice under one session by one request, around the revocation or the uninstall, at each process: a process that keeps its answers by session and request answered every fresh session rightly. **What the case cannot tell from a real replica, against a fixture that sets out to pass:** one process behind two listeners whose `StopFirst` closes one listener; a fixture that answers `Unavailable` for every call on the first connection without stopping anything (one that fails `Keys` alone is caught); a second process that relays every call to the first until the stop and decides for itself only after; and a listing kept by session and request from the stop on, since nothing the suite may call with the first gone changes a listing. The later process catches none of the first three: each has a real store behind it. "A second connection to one process is no replica" is held against an honest fixture: `Connect` and `Replica` answer connections to separate processes, and `StopFirst` stops the first. `RunSecondProcessCase` runs this case alone, for a host's own tests of its fixture; it is no claim of the profile. |
| A person removed from a group loses the team's roles | `Groups.RemoveFromGroup`, `AddToGroup`, and two members of `Group`, which feeds `Team` | The member holds nothing at the page until `Team` is granted its `user`; then both members are issued and checked. Removed, the member's capability is refused `PermissionDenied` naming the revocation by the next `Check` and a fresh ask holds no role; the other member is untouched (the capability they were issued before the removal still checks: a group change ends the capabilities of the person it changed, and nobody else's). Put back, they are issued again, the capability from before stays refused, and the other member's still checks. |

| A team holds what the provider last said across a restart | `Groups.RemoveFromGroup`, `AddToGroup`, `Restart.Restart` | Removed by the provider and then restarted: what the member held is refused `PermissionDenied`, a fresh ask holds no role, another member is issued. Put back after the restart, they are issued again and the capability from before the removal stays refused. |

The local authority claims `production` only where it can pass it: when
`AUTHORITY_STORE_TEST_DATABASE_URL` names a Postgres, so that its records
and its replay store are in its own store as `DURABILITY=store` keeps them
(`plugins/registry_test/main_test.go`, `production_test.go`). CI names one,
and a run in CI (`CI` set) that names none fails before a test runs: the
claim is never dropped there without something failing. Outside CI, without
it, the binary claims `core`, `installations` and `access`, and the
production tests are skipped by name. Its default profile (memory) does not
meet the restart case and is never run against it.

## Delegation cases (`delegation:`)

What a person's standing grant to a module may and may not do, written from
the delegation requirements survey (each case names the `DEL-<GROUP>-NNN`
requirements it holds beside its name, in `delegation_*.go`). The host suite
(`Run`, `RunParallel`) runs 36 of them, in the `installations` profile;
`RunSolutionPrincipalTarget` runs the two that change the host's own
membership (`delegation_membership.go`), and `RunProduction` three: across a
restart, across a key rotation, and the answer for a single-use capability
(`delegation_production.go`), with what replicas agree on of a delegation's
capabilities in its replica form. Each process checks a capability issued through
the other. After revocation, each must refuse the capability derived from the
revoked delegation and continue admitting the one derived from the standing delegation.

Five more requirements are held as lines of the case that already composes
what they need: a declared service dependency exercised under a delegation
(`service_dependency.go`), a delegation held to the reach a consent approved
(`installation_reach.go`), an attachment and a transfer on a delegation's
capability (`installation_resources.go`), and, in `RunArtifacts`, a delegate
that runs what its grantor approved and approves nothing (`artifact.go`).

Every case composes what it needs through the interface: module pages that
declare an `admin` and a `user` role, which the suite seats `ViewerToken` on
through `InstallationService.GrantRole`, and role-less relay modules that
reach those pages through bindings and are delegated to. A refusal is held to
its status code and to what follows from it (nothing issued, the next `Check`
refused), never to its words; where a refusal could have another cause, the
same ask with one thing changed must be admitted.

What a host supplies, beyond what every delivering case already needs
(`AdminToken`, `ViewerToken`, `Organization`, `SignManifest`,
`SignAuthority`, `DeliveryCredential`, `InstallModule` where the host
installs modules itself):

| What | For |
| --- | --- |
| `DelegationModules()` | The names of the modules the cases deliver (`conformance-dlg-<case>-<role>`). A host whose `DeliveryCredential` answers only for workloads it declared ahead declares each, as it does the suite's other `conformance-*` modules. Read the list from the function: it grows with the suite. |
| `UnentitledToken`, `OtherAdminToken` | A member who is neither the grantor nor an administrator, and another organisation's administrator. |
| `Lifecycle.Revoke` | Uninstalling a delegate, an audience, and the module of a grant that is then refused. |
| `Suspension` | The operator's suspension of the organisation. |
| `Enforcement.Decisions` | The recorded decisions. `DecisionRecord` carries three more fields, `Actor`, `Delegation` and `Binding`, which the host's adapter fills from its own record. |
| `InstalledSolution`, `InstalledAudience`, `InstalledCredential` | An installation's own work, which a delegation's revocation must leave standing. |
| `Clock` | Supplied by `RunParallel`. Without one the lifetime cases wait on the wall clock (about a minute), and the one line that needs a year to pass is logged as not run. |
| `ArtifactCase.Delegate`, `DelegateCredential`, `DelegateBinding` | `RunArtifacts`: a module that binds to the case's module and carries the policy's activate and run actions, which the administrator delegates to. |
| `Restart.SingleUse`, `Keys`, `Restart.Replica` | `RunProduction`, as its other cases use them. The profile's page (`conformance-production`) now binds to itself and serves a second method that declares a freshness of 30 s; `DeliveryCredential` answers for it. |
| `Gaps` | See below. |

`Fixture.Gaps` declares the lines of the suite a host does not hold yet, by
the line's name, each with why. Only a line a case runs through `gap` can be
declared: it is then a skipped subtest naming the host's reason instead of a
failure of its case, and it fails once the host holds it, so a declaration
cannot outlive its gap. The local authority declares none
(`registry_test/local_authority_test.go`, `localGaps`): the six findings of
these cases were fixed in the shared core.

What an unreadable delegation is answered: `Issue`, `GetDelegation` and
`RevokeDelegation` give a caller who may not read a delegation exactly what
they give for an id nobody granted: `NotFound`, in the same words. That is a
module the delegation is not granted to, a member who is neither its grantor
nor an administrator, and an `Issue` whose `organization_id` is not the
delegation's (an empty one is answered in the delegation's organisation).
Only its own module is told `PermissionDenied` that it was revoked or has
expired. The cases compare each such refusal with the refusal of an absent
id, code and words, so a host that answers `PermissionDenied` where the
other is `NotFound` fails them.

Each case is proven to be a test: `registry_test/delegation_faults*_test.go`
runs it against the local authority behind a connection that gets one thing
wrong (ignores a request field, answers where it should refuse, does not
apply a change to what a delegation issued, records a decision wrongly), and
the case must fail for that reason
(`TestEveryDelegationCaseFailsOnAHostThatBreaksItsProperty`).
