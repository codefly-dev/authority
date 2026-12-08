# Invariant catalogue

Each security property the authority contract promises, whether it holds
today, and the conformance case or test that holds it. It is written to be
checked, not believed: `TestTheInvariantCatalogueCitesWhatExists`
(`libraries/conformance/go/catalogue_test.go`) reads this file and fails when
a cited case or test no longer exists, when a row marked held cites nothing
that can be checked, when a table row does not read, or when the count below
is wrong. It checks that a citation exists, not that the test asserts the
whole sentence: a row is `held` only when every clause of it is asserted by
something it cites, and a clause nothing asserts makes the row `partly`.

**48 invariants: 29 held, 11 partly, 8 open.**

## How to read a row

| Status | Meaning |
| --- | --- |
| `held` | A named case or test fails if the property is broken, and it runs in CI |
| `partly` | Part of the property is held by what is cited; the row says what is not |
| `open` | Nothing in this repository holds it yet; the row says where it is expected from |

A citation is one of four forms, and the first three are checked:

| Form | Checked as |
| --- | --- |
| `case: <name>` | a case of the host suite (`conformance.Run`), registered in a profile in `libraries/conformance/go/profile_cases.go` |
| `subtest: <file>#<name>` | a subtest of another entry point of the suite, or of a test: a `t.Run` in that file is given exactly that name |
| `test: <file>#<TestName>` | a Go test function in that file |
| `pending: <what>` | not checked: something that does not exist here yet. Never the only citation of a `held` row |

A conformance citation holds every host that claims the case's profile. A
`test:` citation into `libraries/authority-core` holds the shared core both
hosts link; one into `modules/authority/services/local` holds the local
authority alone, and the row is then `partly` unless a shared case holds the
same thing.

Paths are from the repository root. `conformance/` stands for
`libraries/conformance/go/`, `core/` for `libraries/authority-core/go/`,
`hop/` for `libraries/hop/go/` and `local/` for
`modules/authority/services/local/code/`.

## Sessions and identity

| ID | Property | Status | Held by |
| --- | --- | --- | --- |
| INV-01 | A session is the person who authenticated. A bearer that names no open session is unauthenticated, and an unknown sign-in is refused | held | `case: a page asks who its bearer is, and a bearer naming no session is refused` `case: a fixture person signs in and an unknown token is refused` `case: every fixture person listed signs in as that person` |
| INV-02 | No impersonation of a person: no call opens a session as another person, a person-owned `Issue` names nobody, and nothing a caller writes beside its bearer changes who it is. Not held: an endpoint a host serves outside the published contract is not seen by the suite; the rule binds it by the README alone | partly | `case: no call of the session interface opens a session as another person` `subtest: conformance/solution_principal.go#a role view and a cast stay the session of the person who opened them: neither is another person's, and what each is issued is owned by the caller` |
| INV-03 | A role view only narrows: it acts as roles the caller holds now, on one installation, and the session it was opened from is untouched | held | `subtest: conformance/solution_principal.go#a person fixes a session to act as roles they hold: it holds what those roles hold, narrows only, and leaves the session it came from whole` `test: core/authority/roleview_test.go#TestARoleViewOnlyNarrows` `test: core/authority/roleview_test.go#TestARoleViewHoldsNoOrganizationRole` |
| INV-04 | A cast holds its team's grants and nothing of the caller's own; only a member, or a person who could grant every role the team holds, opens one; a cast is never recast | held | `subtest: conformance/solution_principal.go#a person casts a session onto a team they are a member of or whose roles they could grant: it holds what the team holds and nothing of their own, says so, and is refused by name otherwise` `test: core/decide/cast_test.go#TestACastHoldsTheTeamsGrantsAndNothingElse` `test: core/authority/cast_test.go#TestACastIsNeverRecast` `test: core/authority/cast_test.go#TestAPersonWhoCannotGrantCannotActAsTheTeam` |
| INV-05 | A capability issued in a cast is refused once the cast ends, and a cast that cannot be read again admits nothing | held | `test: core/authority/cast_test.go#TestACapabilityIssuedInACastIsRefusedOnceTheCastEnds` `test: core/authority/cast_fail_closed_test.go#TestACastCapabilityIsNotAdmittedWhenTheCastCannotBeReadAgain` |
| INV-06 | Ending a session ends every session opened from it, and every session expires, a view or cast no later than its parent. Not held: only the local authority's own tests prove it; no shared case holds another host to it | partly | `test: local/plugins/session/plugin_test.go#TestEndEndsTheSessionAndEverySessionOpenedFromIt` `test: local/plugins/session/plugin_test.go#TestEverySessionExpiresAndAViewOrCastNoLaterThanItsParent` |
| INV-07 | A production host signs real people in through an identity provider, and sources teams from its verified groups | open | `pending: the production profile's cases (proposal A6, A7), registered empty in conformance/profiles.go` |

## Issuance

| ID | Property | Status | Held by |
| --- | --- | --- | --- |
| INV-10 | Deny by default: a person holds at a module only what a role on an installation grants. An organisation role reaches no module, and a person without grants is refused with a reason | held | `case: the permission matrix holds, allow and deny` `case: a person without grants cannot use an installed audience` `case: an organisation role decides administration only: an administrator with no role on an installation is refused at every module, and nobody's own session holds anything at a module that declares no roles` |
| INV-11 | A capability never exceeds what its owner holds at the audience: an ask beyond it is refused, never trimmed, and one addressed elsewhere does not verify | held | `case: a person is issued, checked, and refused elsewhere` `case: every refusal reaches the caller with a reason` |
| INV-12 | Capabilities only narrow along the chain: a child never widens its owner, its actions or the ids it was narrowed to, through any number of hops | held | `case: a child hop attenuates and names its actor and its binding` `case: a child widening its owner's current binding grants is refused by name` `case: a delegate chain inherits the owner's authority at each audience` `case: parent per-kind limits survive audience changes` `case: child target projection preserves explicit delegation restrictions` `case: an installation owner survives successive module actors` `test: core/authority/principal_test.go#TestAChildNeverWidens` |
| INV-13 | A module hops only on a capability addressed to it, through a binding it declared, addressed to that binding's audience | held | `case: a child naming an undeclared binding is refused by name` `case: a child naming the wrong binding audience is refused by name` `case: a child naming no binding is refused by name` |
| INV-14 | A workload is issued its own declared binding and nothing else; a forged credential is refused; a workload that names no organization is refused unless exactly one applies | held | `case: a workload is issued its own binding and nothing it did not declare` `case: an empty workload organization with ambiguous installations is refused` `case: an empty workload organization with none installations is refused` |
| INV-15 | Every capability is tied to an installation: an audience nobody installed is a failed precondition, and an installation's own capability is issued only to the installed solution's workload, for an installation that exists, in its own organization | held | `case: an uninstalled audience is a failed precondition` `case: an installation acts for itself` `case: an installation issue authenticates its own solution workload` `case: an installation issue verifies the installation exists` `case: an installation issue authenticates the installed solution` `case: an installation issue cannot name a different organization` |
| INV-16 | Organizations are isolated: every installation call stays inside the caller's organization, and an absent installation answers as a foreign one | held | `case: every installation call stays inside the caller's organization, and an absent installation answers as a foreign one` `subtest: conformance/solution_principal.go#another installation's and another organization's members never reach the principal's data` |
| INV-17 | Resource ids in scopes are enforced: a capability narrowed to ids covers them alone, and passing a method's admission does not make it kind-wide | held | `case: the authority answers which resources a context covers, by grant` `case: a resource limited scope passes method admission without becoming kind wide` `test: core/authority/resource_scoped_role_test.go#TestACapabilityNarrowedToIDsCarriesThemAlone` |
| INV-18 | Installation-owned role scopes cover only what the installation owns, and a user of one installation never reads another's | held | `case: installation-owned role scopes cover only what the installation owns` |
| INV-19 | A capability's lifetime is bounded: a window asked shorter than the ceiling is issued no longer than asked, the ceiling is fifteen minutes, and an expired capability is refused once past the clock skew | held | `case: a callee refuses what does not verify, by name` `test: core/authority/delivery_widening_test.go#TestCapabilityLifetimeCeilingIsFifteenMinutes` |
| INV-20 | A delegation issues only as its grantor, through its module, within what the grantor holds now, until it is revoked or its lifetime ends. Held: a person delegates only what they hold, the module issues as the grantor, and a revoked or expired delegation issues nothing. Not asserted for a module's delegation: a grantor who loses the role after delegating. The shared core asserts it for a client's delegation alone | partly | `case: a delegation issues as its grantor through its module, until revoked` `case: a delegation asked for with a lifetime carries when it ends and ends then, and none asked carries none` `test: core/authority/client_test.go#TestClientDelegationRefusesChangesAndRechecksLiveAuthority` |
| INV-21 | Revoking one delegation ends what rested on it and nothing else. Held: the revoked delegation never issues again and what it issued is refused. Not held: the revocation moves the organization's revision, so every outstanding capability of that organization is refused too (proposal B3) | partly | `case: a delegation issues as its grantor through its module, until revoked` `pending: finer revocation of a delegation (proposal B3)` |
| INV-22 | A module holds no standing authority: it acts only for an owner, within that owner's role. The rule changes on purpose with declared service dependencies (proposal A4, owner decision: declared in the manifest and approved at install) | partly | `case: a module page is installed by composition; its roles decide who is listed for it and who may use it` `pending: the declared-dependency cases of the sibling pull request for A4` |
| INV-23 | An unattended test identity is minted only by an allowlisted workload, never for a real member, never outside its organization | open | `pending: the synthetic-identity case of the sibling pull request for A9` |
| INV-24 | An agent's capability is capped by what its tools declare | open | `pending: the agent-bounds case of the sibling pull request for A10` |

## Check

| ID | Property | Status | Held by |
| --- | --- | --- | --- |
| INV-30 | `Check` refuses what does not verify: a tampered capability, one that is not a capability, one presented at another audience or at one nobody composed | held | `case: a callee refuses what does not verify, by name` `case: a person is issued, checked, and refused elsewhere` `case: a module authenticates the forwarded context against the published keys` |
| INV-31 | Revocation takes effect on the next check: a role revoked, a team's role revoked, a member removed from a team, a person who left the organization, an installation uninstalled | held | `case: a callee refuses what does not verify, by name` `case: installation acknowledgement gates exposure and revocation ends authority` `subtest: conformance/solution_principal.go#revoking a person's role stops their access at once, theirs alone; their old capabilities stay dead after a re-grant` `subtest: conformance/solution_principal.go#a team's role is its members' access; revoking it or leaving the team stops them at once; a direct grant survives the team's revoke` `subtest: conformance/solution_principal.go#a member removed from a team loses, by the next check, what only the team's role gave them, and acting as that team is refused` `subtest: conformance/solution_principal.go#a person leaving the organization loses the solution's data at once` `subtest: conformance/solution_principal.go#uninstalling disables the principal at once and its data stays owned; old capabilities stay dead after reinstall and re-grant` |
| INV-32 | Every method declares exactly one policy. A method that declares none, or two, is refused on every call at run time, by the authority's method admission and by the hop's evaluator, and fails the build before that | held | `case: a check naming a method applies what the module's delivery declares` `test: core/decide/method_test.go#TestMethodAdmission` `test: hop/policy/policy_test.go#TestACallToAMethodThatDeclaresTwoPoliciesIsRefused` `test: hop/policy/policy_test.go#TestAContractIsReadAndDecided` `test: tools/packagegate/gate_test.go#TestRefusals` `test: tools/packagegate/gate_test.go#TestPoliciesNamesEveryMethodDeclaringNoneOrTwo` `test: tools/packagegate/cmd/policygate/main_test.go#TestTheCommandFailsABuildOnAMethodWithNoPolicy` |
| INV-33 | A verified `Check` answer is reused only within the method's declared freshness, which defaults to 0: ask on every call. A revoked principal is refused within the declared freshness, never later | open | `pending: the freshness conformance case, delivered by the sibling pull request for A2` |
| INV-34 | Availability: when the authority cannot be reached a module refuses, or serves a verified answer only within the method's declared freshness (default 0, so it refuses). Held: the hop fails a call closed when the authority does not answer, and keeps nothing to answer the next call with. Not held here: serving within a declared freshness, which the sibling pull request for A2 implements | partly | `test: hop/forward/check_deadline_test.go#TestAnAuthorityThatDoesNotAnswerInTimeFailsTheCallClosed` `test: hop/decide/deadline_test.go#TestTheHopBoundsTheAuthoritysCheckWhenTheCallerSetsNoDeadline` `pending: the freshness conformance case, delivered by the sibling pull request for A2` |
| INV-35 | A person, an organization, an agent or an installation is suspended and resumed by name; suspended, it is refused at `Issue` and `Check`, and the history is kept | open | `pending: the kill-switch cases of the sibling pull request for A3` |
| INV-36 | Every module is protected, by the hop or by an in-process check, and both refuse alike and write the same decision record. Today one hop fronts the modules a composition lists, not every module (proposal B5), and the in-process profile does not exist here | open | `pending: the enforcement-profile cases of the sibling pull request for A1` |

## Journal

| ID | Property | Status | Held by |
| --- | --- | --- | --- |
| INV-40 | Every change of authority is journaled inside the transaction that makes it, and a journal that fails aborts the change | held | `test: core/authority/journal_test.go#TestEveryChangeIsJournaledInItsOwnTransaction` |
| INV-41 | Every decision is recorded, or the operation fails. Held in the shared core: the host is told each issuance, method check and resource listing, admitted or refused, and an error from the host fails the operation. Not held: a host that injects no hook is told nothing, and no conformance case requires one; a direct `Check` or `Verify` and the hop's own refusals do not reach the hook | partly | `test: core/authority/decision_test.go#TestTheHostIsToldEveryDecision` `test: core/authority/decision_test.go#TestADecisionTheHostCannotRecordFailsTheOperation` |

## Installations and consent

| ID | Property | Status | Held by |
| --- | --- | --- | --- |
| INV-50 | A delivery is signed by a release key the host pins, moves only forward, and is refused when a method carries what its module does not serve. Held on every host: a delivery with no envelope, or under the envelope of another document, is refused and composes nothing; a lower generation is refused. Not asserted on a host: an envelope by a signer the host does not pin (the suite's fixture has one signer); the shared verifier's own test holds that | partly | `case: a delivery that is unsigned, or changed after it was signed, is refused and composes nothing` `case: a manifest moves only forward and a lower generation is refused by name` `case: a check naming a method applies what the module's delivery declares` `case: a signed solution role cannot exceed the served manifest ceiling` `test: libraries/solutionhost/go/signed_test.go#TestVerificationRefusesAnythingButAPinnedSignerForTheDomain` |
| INV-51 | Consent covers exactly what was reviewed. A redelivery that widens holds every holder at the approved reach until an administrator approves it; one that narrows applies at once and ends what was issued before | held | `case: an installation survives delivery` `case: consent covers what a role reaches through the solution` `case: consent covers the scopes a role names through a binding, not the operations they open` `test: core/authority/consent_test.go#TestInstallationConsentBindsReviewedStateAndOperation` `test: core/authority/consent_fence_test.go#TestANarrowingBetweenDecisionAndMintIsNeverHandedOut` |
| INV-52 | Only an administrator installs, the approval is rechecked when the install is acknowledged, and a pending installation issues nothing | held | `case: installation acknowledgement gates exposure and revocation ends authority` `case: installation inventory is an administrator read` `test: core/authority/consent_test.go#TestInstallationConsentIsRecheckedAtAcknowledgement` |
| INV-53 | A solution's roles and permissions are exactly its declaration on every host, and a role beyond `admin` and `user` is refused | held | `case: a solution's roles and permissions are exactly its declaration` `case: a solution role cannot exceed the delivered binding ceiling` `case: a module page is installed by composition; its roles decide who is listed for it and who may use it` |
| INV-54 | An artifact runs only after a person's consent to exactly it: another artifact, or the same one at another revision, does not run on that approval, and a revoked approval is gone for good | held | `subtest: conformance/artifact.go#an administrator present approves the exact artifact through the module` `subtest: conformance/artifact.go#a run reads back the same approval, at the revision it was given` `subtest: conformance/artifact.go#revocation ends the approval for good` `test: core/decide/artifact_test.go#TestTheDigestCoversTheWholeIdentity` |
| INV-55 | An installation-owned tool call to another solution needs that solution's consent. Not implemented: the test cited is behind the `pending` build tag and fails today (proposal B6) | open | `test: local/pkg/business/issuer/solution_consent_pending_test.go#TestInstallationToolRequiresTargetSolutionConsent` |
| INV-56 | Installations and what they own survive a restart. The shared core writes them through the host's store, the local authority keeps them in memory by design, and no case proves a host's durability (proposal B4, production profile) | open | `pending: the production profile's restart cases (proposal A6, B4)` |

## The hop

| ID | Property | Status | Held by |
| --- | --- | --- | --- |
| INV-60 | An admission is single use and bound to the call: a replayed, retargeted or forged admission is refused, across instances and after a restart | held | `test: hop/replay_test.go#TestReplayReservationIsAtomicAcrossInstancesAndSurvivesRestart` `test: hop/binding_test.go#TestReviewReadStampCannotRetargetOrReplayAcrossReplicas` `test: hop/admitted_test.go#TestAForgedAdmissionIsStrippedByTheHopAndRefusedByTheModule` `test: hop/durable_test.go#TestAReplayStoreThatIsNotSharedIsRefusedOutsideALocalRun` |
| INV-61 | Only the hop registers an admission key, and admission keys are published apart from the Work Context keys, so a hop key never signs a capability: one re-signed with the registered admission key is unauthenticated at `Check` | held | `case: only the hop registers an admission key, published apart from the Work Context keys` `test: hop/published_test.go#TestAStampSignedByAnUnpublishedKeyIsRefusedByName` |
| INV-62 | A captured hop credential cannot replace a registered admission key. Held: one key per hop instance, the first registration wins, and a registration proves possession of its key. Not held: a holder of the credential who registers before the hop does, or after an authority restart and before the hop's next renewal, pins its own key (proposal B7) | partly | `test: local/pkg/business/issuer/admission_test.go#TestAHopInstanceHoldsOneAdmissionKey` `test: local/pkg/business/issuer/admission_test.go#TestTheFirstRegistrationOfAnInstanceWins` `test: local/pkg/business/issuer/admission_test.go#TestARegistrationMustProveItHoldsTheKey` `pending: the launcher binds the key in the credential at issuance (proposal B7)` |
| INV-63 | Keys rotate with an overlap. Held: a hop's admission keys overlap until the retiring one is withdrawn, and a withdrawn key stops admitting. Not held: Work Context signing keys held in a managed key service with current, next and previous versions published (proposal A6) | partly | `test: hop/published_test.go#TestARotationsOverlapAdmitsBothKeysUntilTheRetiringOneIsWithdrawn` `test: hop/withdrawn_key_test.go#TestAWithdrawnAdmissionKeyStopsAdmittingWithinAdmissionMaxAge` `pending: the production profile's key-rotation case (proposal A6)` |

## Access

| ID | Property | Status | Held by |
| --- | --- | --- | --- |
| INV-70 | A share never lifts the ceiling, is asked only by the module serving the kind, and decides nothing in another organization | held | `subtest: conformance/access_cases.go#H16 a share never lifts the ceiling: without read on the kind the capability is refused, naming kind and action` `subtest: conformance/access_cases.go#H22 only the kind's serving module asks, and no request can name who is asking` `subtest: conformance/access_cases.go#H15 another organization grants nothing here and holds nothing here; a person who left holds nothing` |
| INV-71 | A grant ends when it is revoked, when it expires, when its installation is uninstalled, and never outlives the share it was made from | held | `subtest: conformance/access_cases.go#H7 revoking a grant answers the grant, and the next check is denied` `subtest: conformance/access_cases.go#H4 a grant expiring at T is held before T and not after the clock passes it` `subtest: conformance/access_cases.go#H13 an uninstalled installation's grants never decide again, a reinstall included` `subtest: conformance/access_cases.go#H24 a share made on never outlives the share it was made from: revoked or narrowed, every share below it stops deciding, and restoring it revives none` |
| INV-72 | A decision asked with a revision is never computed at an earlier state: it is served or refused, never ignored. A host that serves minimums also passes `RunAccessRevisions`; the local authority does | held | `subtest: conformance/access_cases.go#H21 a revision precondition is served or refused, never ignored` `subtest: conformance/access_revisions.go#R3 a decision asked at a revoke's revision is denied` `test: core/access/revision_test.go#TestADecisionAskedWithAMinimumIsNeverReadFromAnEarlierState` |

## The suite itself

| ID | Property | Status | Held by |
| --- | --- | --- | --- |
| INV-80 | A host claims named profiles, and within a claimed profile a missing case of the host suite fails: an unregistered case, an entry point that never ran and a case that never ran are each named, and a narrowed run that could not check the claim says so and fails where the claim is required | held | `test: conformance/profiles_test.go#TestAClaimIsHeldToEveryCaseOfItsProfiles` `test: conformance/profiles_test.go#TestEveryCaseOfTheHostSuiteIsInOneProfile` `test: conformance/profiles_test.go#TestAClaimIsRefusedUnlessItCanBeProven` `test: conformance/profiles_test.go#TestMainFailsAClaimTheRunDidNotProve` |
| INV-81 | The contract has two implementations that pass one suite. Held here: the local authority passes the profiles it claims (core, installations, access) on isolated hosts and on one shared host. Not provable here: the SaaS host's run, which is that repository's CI (proposal B1) | partly | `test: local/plugins/registry_test/local_authority_test.go#TestTheLocalAuthorityPassesTheSuiteEveryImplementationMustPass` `test: local/plugins/registry_test/shared_host_test.go#TestTheLocalAuthorityPassesTheSuiteOnOneSharedHost` `pending: the SaaS host passes the suite in its own CI (proposal B1)` |
| INV-82 | This catalogue cites only what exists | held | `test: conformance/catalogue_test.go#TestTheInvariantCatalogueCitesWhatExists` |

## Changing this file

Add a row when the contract promises something new, with the status it has
on the day it is added: `open` with a `pending:` citation is a correct row.
Move a row to `held` only when a case or test that runs in CI would fail if
the property broke. When a sibling change delivers what a `pending:` citation
names, replace that citation with the case or test, and correct the count.
