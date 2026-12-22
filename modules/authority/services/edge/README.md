# edge

The auth gateway's role in a run that composes the authority: the one origin a
browser talks to. A person signs in here and the browser holds only a session
cookie. Every call to a module is routed by its path to the module's own HTTP
face, with a Work Context the edge issues for that person at that module. The
hop in front of the module checks and stamps it, so the edge decides nothing
about what a call may do. Its routes and its refusals are in
[the repository README](../../../../README.md#the-edge-the-browsers-origin-2026-10-23).

The sign-in page at `/auth/sign-in` is built from the platform's UI kit
(`@codefly-dev/ui`) in [`web/`](web/) and embedded from `code/signin/out`, a
committed build. After changing `web/`, rebuild it and commit the output:
`cd web && NODE_AUTH_TOKEN=<read:packages token> npm ci && npm run build`.

Session discovery asks routed modules concurrently. A failed module is listed in
`refused` with its authority reason; other modules and the session still answer.
A host that does not answer which installations the person holds a role on
(`ListHeld`) has not said they hold none, and a page with no backend of its own
is listed by that answer alone: `/auth/session` then answers 503 with the host's
reason rather than a list that silently lacks it. A host that serves no
`ListHeld` has nothing to answer and the session answers.
Cached Work Contexts are removed on expiry and sign-out, which also fences
in-flight cache writes. Authority endpoints use the shared host client's transport rule: verified TLS,
or an in-cluster Service address under `internal-transport/mesh-protected=true`;
plaintext loopback is local-only.

Run `npm ci` then `npm run check:bundle` in `web/` to rebuild the embedded sign-in
bundle and fail on changed, removed or newly generated assets. Supply the package
read credential through `NODE_AUTH_TOKEN` as configured in `.npmrc`.

A Current outage returns 503 with the authority's reason and preserves cached
contexts. Only Unauthenticated evicts the session's cached contexts and returns
401. Other Current failures also remain service failures, not evidence of sign-out.

## Where the edge listens

The edge binds the host the run resolved for its `http` endpoint
(`listenAddress`, `code/main.go`): loopback on a developer's machine, so the
sign-in page, which lists the fixture's sign-in tokens, is not served on every
interface of it. In a container it binds the wildcard, as the container's
ingress needs; with no runtime context named it binds as a native run does.

## The session ends, expires and states its grant epoch (session 0.6.0)

The edge depends on `codefly.dev/session` 0.6.0 and holds the host to it:

- **Sign-out ends the session at the host.** `POST /auth/sign-out` calls
  `SessionService.End` with the browser's bearer, and with the session a cast
  was opened from when the browser holds one, so a copy of either bearer is
  unauthenticated from then on. The cookies are cleared whatever the host
  answers; when it did not end a session the answer is 503 and says the
  session lasts until it expires. A session the host already ended is a
  plain 204.
- **Every module call reads the session now.** Before a call is sent on, the
  edge asks `Current`: a session ended or expired at the host is 401 though
  the edge holds a Work Context for it that has not lapsed, and a host that
  does not answer is 503.
- **Cookies last no longer than the session.** The session cookie expires at
  the session's `expires_at_unix`; a cast's cookie and the way back kept
  beside it expire with the cast, which ends no later than the session it was
  opened from. A session that states no expiry is none the edge keeps: the
  sign-in or act-as is refused (502) and the session ended.
- **A grant made anywhere applies from the next call.** A held Work Context
  remembers the session's `grant_epoch` as `Current` stated it when the
  context was asked for, and is dropped when `Current` states another: a role
  granted or revoked through another edge, or by the host itself, no longer
  waits for the held context to lapse or for a module to refuse it. A host
  that states no epoch (empty) keeps the earlier behaviour.

## A call no module serves

A procedure the edge routes to no module is nobody's to refuse: no person was
judged. A Connect caller is answered `unimplemented` (it used to read
`permission_denied`, a decision about the person that was never made), and
any other caller the plain 404, both saying `no module serves <procedure>`.
The same holds for a path that is no page's module call and for a host
procedure this edge does not compose. `unauthenticated` and
`permission_denied` are kept for what they mean: no open session, and the
authority's refusal of the person.

If the edge routes a call but cannot contact the module, Connect callers receive
`unavailable` and REST callers receive HTTP 502. Both get the reason
“the module did not answer.” The edge logs the upstream transport error.

## The edge routes what a module declares (decision 8, 17 November)

Which procedures a module's Connect face serves is generated, never typed. The
edge declares the workspace-configuration group `edge-routes`, and Codefly
generates its one value, `ROUTES`, for the service declaring it
(`cli/pkg/orchestration/edge_routes.go`):

```json
{"schema":"codefly.dev/edge-routes/v1","modules":[{"audience":"tracing","procedures":["/tracing.v1.TraceReadService/GetTrace", "..."]}]}
```

- **Which modules.** Every module the edge mounts (`edge/MODULES`) that is
  published through the hop (`hop/MODULES`). A module mounted for its own REST
  face alone (a solution's backend) is not in it and needs no catalog.
- **Which procedures.** Every procedure the module's own published contracts
  declare on a Connect listener, read from the API catalog
  (`contracts/api/catalog.codefly.json`) the hop's routes and a delivery to the
  authority are read from. The catalog does not say which service a page calls
  and which only another module does, so both are in it (robin's execution and
  sandbox services beside its chat service) and the hop behind the face decides
  who is admitted. A foreign method, another module's protocol served to that
  module (`annotations.v1.TargetAuthorityService` on robin and on documents),
  is not: several mounted modules serve the same one and a page's path names no
  module.
- **No address.** Where a module's face is stays `<MODULE>_CONNECT` in the
  composition's `edge` group, an ordinary `${endpoint:…}` reference.

The edge routes a procedure exactly when its module publishes it: a method the
catalog does not declare is answered `no module serves <procedure>` by the
edge, and nothing is asked of the authority or the module.

`<MODULE>_RPC` is read by nobody and can be deleted from every composition.
There is no fallback to it. The edge refuses to start, by name, when:

- `edge-routes/ROUTES` is empty or malformed. A Codefly that does not generate
  the group refuses the declaration itself, before the edge's code runs
  ("no configuration found" for `edge-routes`): run with a Codefly that has
  `generatedEdgeRoutes`.
- `<MODULE>_CONNECT` names a face for a module that publishes no Connect
  procedure through the hop.
- two mounted modules publish the same procedure.

A module that publishes Connect procedures and is given no `<MODULE>_CONNECT`
is served at its REST face alone, and the edge's log says so at startup.

The document's shape is written twice, in the CLI that encodes it and here
where it is decoded (`code/routes.go`), and each side's tests hold the same
bytes (`cli/pkg/orchestration/edge_routes_test.go`, `code/routes_test.go`).

## A selected app on the local edge

In a native local run, the operator may restrict the whole edge to one
host-rendered app. Set both values in the workspace's `edge` group or
through invocation overrides. Leave both absent for ordinary pages.

```dotenv
SOLUTION_APP=desk/viewer
SOLUTION_APP_GRANTS=[{"organization":"acme","solution":"desk","app":"viewer","team":"staff","role":"user"}]
```

The CLI generates a matching `app` and `"appAccess":"team-grants/v1"`
in `edge-routes/ROUTES`. Both sides require the same policy version.
Older strict route readers reject the new field. Upgrade the CLI, edge
and local session service together. The edge requires the local provider's
`codefly-local-session-teams: live/v1` gRPC response header on both
`Current` checks. Earlier providers reported the teams from sign-in.
The header only applies to the local pilot. The browser cannot supply it.
The edge rejects repeated or misspelled route fields, including case
variants. It checks bounded JSON results for echoed credentials before
rendering them, including JSON escapes in keys and values.

An active, held installation of the solution is still required. Each
grant adds one role for an existing team in one organisation, solution
and app. Reuse the team across apps by adding rows. An empty array denies
everyone. Restart to change this policy. Joining or leaving a team takes
effect on the next request in the existing session.

- `admin` alone opens the shell. There is no grant editor here.
- `user` exposes approved reads. The edge checks membership again after
  issuance and before dispatch. Installation bindings and module checks
  still limit each call. Grant both roles if both are needed.
- Casts and role views cannot open the app. The general page proxy is
  unavailable. The local installer can still use `/auth/setup`.

The grants constrain this edge only. The issuer continues to identify
the solution installation. No app identity travels in the issued context.

## Act as a team

A browser that holds a session sees, above the people, who it is and the
organisation's teams as the fixture seats them (every `<target>-<role>` team
of every role-gated target the run composes), each with **Act as this team**:
a plain form posted to `/auth/act-as` with `team` and `return`. The edge asks
the authority (`SessionService.OpenTeamCast`, with the browser's own
session) and decides nothing itself: a person may act as a team whose roles
they could grant, member of it or not, so an administrator may be any team of
their organisation and a member their own; a team the authority refuses is
refused by name on the page. Allowed, the browser becomes the cast session —
the team's grants and none of the person's own: no direct grant, no other
team, no organisation role — and keeps the session it came from in a second
`HttpOnly` cookie, `edge_session_parent`, so **Back to your own session**
(`action=back`) is a form too, never a second sign-in; sign-out ends and
clears both, and a sign-in clears the way back, so it belongs to one person's
session only. "Back" ends the cast at the host (`SessionService.End`), so a
copy of the cast's bearer is unauthenticated from then on, and restores the
session it was opened from, which is untouched; a cast the host did not end
is not left (503), and a way back to a session that has itself ended is a
sign-in.
A cast is never widened: the authority refuses an act-as from a cast. Like
sign-in, an act-as is a write from this origin, and `/auth/session` says
`castTeamId` for a cast session. Nothing here decides who may act as what,
and no script holds a credential.

## The session face: casting from a page

A page casts through the host's own session interface, on this origin, at the
paths the proto names, so the saas UI kit's team casting (`@codefly-dev/saas-ui/casting`)
asks this edge exactly what it asks a hosted authority:

| Path | What the authority answers |
|---|---|
| `/host.session.v1.SessionService/Current` | the browser's session: who, which organisation, and `castTeamId` for a cast |
| `/host.session.v1.SessionService/ListCastableTeams` | the teams the person may act as now, each with what it holds, by `OpenTeamCast`'s own rule; a cast lists its own team |
| `/host.session.v1.SessionService/OpenTeamCast` | a cast onto the team, or its refusal with code and reason |

They are admitted as the installation face's are: a session, this origin in
`Origin` when the session is the cookie, Connect only. `OpenTeamCast` changes
who the browser is exactly as the act-as form does: allowed, the cast becomes
the session cookie and the own session the `edge_session_parent` cookie, and
the answer's `bearer` is empty, because no script holds a credential. The way
back is the form's `action=back` on `/auth/act-as` (a POST from this origin),
which ends the cast at the host. `SignIn`, `End`, `OpenRoleView` and
`ListFixturePeople` are served to no page: ending the browser's session is
the edge's own act, at sign-out and on the way back.

## Composition-owned sign-in choices

A composing workspace can choose which fixture people its sign-in page shows,
order them, describe each in plain language, and mark one **Start here**. Set the
optional `SIGN_IN_CHOICES` key in the existing workspace `edge` configuration
through Codefly, from the composing workspace:

```sh
codefly config set edge --plaintext \
  'SIGN_IN_CHOICES=[{"personId":"alice","description":"Alice — Acme administrator: act as any team","startHere":true},{"personId":"bob","description":"Bob — no role on any target: explore a refusal"}]'
```

The JSON array's order is the page's order. Each entry names a fixture `personId`
and a nonblank one-line `description`; `startHere` is optional and at most one
entry may set it to true. Descriptions render as text, never HTML. Use `--force`
to replace an existing value. Omit the key (or set it to an empty value) to retain
the default: all people in the authority's order with their email, organisation
and roles. A configured array must be nonempty. Malformed entries, unknown
fields, duplicate IDs and multiple starting choices refuse startup with a reason;
a person absent from the host's list refuses the page with a reason.

This controls presentation only. It does not remove fixture people, change grants,
filter `ListFixturePeople`, or restrict sign-in for unlisted people. Other
compositions and conformance suites continue to use the full fixture. The edge
still obtains identity details and fixture tokens through its generated session
client; the configuration supplies neither credentials nor permissions.

## The setup page

`/auth/setup` installs the run's solutions and grants their roles. It is
mounted only where the host serves `OfferService`, which the local authority
does and a hosted authority does not: the edge asks the host once, without a
credential, and a host answering `Unimplemented` gets a 404 for the path (no
install, grant or revoke is ever sent to it); an unreachable host is a 503 and
is asked again. It needs a session, and without one it redirects to sign-in.
Neither it nor the sign-in page may be framed (`X-Frame-Options: DENY`,
`Content-Security-Policy: frame-ancestors 'none'`), so another page, a
same-site one on another local port included, cannot overlay a click on it. The page is the same embedded
build as sign-in (`web/src/setup.tsx`). The edge writes into its data island
what the authority answers to the person's own session:

- `OfferService.ListOffers`: the solutions offered.
- `InstallationService.List`: their installations.
- For the reviewed one, `OfferService.ReviewOffer` (its roles, the operations
  each covers, the tools composed for those operations, the permission ceiling
  and the consent tuple) and `ListRoleGrants`.
- The organisation's fixture people, by id and email (never a sign-in token),
  and their teams.

Each change is a form posted back to `/auth/setup`: `install` (the consent
tuple, a fresh UUID `operationId`, the agent role, and the consent checkbox,
without which nothing is sent), `grant` and `revoke` (one role to `person:<id>`
or `team:<id>`). A post must carry this origin. The edge sends it through the
generated client with the person's bearer; the authority decides it. A refusal
is shown with the authority's reason. An install the authority did not confirm
is shown again with its exact request, so the retry is the same operation.

## The Setup tab's Connect face

A solution's Setup tab reads and changes its roles through the host's own
installation interface, so it is the same page locally and on a hosted
authority. The edge serves these procedures of `host.installation.v1` to the
signed-in person, over Connect, on this origin, at the paths the proto names:

| Path | Who the authority answers |
|---|---|
| `/host.installation.v1.InstallationService/List` | an administrator of the organization |
| `/host.installation.v1.InstallationService/ListHeld` | any member, for themselves: the installations they hold a role on (none is an empty list), and `composed`: the organization's installations of the modules that declare no roles, which a page names by when it consumes one through its binding |
| `/host.installation.v1.InstallationService/Review` | an administrator (the consent tuple) |
| `/host.installation.v1.InstallationService/ListRoleGrants` | an administrator, or the installation's admin-role holder |
| `/host.installation.v1.InstallationService/GrantRole` | the same |
| `/host.installation.v1.InstallationService/RevokeRole` | the same |
| `/host.installation.v1.OfferService/ListOffers` | an administrator |
| `/host.installation.v1.OfferService/ReviewOffer` | an administrator, with the consent tuple; a member holding a role on the solution's active installation, without it |

Each call is sent to the host through the generated client with the person's
own session and decided there; a refusal keeps the host's code and reason
(Connect's `permission_denied`, `unauthenticated`, …). Nothing else of the
package is served to a browser: `Install` and `Current` answer `unimplemented`,
and install stays on `/auth/setup`, behind its consent form.

A call is admitted only as Connect: a `POST` carrying `Connect-Protocol-Version: 1`
and `application/json` or `application/proto`. A form, a `text/plain` simple
request, gRPC-Web and a `GET` are refused before the host is asked, and no CORS
header is ever set, so another site's page is stopped at its preflight. A call
made with the session cookie must also carry this origin in `Origin`; a caller
presenting its bearer itself needs none. The page reads the organization to name
in each request from `/auth/session`.

### A page delegates a run (2026-10-28)

The face also serves two procedures of the authority's own interface, so a
person's page can delegate work that outlives their session to a module and read
that delegation back ([handbook proposal](https://github.com/obin-ai/handbook/blob/main/proposals/2026-10-28-a-person-delegates-a-run-from-the-page.md)):

| Path | What the edge requires before asking the authority |
|---|---|
| `/host.authority.v1.AuthorityService/Delegate` | a positive `ttl_seconds`: a delegation made from a page ends after the work it was made for |
| `/host.authority.v1.AuthorityService/GetDelegation` | no `actor`: a page reads as the grantor; a module's credential is the module's own read |

They are admitted, forwarded and refused exactly as above. The edge requires
`codefly.dev/authority@>=0.3.5`: an older host drops `ttl_seconds` as an unknown
field and would record a page's delegation as one that never ends. Every other procedure
of `AuthorityService` (`Issue`, `RevokeDelegation`, …) is served to no browser:
the edge routes these two paths by name, never the package.

Calls the edge routes to a module are refused in Connect's words when the caller
says it speaks Connect (a `Connect-Protocol-Version` header, or `?connect=v1` on a
GET) or gRPC, so a generated client keeps the reason (the hop does the same).
Every other caller, a REST or form caller included, keeps `{"error": reason}`.

## A page's module calls

A page reaches its modules at the path a hosted page does,
`POST /api/solutions/<alias>/proxy/_browser/<package.Service>/<Method>`, the
saas host's own. The edge takes the page from that path (a route alias, or
nothing: anything else under it is refused), names it to the authority's
`Issue` as `page_target` with its own workload credential as the actor
(`module-identity`), keys the held Work Context on it, and sends the module
the procedure and the Work Context alone. The authority issues through the
page's target's binding to the module when it declares one, the person
present on the page, and on the person's own access when it declares none.
A shell hands a page this path as its `moduleApiBase`, read from
`/auth/session`: each installation listed there carries the page route this
edge serves for its target (`moduleApiBase`, e.g.
`/api/solutions/org-directory/proxy/_browser`), so no shell spells the route.
