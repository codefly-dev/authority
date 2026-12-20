# scenario

Permission scenarios on a real composition, from a plain `go test`: the
services a scenario needs, started by Codefly (the SDK's dependency stack),
behind the **real local authority** on its fixture. A test acts as a fixture
person by name and calls what a page calls, through the authority's edge and
hop. Every verdict and every result is the composition's own: the authority's
issuance, the hop's admission of the method, the module's handler, and each
onward hop it makes in turn. Nothing here decides, and nothing stands in for
the authority or for a module. No cluster is involved, ever.

```go
var composed *scenario.Composition

func TestMain(m *testing.M) {
	os.Exit(scenario.Main(m, &composed, scenario.Options{
		Anchor:  "playground/modules/notes-playground/services/scenarios",
		Install: []string{"notes"},
	}))
}

func TestWhoReadsTheNotes(t *testing.T) {
	composed.Check(t, scenario.Row{Name: "read the notes",
		Call: scenario.Call{Page: "notes", Procedure: "notes.v1.NotesService/List"},
		Want: scenario.Want{"dana": scenario.Allow, "carol": scenario.Allow, "bob": scenario.Deny("holds no role on notes")}})
}
```

## The pieces

- **A composition is one anchor service**: a service that never runs, whose
  `service-dependencies` are what the run starts; the test process stands
  where it would. It depends on `authority/edge` (http) and `authority/local`
  (grpc), and on whatever the scenarios call. A composition whose host is
  another service names it: `Options.Host` (for SaaS Accounts,
  `{saas, accounts, connect}`, dialled with gRPC, which its Connect endpoint
  answers) and `Options.Edge`; the anchor then depends on those. The host
  must serve the fixture sign-in. `Composition.Address(module, service,
  endpoint)` is the address the run delivered for any endpoint the anchor
  depends on. `Main` starts it once per test
  package and tears it down; `Options` says what the run leaves out, the
  workspace values of this run alone, what Codefly generates per naming scope
  before the start, and the solutions the organisation's administrator
  installs (with the consent the authority reviews). `Seated` keeps the
  fixture's people on the named targets alone, for the whole run: the host
  seats them again on every installation after each install and delivery, so
  the harness withdraws what came back after every install it makes and
  before every call. With no `Seated`, the people hold their roles on every
  module's own page too, and a run does not show that a module is reached
  through the product's role alone.
- **`As(t, "carol")`** signs a fixture person in at the edge by the fixture's
  own token for them, read from the host (`ListFixturePeople`), never written
  down. A call carries their session and nothing else, as a browser's does.
- **`NewSession(t, "carol")`** signs the person in again and leaves the
  session cached by `As` intact. Use both sessions to check revocation.
- **`person.AppAction(t, "items.list")`** submits an empty, same-origin
  POST for the selected app. The edge decides whether the action exists
  and whether the person may use it. Check the returned status and body.
- **`Grant` and `Revoke`** change a person's installation role through
  the administrator's session. Pair a temporary grant with a cleanup and
  check access again through the original session. Team membership is a
  separate change.
- **`Call`** is a page's call (`Page` + `"<package.Service>/<Method>"`: the
  edge names the page to the authority, which issues through the page's
  binding), a call on the person's own session (no page), or a route
  (`"GET /v1/…"`). `Stream` reads a streamed answer.
- **`Outcome`** is what became of it: `Allowed` (it answered), `Admitted` (the
  authority and the hop let it through and the method refused the request for
  a reason of its own: an argument, a record, a state), `Denied` (refused for
  who makes it; the reason is the caller's own words for it), `Unserved` (the
  composition serves no such call to anyone), `Failed` (no verdict: the module
  did not answer, a 5xx, unavailable, a fault, a timeout, or the authority
  reaching no decision; it satisfies no expectation, `Admit` included).
  `Person.Do` states the exact rule. `Value("a.0.b")` and `Text` read the
  answer.
- **`Check`** runs a table: `Row` × the people it names, each a subtest. An
  expectation is `Allow`, `Admit` or `Deny("part of the reason")`, with
  `.And(func(Outcome) error)` for what the answer must hold. A refusal that
  names no reason fails whatever was expected.
- **A person leaves a team, or joins one.** `composed.Leave(t, administrator,
  team, person)` takes a person out of a team on the host, as the
  organisation's administrator, and puts them back when the test ends;
  `composed.Join` is the reverse. From the host's next decision the person
  holds nothing through the team, so the call they made a moment ago is
  refused. It is the session interface's `RemoveFixtureTeamMember` and
  `AddFixtureTeamMember`, which a host run on its fixture serves (the local
  authority); on a host that does not, the scenario fails saying so.
- **A narrowed capability.** `person.Narrowed(scenario.Through{Module: page,
  Binding: "records"}, scopes...)` is the person holding, at the module the
  binding reaches, only the scopes asked for: a write held to named resources
  (`Scope.IDs`), say. Nothing is minted. Each call is the authority's own
  Issue, twice, as a module's backend obtains it: the person's capability
  addressed to the module, under their session, then that module's hop on it
  through the binding, asking for the scopes, under the workload credential
  the run attests for the anchor. The call is then sent to the hop's HTTP
  face (`Options.Hop`, `authority/hop/http` when empty) with that Work
  Context, as the edge sends a page's. So the anchor is a service of the
  module that hops, declares `module-identity` and depends on the hop's http
  endpoint. An ask the authority refuses is the call's answer (`Denied` with
  its reason; `Failed` when it decided nothing about the person). `Held(t)`
  reads the scopes the authority issued, each with the owner it is selected
  to, which is what a narrowing names. It is not a page's call: the hop's
  actor is the module's workload (kind `service`), where the edge's page hop
  is the person present (kind `page`), so a decision that admits only the
  person present refuses it. The edge takes no narrowing from a caller.
- **The outsider** is the administrator of another organisation, who holds no
  role on any installation of the composition's own: on the local authority's
  fixture, Zoë of Globex. `scenario.Cast` names the shipped fixture by seat
  (`Admin` dana, `User` carol, `None` bob, `Outsider` zoe), and
  `composed.Outsider(t)` reads her from the host instead (the one
  administrator of an organisation that is not the administrator's own) and
  signs her in. A module page is installed at every organisation by
  composition and the fixture seats Zoë as its admin at Globex, so she calls
  the same page on her own seat and is answered her own organisation's rows;
  a solution she installs herself (`composed.Install(t, scenario.Cast.Outsider, "wiki")`).
  Two helpers hold a suite to tenant isolation:

  ```go
  // Each reads their own organisation's rows and none of the other's: both
  // ways, and only against rows that are really there.
  composed.Isolated(t, "list the notes", scenario.Call{Page: "notes", Procedure: "notes.v1.NotesService/List"},
  	scenario.Own{scenario.Cast.Admin: {danasNote}, scenario.Cast.Outsider: {zoesNote}})

  // Naming Acme's row, Zoë is refused or told it does not exist; never answered.
  composed.Check(t, scenario.Row{Name: "read Acme's note", Call: scenario.Call{Page: "notes", Procedure: "notes.v1.NotesService/Get", Request: map[string]string{"id": danasNote}},
  	Want: scenario.Want{scenario.Cast.Admin: scenario.Allow, scenario.Cast.Outsider: scenario.Withheld}})
  ```

  `Isolated` fails a read that is refused or answers nothing, and a table
  whose people are all of one organisation: neither shows isolation.
  `Withheld` is a refusal for who calls or the method's own Connect
  `not_found`; an answer, a refusal for another reason, an unserved call and
  a failure do not satisfy it. `Holds` and `HoldsNone` say what an answer
  carries, for `.And`. `Options.Administrator`, when omitted, is the one
  administrator of the organisation the fixture lists first, so Zoë never
  makes the setup ambiguous.
- **`PlanRows`** turns a product's role plan
  (`authority-core/go/roleplan`) into rows, so nothing is listed by hand:
  every procedure the plan's rows cover at the modules the page binds (read
  from their published contracts, `Published`), called as the admin, the user
  and a member with no role, and held to the plan's verdict: let through, or
  refused by the decision the plan names (no role on the product, the method
  policy naming the permission that is unmet, nothing held through the
  binding), so a refusal for another cause fails the row. A procedure open to
  any checked caller is called as each seat too: the member with no role is
  issued nothing from the page and is refused for it. This holds the
  plan's first hop to the real audience, which the plan's stand-in for it
  cannot: its real method policy, whether it checks owners, which kinds it
  shares, and that the composition routes the procedure at all. What a call
  does onward needs a real request, which a scenario's own rows give.

## What it costs

A start is the composition's own (one to three minutes for a dozen services
with their stores, on a laptop; a first start also builds them). The
scenarios are HTTP calls: a few hundred derived rows run in about a second.
One composition serves a whole test package.

## What it cannot see

A host other than the local authority (the fixture's people and the sign-in
by fixture token are its own); anything outside the composition, which a
scenario stubs only where the module that calls it lets a composition
configure a stand-in (a model gateway's recorded provider turns).

It builds on core's `sdk.WithNamedPorts`, `sdk.WithPrepare` and
`sdk.WithExcludedWorkspaceConfigurations`; until the core release that
carries them, build it in a Go workspace that names a checkout of core.

For a positive call from a page, obtain its installed route with
`page, err := person.Page(ctx, target)`. Pass `page` and `page.BaseURL()` to
the module's generated Connect client constructor. The client carries the
fixture session only to a procedure on that route and returns redirects
without following them. Use `Person.Do` when the test needs the raw route,
refusal status or malformed input.
