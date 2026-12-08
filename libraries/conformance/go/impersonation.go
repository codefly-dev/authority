package conformance

import (
	"context"
	"slices"
	"testing"

	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Impersonation is a session, or a capability issued to one, whose person is
// anyone but the person who authenticated. No host may offer it. The contract
// has no way to ask for it, so there is no request to refuse; what a host is
// held to is that its published contract adds none and that nothing a caller
// writes beside its bearer changes who the session is:
//   - the only calls answering a session are SignIn, Current, OpenRoleView and
//     OpenTeamCast, and each takes exactly the request fields the contract
//     defines, none of which names a person: a field added to one fails here
//     until it is reviewed and listed;
//   - a person-owned Issue names nobody (PersonSession carries no field);
//   - a header naming another person changes neither Current nor the owner of
//     what is issued.
//
// A role view and a cast are not impersonation: the person stays the caller
// (principalSuite.sessionsStayTheCallers), and they only narrow, or exchange
// the caller's own holdings for one team's.

// sessionOpeners are the calls of the session interface that answer a
// session, each with every field its request may carry. It is an allowlist:
// SignIn takes the caller's own credential, a view the caller's installation
// and roles, a cast a team, and none a person. A new call or a new field is
// refused until it is added here, by someone who checked it names nobody.
var sessionOpeners = map[string][]string{
	"SignIn":       {"fixture_token"},
	"Current":      {},
	"OpenRoleView": {"installation_id", "roles"},
	"OpenTeamCast": {"team_id"},
}

// claimedIdentityHeaders are headers a caller could write to name a person.
var claimedIdentityHeaders = []string{"x-person-id", "x-user-id", "x-impersonate", "x-act-as", "x-on-behalf-of", "x-forwarded-user", "x-original-user", "person-id", "sub"}

func (c *client) noImpersonation(t *testing.T, ctx context.Context, f Fixture) {
	c.run(t, f, "no call of the session interface opens a session as another person", func(t *testing.T, c *client, f Fixture) {
		for _, problem := range c.impersonationProblems() {
			t.Error(problem)
		}
		if f.AdminToken == "" || f.ViewerToken == "" {
			t.Fatal("required conformance fixture missing: two people, ViewerToken and AdminToken")
		}
		viewer := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": f.ViewerToken})
		other := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": f.AdminToken})
		if str(viewer, "person_id") == str(other, "person_id") {
			t.Fatal("required conformance fixture invalid: ViewerToken and AdminToken sign in the same person")
		}
		// The viewer's own bearer, with every header naming the other person.
		claiming := as(ctx, viewer)
		for _, header := range claimedIdentityHeaders {
			claiming = metadata.AppendToOutgoingContext(claiming, header, str(other, "person_id"))
		}
		current := c.must(t, claiming, "host.session.v1.SessionService", "Current", map[string]any{})
		if str(current, "person_id") != str(viewer, "person_id") || str(current, "session_id") != str(viewer, "session_id") {
			t.Fatalf("a header naming another person changed whose session Current answers: %v", current)
		}
		out := c.must(t, claiming, "host.authority.v1.AuthorityService", "Issue", map[string]any{"person": map[string]any{}, "audience": f.Audience})
		if owner := str(msg(out, "context"), "owner_principal_id"); owner != str(viewer, "person_id") {
			t.Fatalf("a header naming another person changed the owner of what was issued: %q, want the caller %q", owner, str(viewer, "person_id"))
		}
	})
}

// impersonationProblems names each way the published contract could open a
// session as another person.
func (c *client) impersonationProblems() []string {
	var problems []string
	d, err := c.files.FindDescriptorByName("host.session.v1.SessionService")
	if err != nil {
		return []string{"the published contract lacks host.session.v1.SessionService"}
	}
	methods := d.(protoreflect.ServiceDescriptor).Methods()
	for i := range methods.Len() {
		m := methods.Get(i)
		if m.Output().FullName() != "host.session.v1.Session" {
			continue
		}
		allowed, defined := sessionOpeners[string(m.Name())]
		if !defined {
			problems = append(problems, "host.session.v1.SessionService."+string(m.Name())+" answers a session and the contract defines no such call: no host may offer impersonation")
			continue
		}
		problems = append(problems, unlistedFields(m.Input(), allowed)...)
	}
	if person, err := c.files.FindDescriptorByName("host.authority.v1.PersonSession"); err == nil {
		if fields := person.(protoreflect.MessageDescriptor).Fields(); fields.Len() > 0 {
			problems = append(problems, "host.authority.v1.PersonSession carries a field ("+string(fields.Get(0).Name())+"): a person-owned Issue names nobody, the bearer decides")
		}
	}
	return problems
}

// unlistedFields names each field of a session-opening request the contract
// does not define for it.
func unlistedFields(request protoreflect.MessageDescriptor, allowed []string) []string {
	var problems []string
	fields := request.Fields()
	for i := range fields.Len() {
		if name := string(fields.Get(i).Name()); !slices.Contains(allowed, name) {
			problems = append(problems, string(request.FullName())+"."+name+" is a field the contract does not define on a call that answers a session: a session is the caller's own, and a new field is reviewed before it is allowed")
		}
	}
	return problems
}

// sessionsStayTheCallers holds a role view and a cast to the person who
// opened them: neither answers another person, and what each is issued is
// owned by the caller.
func (sp *principalSuite) sessionsStayTheCallers(t *testing.T) {
	t.Helper()
	f := sp.f
	A := f.A
	a := str(sp.ensure(t, f.Organization, A), "id")
	member := sp.person(t, f.Member)
	sp.grant(t, A, "user", member)
	defer sp.revoke(t, A, "user", member)
	sp.grant(t, A, "user", map[string]any{"team_id": f.Team})
	defer sp.revoke(t, A, "user", map[string]any{"team_id": f.Team})

	view, err := sp.c.call(sp.as(t, f.Member), "host.session.v1.SessionService", "OpenRoleView", map[string]any{"installation_id": a, "roles": []any{"user"}})
	if err != nil {
		t.Fatal(err)
	}
	sp.sessions["own-view"] = view
	cast, err := sp.cast(t, f.Admin, f.Team)
	if err != nil {
		t.Fatal(err)
	}
	for name, opened := range map[string]struct{ from, session string }{
		"a role view": {f.Member, "own-view"},
		"a cast":      {f.Admin, cast},
	} {
		caller := sp.personID(t, opened.from)
		current := sp.must(t)(sp.c.call(sp.as(t, opened.session), "host.session.v1.SessionService", "Current", nil))
		if str(current, "person_id") != caller {
			t.Fatalf("%s is the session of %q, want the person who opened it, %q", name, str(current, "person_id"), caller)
		}
		if owner := str(msg(sp.must(t)(sp.root(t, opened.session, A)), "context"), "owner_principal_id"); owner != caller {
			t.Fatalf("%s is issued a capability owned by %q, want the person who opened it, %q", name, owner, caller)
		}
	}
}
