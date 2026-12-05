import assert from "node:assert/strict";
import test from "node:test";
import { currentEdgeSession, edgeSignInLocation, endEdgeSession } from "../dist/edge-session.js";

test("reads the same-origin session, preserving the edge's installation and refusal", async (t) => {
  const answer = { personId: "a", organizationId: "b", roles: null, installations: [{ id: "i", target: "notes", moduleApiBase: "/page" }], refused: { articles: "denied" } };
  const signal = new AbortController().signal;
  t.mock.method(globalThis, "fetch", async (path, init) => {
    assert.equal(path, "/auth/session");
    assert.equal(init.credentials, "same-origin");
    assert.equal(init.cache, "no-store");
    assert.equal(init.signal, signal);
    return Response.json(answer);
  });
  assert.deepEqual(await currentEdgeSession(signal), { ...answer, roles: [] });
});

test("only an unauthenticated session requests sign-in", async t => {
  const responses = [new Response(null, { status: 401 }), Response.json({ error: "authority unavailable" }, { status: 503 }), Response.json({})];
  t.mock.method(globalThis, "fetch", async () => responses.shift());
  assert.equal(await currentEdgeSession(), null);
  await assert.rejects(currentEdgeSession(), /authority unavailable/);
  await assert.rejects(currentEdgeSession(), /without a person or organization/);
  assert.equal(edgeSignInLocation("/page", "?a=1&b=2"), "/auth/sign-in?return=%2Fpage%3Fa%3D1%26b%3D2");
});

test("ends the session at the edge and propagates an incomplete revocation", async t => {
  const responses = [new Response(null, { status: 204 }), Response.json({error: "revocation failed"}, { status: 503 })];
  t.mock.method(globalThis, "fetch", async (path, init) => {
    assert.equal(path, "/auth/sign-out");
    assert.equal(init.method, "POST");
    assert.equal(init.credentials, "same-origin");
    return responses.shift();
  });
  await endEdgeSession();
  await assert.rejects(endEdgeSession(), /revocation failed/);
});
