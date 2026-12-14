import { admissionKeys, checkCall, Expired, proof, Replayed, signedBy, SKEW, type ReplayStore } from "./hop-call.js";
export { Expired, Replayed, LIFETIME, SKEW, PURPOSE } from "./hop-call.js";
export type { ReplayStore } from "./hop-call.js";
import { ADMITTED_KEY, admissionOf, checkDeclarations, declaration, encodeGrants, grantsHeld, type Admission, type Grant, type Method } from "./admitted.js";
export { ADMITTED_KEY, ANY_ACTION, Admission, Selection, admissionOf, admitted, checkRoute, checkTemplate, declaration, encodeGrants, grantsHeld, grantsOf, routeMatches } from "./admitted.js";
export type { Grant, Held, Method, Named, Permission } from "./admitted.js";
/** Work Context identity readers and method-bound, single-use hop admission.
 * Verifier consumes signed call nonces in a required durable shared ReplayStore.
 * authenticateToken alone authenticates identity, not admission. */
import { createHash, createPrivateKey, timingSafeEqual } from "node:crypto";
import { checkPublicKey, strictVerify } from "./ed25519-strict.js";
import { equals, fromBinary, toBinary } from "@bufbuild/protobuf";
import { createValidator } from "@bufbuild/protovalidate";
import type { KeysResponse } from "./src/gen/host/authority/v1/authority_pb.js";
import { WorkContextV1Schema, WorkScopeV1Schema, type WorkActorV1, type WorkContextV1, type WorkScopeV1 } from "./src/gen/host/authority/v1/work_context_pb.js";

/** Core's bounds: MaxTokenSize, DefaultSkew, MaxTTLCeiling. */
const MAX_TOKEN_BYTES = 32 * 1024, SKEW_SECONDS = 30, MAX_LIFETIME_SECONDS = 24 * 3600;
const validator = createValidator();
/** Core's conformance key: its private half is derivable from Core's public
 * source, so a key equal to it is refused whatever an authority publishes. */
const FIXTURE_PUBLIC = Buffer.from(createPrivateKey({
  key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), createHash("sha256").update("codefly work context conformance fixtures").digest()]),
  format: "der", type: "pkcs8",
}).export({ format: "jwk" }).x as string, "base64url");

export { Reason, Unauthenticated } from "./refusal.js";
import { Reason, Unauthenticated } from "./refusal.js";

/** The authority a module believes: its issuer and published keys, from Keys. */
export interface Trust {
  readonly issuer: string;
  /** Raw 32-byte Ed25519 public keys by key id. */
  readonly keys: ReadonlyMap<string, Uint8Array>;
  /** Unix milliseconds; Date.now when omitted. */
  readonly now?: () => number;
}

/** Trust from the authority interface's KeysResponse: Ed25519 Work Context
 * keys only (purpose "work-context", or none from a host older than the
 * purpose). The hop's admission keys are never among them. */
export function trustFromKeys(response: KeysResponse, now?: () => number): Trust {
  const keys = new Map<string, Uint8Array>();
  for (const key of response.keys) {
    if (key.algorithm !== "Ed25519" || (key.purpose !== "" && key.purpose !== "work-context")) continue;
    // A published key is checked where it enters (ed25519-strict): one key
    // of small order, off the curve or spelled a second way, and the set is
    // refused whole.
    if (!key.keyId || keys.has(key.keyId) || checkPublicKey(key.publicKey) !== undefined) {
      throw new Unauthenticated(Reason.InvalidKey);
    }
    keys.set(key.keyId, Uint8Array.from(key.publicKey));
  }
  if (!response.issuer || keys.size === 0) throw new Unauthenticated(Reason.InvalidKey);
  return { issuer: response.issuer, keys, now };
}

export interface Scope {
  readonly resourceKind: string;
  readonly actions: readonly string[];
  readonly resourceIds: readonly string[];
  /** The principal whose resources the scope selects; "" selects no owner. */
  readonly resourceOwnerId: string;
}

export interface Claims {
  readonly audience: string;
  readonly scopes: readonly Scope[];
  /** The authenticated claims, whole. */
  readonly context: WorkContextV1;
  /** Empty resourceID asks for the entire kind. Actions and IDs are literal. */
  allows(kind: string, action: string, resourceID?: string): boolean;
  /** allows for a resource owned by ownerID: an owner-selected grant covers it
   * only when it names that owner; allows names none, so it never does. */
  allowsOwned(kind: string, action: string, resourceID: string, ownerID: string): boolean;
}

/** Server-side request headers; repeated values must not be discarded. */
export type StampHeaders = Readonly<Record<string, string | readonly string[]>> | Iterable<readonly [string, string]>;

/** The claims of one Work Context, for this module (audience), or
 * Unauthenticated naming why they must not be believed.
 *
 * This is the one identity-only reader here, and identity is all it
 * establishes. It proves no hop admission: it does not check that a call was
 * admitted for the procedure it arrived on, consumes no single-use nonce, and
 * asks the authority nothing, so it checks no live revocation either. A
 * service admits a call with Verifier.verify.
 *
 * A caller holding a call's headers extracts the token the stamp's digest binds
 * with boundToken first. That is deliberately two calls (security review r164
 * R4): a reader taking headers reads as though it admitted the call, and it
 * does not. */
export function authenticateToken(token: string, audience: string, trust: Trust): Claims {
  if (!audience) throw new Unauthenticated(Reason.Configuration);
  // A Trust is a plain object, so this is where its keys enter: every one is
  // checked before any token is read under the set, as Go's AuthenticateToken
  // and Python's Trust do.
  for (const published of trust.keys.values()) {
    if (checkPublicKey(published) !== undefined) throw new Unauthenticated(Reason.InvalidKey);
  }
  if (token.length > MAX_TOKEN_BYTES || token.split(".").length !== 2) {
    throw new Unauthenticated(Reason.Malformed);
  }
  const [payloadSegment, signatureSegment] = token.split(".");
  const payload = decodeSegment(payloadSegment), signature = signatureSegment === "" ? new Uint8Array() : decodeSegment(signatureSegment);
  let context: WorkContextV1;
  try {
    context = fromBinary(WorkContextV1Schema, payload, { readUnknownFields: false });
  } catch {
    throw new Unauthenticated(Reason.Malformed);
  }
  const checked = validator.validate(WorkContextV1Schema, context);
  if (checked.kind !== "valid") {
    throw new Unauthenticated(Reason.Malformed);
  }
  const canonical = toBinary(WorkContextV1Schema, context);
  if (canonical.length !== payload.length || canonical.some((byte, index) => byte !== payload[index])) {
    throw new Unauthenticated(Reason.Malformed);
  }
  const notBefore = Number(context.notBeforeUnix), expires = Number(context.expiresAtUnix);
  // Core's checkWindowStated: both ends of the window are stated (zero is
  // absent, not 1970) before the lifetime subtracts them.
  if (notBefore === 0 || expires === 0) throw new Unauthenticated(Reason.Malformed);
  if (expires - notBefore > MAX_LIFETIME_SECONDS) throw new Unauthenticated(Reason.Lifetime);
  if (context.issuer !== trust.issuer) throw new Unauthenticated(Reason.Issuer);
  const raw = trust.keys.get(context.keyId);
  if (!raw) throw new Unauthenticated(Reason.UnknownKey);
  if (Buffer.from(raw).equals(FIXTURE_PUBLIC)) {
    throw new Unauthenticated(Reason.FixtureKey);
  }
  if (!strictVerify(raw, payload, signature)) {
    throw new Unauthenticated(Reason.Signature);
  }
  if (context.audience !== audience) throw new Unauthenticated(Reason.Audience);
  const now = (trust.now ?? Date.now)() / 1000;
  if (now + SKEW_SECONDS < notBefore) throw new Unauthenticated(Reason.NotYetValid);
  if (!(now - SKEW_SECONDS < expires)) throw new Unauthenticated(Reason.Expired);
  // Core's checkIssuedAt, after both ends of the window so a closed or unopened
  // window keeps its own reason: present (zero is absent), not before
  // not-before, before expiry, not after now + skew. Core gives these no
  // category of their own, so each is malformed.
  const issued = Number(context.issuedAtUnix);
  if (issued === 0 || issued < notBefore || !(issued < expires) || issued > now + SKEW_SECONDS) {
    throw new Unauthenticated(Reason.Malformed);
  }
  checkStructure(context);
  const effective = context.actorChain.at(-1)?.grantedScopes ?? context.authorityScopes;
  const scopes = Object.freeze(effective.map(scope => Object.freeze({
    resourceKind: scope.resourceKind,
    actions: Object.freeze([...scope.actions]),
    resourceIds: Object.freeze([...scope.resourceIds]),
    resourceOwnerId: scope.resourceOwnerId,
  })));
  const allowsOwned = (kind: string, action: string, resourceID: string, ownerID: string): boolean => {
    if (!kind || !action) return false;
    return scopes.some(scope => scope.resourceKind === kind && scope.actions.includes(action) &&
      (scope.resourceOwnerId === "" || scope.resourceOwnerId === ownerID) &&
      (scope.resourceIds.length === 0 || (resourceID !== "" && scope.resourceIds.includes(resourceID))));
  };
  return Object.freeze({
    audience: context.audience,
    scopes,
    context,
    allows(kind: string, action: string, resourceID = ""): boolean {
      return allowsOwned(kind, action, resourceID, "");
    },
    allowsOwned,
  });
}

/** Core's ScopeContained: per action, a whole-kind row covers it, or the child's
 * ids all lie within the rows of that kind holding the action. A row naming an
 * owner covers only a child naming the same owner. */
export function scopeContained(child: WorkScopeV1, parents: readonly WorkScopeV1[]): boolean {
  if (!parents.some(p => p.resourceKind === child.resourceKind)) return false;
  for (const action of child.actions) {
    const rows = parents.filter(p => p.resourceKind === child.resourceKind && p.actions.includes(action) &&
      (p.resourceOwnerId === "" || p.resourceOwnerId === child.resourceOwnerId));
    if (rows.some(p => p.resourceIds.length === 0)) continue;
    const ids = new Set(rows.flatMap(p => p.resourceIds));
    if (child.resourceIds.length === 0 || child.resourceIds.some(id => !ids.has(id))) return false;
  }
  return true;
}

function identityKey(context: WorkContextV1, hop?: WorkActorV1): string {
  return JSON.stringify(hop
    ? [hop.principalId, hop.principalKind, hop.agentId ?? "", hop.organizationId || context.organizationId || ""]
    : [context.ownerPrincipalId, context.ownerPrincipalKind ?? "", context.ownerAgentId ?? "", context.organizationId ?? ""]);
}

/** Core's checkStructure: every hop attenuates the one before it, and a grant
 * hop elevates exactly the hop it names, for one action on one resource. */
function checkStructure(context: WorkContextV1): void {
  const grant = context.grantHop, chain = context.actorChain;
  let effective = context.authorityScopes;
  chain.forEach((hop, index) => {
    const elevated = grant !== undefined && index === chain.length - 1;
    if (!elevated && !hop.grantedScopes.every(scope => scopeContained(scope, effective))) {
      throw new Unauthenticated(Reason.Attenuation);
    }
    effective = hop.grantedScopes;
  });
  if (grant === undefined) return;
  const name = grant.grantId;
  if (chain.length === 0) throw new Unauthenticated(Reason.Grant);
  if (context.parentSessionId === undefined) throw new Unauthenticated(Reason.Grant);
  if (context.replayPolicy !== "single-use") throw new Unauthenticated(Reason.Grant);
  const scope = grant.grantedScope;
  if (!scope || scope.actions.length !== 1 || scope.resourceIds.length !== 1) {
    throw new Unauthenticated(Reason.Grant);
  }
  const last = chain[chain.length - 1];
  if (last.grantedScopes.length !== 1 || !equals(WorkScopeV1Schema, last.grantedScopes[0], scope)) {
    throw new Unauthenticated(Reason.Grant);
  }
  if (last.delegationId !== name) throw new Unauthenticated(Reason.Grant);
  const actor = chain.length > 1 ? identityKey(context, chain[chain.length - 2]) : identityKey(context);
  if (identityKey(context, last) !== actor) throw new Unauthenticated(Reason.Grant);
}

/** Extract one digest-bound token. This is not hop admission authentication:
 * checkCall and a shared ReplayStore establish that, normally via Verifier. */
export function boundToken(headers: StampHeaders): string {
  if (headers === null || typeof headers !== "object") {
    throw new Unauthenticated(Reason.Configuration);
  }
  const values = new Map<string, string[]>();
  const pairs = Symbol.iterator in Object(headers) ? headers as Iterable<readonly [string, string]> : Object.entries(headers);
  for (const [key, value] of pairs) {
    const name = key.toLowerCase();
    values.set(name, [...(values.get(name) ?? []), ...(typeof value === "string" ? [value] : value)]);
  }
  const one = (key: string): string => { const v = values.get(key); return v?.length === 1 ? v[0] : ""; };
  const equal = (a: string, b: string): boolean => {
    const left = new TextEncoder().encode(a), right = new TextEncoder().encode(b);
    return left.length === right.length && timingSafeEqual(left, right);
  };
  const token = one("x-codefly-work-context");
  if (!token || values.get("x-codefly-hop-context")?.length !== 1) throw new Unauthenticated(Reason.StampToken);
  if (!equal(createHash("sha256").update(token).digest("hex"), one("x-codefly-hop-context"))) {
    throw new Unauthenticated(Reason.StampDigest);
  }
  return token;
}

function decodeSegment(segment: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) throw new Unauthenticated(Reason.Malformed);
  const decoded = Buffer.from(segment, "base64url");
  if (decoded.toString("base64url") !== segment) throw new Unauthenticated(Reason.Malformed);
  return new Uint8Array(decoded);
}

/** Who a call is for, read from the authenticated Work Context. */
export interface Identity {
  readonly owner: string;
  readonly ownerKind: string;
  readonly tenant: string;
  readonly actors: readonly string[];
  /** Kind-wide effective scopes, each "<kind>:<action>"; claims.allows answers resource-exact questions. */
  readonly scopes: readonly string[];
  readonly binding: string;
  readonly task: string;
  readonly expires: number;
  /** The authenticated Work Context, as forwarded. */
  readonly context: string;
  /** The refusal the hop allowed in warning mode; diagnostic, grants nothing. */
  readonly advisory: string;
  readonly claims: Claims;
  /** What the call holds once every actor narrowed it, each grant with its
   * selection: what the hop stamps as ADMITTED_KEY. */
  readonly grants: readonly Grant[];
  /** What admitted this call on its method, set by the Verifier for a call the
   * hop stamped an admission on; undefined when it stamped none. A handler
   * reads admitted(identity) instead of naming a permission. */
  readonly admitted?: Admission;
}

function flatten(scopes: readonly WorkScopeV1[]): string[] {
  const out: string[] = [];
  for (const scope of scopes) {
    if (scope.resourceIds.length > 0 || scope.resourceOwnerId !== "") continue;
    for (const action of scope.actions) if (!out.includes(`${scope.resourceKind}:${action}`)) out.push(`${scope.resourceKind}:${action}`);
  }
  return out;
}

/** The Go library's IdentityOf: the owner's authority narrowed by every actor's
 * grant (an actor granted nothing narrows to nothing); resource-limited scopes
 * are left out rather than widened. */
export function identityOf(context: WorkContextV1): Omit<Identity, "context" | "advisory" | "claims" | "admitted"> {
  let scopes = flatten(context.authorityScopes);
  for (const actor of context.actorChain) {
    const held = flatten(actor.grantedScopes);
    scopes = scopes.filter(scope => held.includes(scope));
  }
  return {
    owner: context.ownerPrincipalId, ownerKind: context.ownerPrincipalKind ?? "", tenant: context.tenantId,
    actors: context.actorChain.map(actor => actor.principalId), scopes,
    binding: context.operationBinding?.bindingId ?? "", task: context.taskId, expires: Number(context.expiresAtUnix),
    grants: grantsHeld(context),
  };
}

/** Opens the id of every synthetic identity and the root session of every
 * capability minted for one: the authority's reserved namespace. */
export const SYNTHETIC_PREFIX = "synthetic:";

/** Whether an authenticated context descends from a synthetic identity's mint:
 * an unattended test identity, no person. The authority answers the same beside
 * Issue and Check (CheckResponse.synthetic), which a caller asking it reads;
 * this is for a module that authenticated the context itself. The mark is the
 * root's session: a root carries it as its own sessionId and a hop keeps it as
 * its first actor's delegationId, while the hop's own sessionId is fresh, so
 * reading sessionId alone misses every hop. */
export function synthetic(context: WorkContextV1): boolean {
  if ((context.ownerPrincipalKind ?? "") !== "human") return false;
  const root = context.actorChain.length > 0 ? context.actorChain[0].delegationId ?? "" : context.sessionId;
  return root.startsWith(SYNTHETIC_PREFIX);
}

/** The authority interface's Keys, as its generated Connect client serves it. */
export interface KeySource {
  keys(request: object, options?: { timeoutMs?: number; signal?: AbortSignal }): Promise<KeysResponse>;
}

/** The Go verifier's key policy: re-read on an unknown key at most every 10 s and
 * when older than 5 min, on a read of its own bounded by 5 s; keys that cannot be
 * re-read are trusted no longer than 15 min. A stamp signed by no admission key
 * held waits for the read running, or starts one, at most once per SIGNER_RETRY
 * for every such stamp together (a stamp names no key id): a restarted hop signs
 * with its fresh key at once, and is admitted after one read instead of after
 * KEY_MAX_AGE. */
const KEY_RETRY_MS = 10_000, KEY_MAX_AGE_MS = 300_000, KEY_STALE_MS = 900_000, KEY_TIMEOUT_MS = 5_000;
const SIGNER_RETRY_MS = 10_000;
/** The hop's admission keys are held to shorter bounds than the Work Context
 * keys, as in Go, because a withdrawn one must stop admitting promptly: a stamp
 * or a readiness poll arriving when they were read more than ADMISSION_MAX_AGE
 * ago starts a re-read (at most every KEY_RETRY) and uses them while it runs,
 * so a key the authority withdrew stops admitting when that read lands; keys
 * the authority has not confirmed for ADMISSION_STALE admit nothing, the call
 * waiting for a read first. */
export const ADMISSION_MAX_AGE_MS = 10_000, ADMISSION_STALE_MS = 120_000;

/** What keysError reports, for the module's logs, while the authority's keys
 * read but publish no hop admission key: every call is refused as
 * keys_unavailable until the authority publishes its hop's key. */
export class NoAdmissionKeys extends Error {
  override name = "NoAdmissionKeys";
  constructor() { super("the authority's Keys publish no hop admission key (admission_keys), so no call can be admitted"); }
}

/** The one module-side entry point: authenticates every call the hop forwards.
 * Build it once at startup with the generated client of the authority interface
 * the module depends on; the keys, the Work Context's and the hop's admission
 * keys, are read through its Keys, never typed in. Without a replay store it
 * authenticates bare tokens only and admits no call. Construction never fails
 * on an authority that is not serving yet: calls are refused, with the reason,
 * until its keys are read.
 *
 * declarations is what each method the module serves declares, keyed
 * "/package.Service/Method" or, for an HTTP route, "<VERB> <template>": the
 * table identity.admitted is read over. Without it every method reads as
 * undeclared and selects nothing. */
export class Verifier {
  private trust?: Trust;
  /** The published hop admission keys, hex, read with trust. */
  private admission: string[] = [];
  private fetched = 0;
  private tried = Number.NEGATIVE_INFINITY;
  /** When a stamp under an admission key not held last started a read. */
  private signer = Number.NEGATIVE_INFINITY;
  private inflight?: Promise<void>;
  /** The last key-read failure, for the module's own logs; never sent to a caller. */
  keysError?: unknown;

  constructor(private readonly source: KeySource, private readonly audience: string,
              private readonly replay?: ReplayStore,
              private readonly now: () => number = Date.now, private readonly timeoutMs: number = KEY_TIMEOUT_MS,
              private readonly declarations?: Readonly<Record<string, Method>>) {
    if (!source || !audience) throw new Unauthenticated(Reason.Configuration);
    // Held to the route grammar as it is loaded (checkDeclarations).
    checkDeclarations(declarations);
    // A process-local store answers only for its own process: a captured
    // admission would replay once per replica, and a restart would forget every
    // reservation. Only the run named exactly "local" may use one.
    if (replay && process.env.CODEFLY__ENVIRONMENT !== "local" && replay.shared !== true) {
      throw new Unauthenticated(Reason.StoreNotShared);
    }
    void this.refresh();
  }

  /** Whether the keys this verifier needs are held, as Go's Ready reports it:
   * true from the first successful read and through failed re-reads inside the
   * 15-minute window; false before any read succeeded or once the keys are
   * stale. A verifier that admits calls (built with a replay store) also needs a
   * published hop admission key: keys that read but publish none, or a read
   * that sees the last one withdrawn, leave it unready, because every call
   * would be refused. A token-only verifier needs none. Readiness uses this,
   * never keysError.
   * It also starts the read a call would (keys missing or older than 5 min, or
   * no admission key published, at most every 10 s, never waiting), so an unready replica, which gets no calls,
   * recovers, and an idle one never goes stale. */
  ready(): boolean {
    const now = this.now();
    const unadmitting = this.replay !== undefined && this.admission.length === 0;
    // An admitting verifier keeps its admission keys no older than
    // ADMISSION_MAX_AGE, so a withdrawn one is dropped without traffic.
    const aged = this.replay !== undefined && now - this.fetched > ADMISSION_MAX_AGE_MS;
    if ((!this.trust || now - this.fetched > KEY_MAX_AGE_MS || unadmitting || aged) && !this.inflight && now - this.tried >= KEY_RETRY_MS) void this.refresh();
    return this.trust !== undefined && now - this.fetched <= KEY_STALE_MS && !unadmitting;
  }

  /** Who the call is for, or Unauthenticated naming why it is refused. The
   * admission is checked first, and its single-use nonce is reserved before the
   * keys are read. The reservation's in-flight hold ends when verify returns, so
   * it lasts to the admission's expiry plus the clock allowance; a handler whose
   * work follows uses admit, which holds it until that work has ended. */
  async verify(headers: StampHeaders, method: string): Promise<Identity> {
    const admission = await this.begin(headers, method);
    await admission.finish();
    return admission.identity;
  }

  /** verify that holds the single-use reservation until handler has settled,
   * however it settles. Call it as soon as the request's headers have arrived,
   * before its body is read. */
  async admit<T>(headers: StampHeaders, method: string, handler: (identity: Identity) => Promise<T>): Promise<T> {
    const admission = await this.begin(headers, method);
    try { return await handler(admission.identity); }
    finally { await admission.finish(); }
  }

  private async begin(headers: StampHeaders, method: string): Promise<{ identity: Identity; finish: () => Promise<void> }> {
    const pairs = [...(Symbol.iterator in Object(headers) ? headers as Iterable<readonly [string, string]> : Object.entries(headers))]
      .flatMap(([key, value]) => (typeof value === "string" ? [value] : [...value]).map(v => [key.toLowerCase(), v] as const));
    if (this.replay === undefined) {
      // A token-only verifier holds no replay store, so it can establish no
      // admission.
      throw new Unauthenticated(Reason.Configuration);
    }
    // The admission first, judged at arrival by the published hop admission
    // keys held: nothing signed for another procedure, another audience or
    // another token reaches the Work Context's key read or starts one.
    const arrival = this.now(), mark = performance.now();
    const call = checkCall(pairs, await this.admissionKey(pairs), method, this.audience, arrival);
    const finish = await this.reserve(call.nonce, call.expires + SKEW, arrival, mark);
    try {
      const token = boundToken(pairs);
      const id = await this.verifyToken(token);
      const stamped: Record<string, string> = {
        "x-codefly-hop-owner": id.owner, "x-codefly-hop-owner-kind": id.ownerKind, "x-codefly-hop-tenant": id.tenant,
        "x-codefly-hop-actors": id.actors.join(","), "x-codefly-hop-scopes": id.scopes.join(","),
        "x-codefly-hop-binding": id.binding, "x-codefly-hop-task": id.task, "x-codefly-hop-expires": id.expires > 0 ? String(id.expires) : "",
      };
      for (const [key, want] of Object.entries(stamped)) {
        const got = pairs.filter(([name]) => name === key).map(([, value]) => value);
        if (got.length > 1 || (got[0] ?? "") !== want) {
          throw new Unauthenticated(Reason.StampIdentity);
        }
      }
      // What the call holds is the token's too. A hop older than this key
      // stamps none, and the module is then handed no admission; one that is
      // stamped must be exactly what the authenticated claims hold.
      const held = pairs.filter(([name]) => name === ADMITTED_KEY).map(([, value]) => value);
      let admission: Admission | undefined;
      if (held.length > 0) {
        if (held.length !== 1 || held[0] !== encodeGrants(id.grants)) throw new Unauthenticated(Reason.StampIdentity);
        admission = admissionOf(declaration(this.declarations, method), method, id.grants);
      }
      // An admission carrying an advisory refusal is refused by checkCall, so an
      // admitted call never has one: diagnostic identity is never authority.
      return { identity: Object.freeze({ ...id, advisory: "", admitted: admission }), finish };
    } catch (error) {
      await finish();
      throw error;
    }
  }

  /** The published hop admission key the admission is signed by. It is judged
   * on the keys held, so a caller without an admission can neither drive the
   * authority's keys nor delay a genuine call's read: admission keys read more
   * than ADMISSION_MAX_AGE ago start a read for a well-formed admission only and
   * are used while it runs (a key the authority withdrew stops admitting when
   * it lands), and past ADMISSION_STALE a well-formed admission waits for it. When no trusted keys are held at all (never read, or
   * past KEY_STALE), or the last read published no admission key (the hop had
   * not registered yet), it starts one, at most every KEY_RETRY as readiness
   * does, and waits for it. A well-formed stamp signed by none of the keys held
   * may be a hop's that registered since the last read (a restarted gateway
   * signs with its fresh key at once, and KEY_MAX_AGE is five minutes away): it
   * waits for the read already running (readiness, keys past KEY_MAX_AGE,
   * another stamp's), which starts none, or else starts one, at most once per
   * SIGNER_RETRY for every such stamp together, and is judged again on what the
   * read published; still unknown, it is refused as stamp_proof. A flood of
   * stamps under unknown keys therefore costs one read per SIGNER_RETRY, and a
   * caller inside that window with no read running is refused on the keys held
   * without waiting. Only the stamp that started a read logs it and its
   * verdict, so a flood adds no log lines; no header, key or token is logged. */
  private async admissionKey(pairs: readonly (readonly [string, string])[]): Promise<string> {
    const now = this.now();
    const trusted = () => this.trust !== undefined && this.now() - this.fetched <= KEY_STALE_MS;
    const judgeable = () => trusted() && this.admission.length > 0;
    // Admission keys read more than ADMISSION_MAX_AGE ago are read again and
    // used while that read runs; past ADMISSION_STALE they are not used, and
    // the call waits for it. Only a well-formed admission starts or waits for
    // either: nothing else reaches the key read.
    const age = now - this.fetched;
    const aged = judgeable() && age > ADMISSION_MAX_AGE_MS && proof(pairs) !== undefined;
    if ((!judgeable() || aged) && !this.inflight && now - this.tried >= KEY_RETRY_MS) void this.refresh();
    if ((!judgeable() || (aged && age > ADMISSION_STALE_MS)) && this.inflight) await this.inflight;
    if (!trusted()) {
      if (this.keysError instanceof Unauthenticated && this.keysError.code === Reason.InvalidKey) throw new Unauthenticated(Reason.InvalidKey);
      throw new Unauthenticated(Reason.KeysUnavailable);
    }
    if (this.admission.length === 0) throw new Unauthenticated(Reason.KeysUnavailable);
    // Keys the authority could not confirm for ADMISSION_STALE admit nothing:
    // one of them may have been withdrawn since.
    if (this.now() - this.fetched > ADMISSION_STALE_MS) {
      throw new Unauthenticated(proof(pairs) === undefined ? Reason.StampProof : Reason.KeysUnavailable);
    }
    const key = signedBy(pairs, this.admission);
    if (key) return key;
    if (proof(pairs) === undefined) throw new Unauthenticated(Reason.StampProof);
    let read = this.inflight;
    const started = read === undefined;
    if (started) {
      const at = this.now();
      if (at - this.signer < SIGNER_RETRY_MS) throw new Unauthenticated(Reason.StampProof);
      this.signer = at;
      console.info("hop: a stamp is signed by no admission key held; re-reading the authority's published keys once",
        {audience: this.audience, heldAdmissionKeys: this.admission.length, nextRereadAfterMs: SIGNER_RETRY_MS});
      read = this.refresh();
    }
    await read;
    if (!trusted()) throw new Unauthenticated(Reason.KeysUnavailable);
    const reread = signedBy(pairs, this.admission);
    if (!reread) {
      if (started) {
        console.info("hop: after re-reading the published keys the stamp is still signed by no admission key; refused as stamp_proof",
          {audience: this.audience, heldAdmissionKeys: this.admission.length});
      }
      throw new Unauthenticated(Reason.StampProof);
    }
    return reread;
  }

  /** Consume the admission's nonce, retained to its expiry plus the clock
   * allowance at least, and answer the release that ends its in-flight hold. */
  private async reserve(nonce: string, until: number, arrival: number, mark: number): Promise<() => Promise<void>> {
    const store = this.replay!;
    const managed = typeof store.reserve === "function" && typeof store.finish === "function";
    try {
      if (managed) await store.reserve!(nonce, until);
      else await store.consume(nonce, until);
    } catch (error) {
      if (error instanceof Unauthenticated) throw error;
      throw new Unauthenticated(error instanceof Replayed ? Reason.StampReplayed : error instanceof Expired ? Reason.StampWindow : Reason.StampStore);
    }
    // A store without reserve keeps a nonce to its retention and may then evict
    // it. A consumption that only succeeded because that retention had passed
    // found an evicted nonce, not a new one: it is refused on the window, so a
    // second delivery never runs.
    if (!managed && arrival + (performance.now() - mark) >= until * 1000) throw new Unauthenticated(Reason.StampWindow);
    let released = false;
    return async () => {
      if (!managed || released) return;
      released = true;
      // A failed release keeps the reservation held: nothing reopens admission.
      try { await store.finish!(nonce); } catch { /* held */ }
    };
  }

  /** Authenticate a bare token with the stamped path's fail-closed key cache.
   * It establishes no admission: no method binding, no nonce consumption. */
  async verifyToken(token: string): Promise<Identity> {
    const claims = authenticateToken(token, this.audience, await this.trustFor(keyIdOf(token)));
    return Object.freeze({ ...identityOf(claims.context), context: token, claims, advisory: "" });
  }

  private async trustFor(keyId: string): Promise<Trust> {
    const now = this.now();
    const held = this.trust?.keys.has(keyId) ?? false;
    if ((!held || now - this.fetched > KEY_MAX_AGE_MS) && now - this.tried >= KEY_RETRY_MS) void this.refresh();
    // A key not held, or held keys past the stale window, cannot judge this call:
    // it waits for the read, which ends within the verifier's own timeout, so an
    // idle replica's first call is judged on fresh keys, not refused while they arrive.
    if ((!held || now - this.fetched > KEY_STALE_MS) && this.inflight) await this.inflight;
    if (!this.trust || this.now() - this.fetched > KEY_STALE_MS) {
      if (this.keysError instanceof Unauthenticated && this.keysError.code === Reason.InvalidKey) throw new Unauthenticated(Reason.InvalidKey);
      throw new Unauthenticated(Reason.KeysUnavailable);
    }
    return { ...this.trust, now: this.now };
  }

  /** One read at a time, on its own timeout: no caller's signal or failure delays
   * the next. The read ends at the timeout whether or not the source honours it,
   * so no waiting call and no later read is held by a source that never answers. */
  private refresh(): Promise<void> {
    if (this.inflight) return this.inflight;
    this.tried = this.now();
    const signal = AbortSignal.timeout(this.timeoutMs);
    const deadline = new Promise<never>((_, reject) => signal.addEventListener("abort", () => reject(signal.reason), { once: true }));
    this.inflight = Promise.race([this.source.keys({}, { timeoutMs: this.timeoutMs, signal }), deadline])
      .then(response => {
        const trust = trustFromKeys(response), admission = admissionKeys(response);
        this.trust = trust; this.admission = admission; this.fetched = this.now();
        this.keysError = this.replay && admission.length === 0 ? new NoAdmissionKeys() : undefined;
      })
      .catch(error => { this.keysError = error; })
      .finally(() => { this.inflight = undefined; });
    return this.inflight;
  }
}

function keyIdOf(token: string): string {
  if (token.length > MAX_TOKEN_BYTES) return "";
  try {
    return fromBinary(WorkContextV1Schema, Buffer.from(token.split(".")[0], "base64url")).keyId;
  } catch {
    return "";
  }
}
