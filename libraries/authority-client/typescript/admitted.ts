/** What admitted a call, handed to the module so that no handler names a
 * permission. The Go library's admitted.go, reading for reading.
 *
 * The hop admits a call on its method's declaration and stamps, beside who the
 * call is for, everything the call holds with the selection each grant carries:
 * the whole kind, one owner's resources, or named resources (ADMITTED_KEY).
 * Verifier holds that stamp to the Work Context it authenticated, reads the
 * method's declaration from the table the module hands it, and hands the
 * handler an Admission: for what the method requires, and for what it carries,
 * which owners and which resources the call holds it on.
 *
 * A handler that must narrow a query reads admitted(identity).required() (the
 * owners the caller may see) or .carried() (how far the narrower of two
 * declared scopes reaches, content against metadata), and writes no kind and no
 * action. Admission was decided by the hop; nothing here decides it again.
 *
 * A module whose resources have owners, where a grant that selects no owner
 * must reach none of them, reads requiredOwnerSelected() and
 * carriedOwnerSelected() instead: each permission is cut to the grants that
 * select an owner before the permissions are combined, so a grant that selects
 * none lends nothing to one that does.
 *
 * testdata/stamps.json holds every reading here to Go's. */
import type { WorkContextV1 } from "./src/gen/host/authority/v1/work_context_pb.js";

/** What the admitted call holds, each grant with its selection: encodeGrants of
 * Identity.grants. Like every stamp key it is the hop's to write: a caller's is
 * stripped, and a module refuses one that is not what the authenticated Work
 * Context says. */
export const ADMITTED_KEY = "x-codefly-hop-admitted";
/** The action a fixture grant holds every action with. */
export const ANY_ACTION = "*";

/** One action on one resource kind, carried apart and never joined and
 * re-split: a kind is matched as it was declared. */
export interface Permission {
  readonly kind: string;
  readonly action: string;
}

/** One method's declaration (authority.hop.v1.Policy): every permission of
 * requires, or anyCheckedCaller and nothing. carries is what a call may
 * exercise beyond what it requires; no decision reads it. */
export interface Method {
  readonly anyCheckedCaller?: boolean;
  readonly requires?: readonly Permission[];
  readonly carries?: readonly Permission[];
}

/** One action on one resource kind as the call holds it, with its selection: no
 * owner and no resources is the whole kind; an owner alone is every resource
 * that owner holds; resources are named resources, of owner when it is set. An
 * action of ANY_ACTION holds every action. */
export interface Grant {
  readonly kind: string;
  readonly action: string;
  readonly owner: string;
  readonly resources: readonly string[];
}

/** One term of a Selection: every resource of owner, or the resources named, of
 * owner when it is set. No owner and no resources is the whole kind. */
export interface Named {
  readonly owner: string;
  readonly resources: readonly string[];
}

/** Strings in the order of their UTF-8 bytes, which Go sorts by; the default
 * sort orders UTF-16 units, which differs past the surrogates. */
const bytewise = (a: string, b: string): number => Buffer.compare(Buffer.from(a), Buffer.from(b));

function compareGrants(a: Grant, b: Grant): number {
  for (const [x, y] of [[a.kind, b.kind], [a.action, b.action], [a.owner, b.owner]]) {
    const c = bytewise(x, y);
    if (c !== 0) return c;
  }
  for (let i = 0; i < Math.min(a.resources.length, b.resources.length); i++) {
    const c = bytewise(a.resources[i], b.resources[i]);
    if (c !== 0) return c;
  }
  return a.resources.length - b.resources.length;
}

/** Each grant once, its ids sorted and each once, the grants sorted by kind,
 * action, owner, then ids. */
function canonical(grants: readonly Grant[]): Grant[] {
  const sorted = grants
    .map(g => ({ kind: g.kind, action: g.action, owner: g.owner, resources: [...new Set(g.resources)].sort(bytewise) }))
    .sort(compareGrants);
  return sorted.filter((g, i) => i === 0 || compareGrants(sorted[i - 1], g) !== 0);
}

/** What a Work Context holds once every actor has narrowed it: the last actor's
 * granted scopes, which the authority attenuated from each hop before it, or
 * the owner's authority scopes when no one acts for them. One grant per action,
 * canonical, so the hop and the module derive the same value. */
export function grantsHeld(context: WorkContextV1): readonly Grant[] {
  const scopes = context.actorChain.at(-1)?.grantedScopes ?? context.authorityScopes;
  return Object.freeze(canonical(scopes.flatMap(scope => scope.actions.map(action => (
    { kind: scope.resourceKind, action, owner: scope.resourceOwnerId, resources: scope.resourceIds }
  )))).map(g => Object.freeze({ ...g, resources: Object.freeze(g.resources) })));
}

/** ADMITTED_KEY's value: unpadded base64url of a JSON array with one
 * [kind, action, owner, [resource ids]] entry per grant, canonical, in the
 * bytes Go's encoding/json writes (no spaces; <, >, &, U+2028 and U+2029
 * escaped), because a stamp is held to this value byte for byte. */
export function encodeGrants(grants: readonly Grant[]): string {
  const escapes: Record<string, string> = { "<": "\\u003c", ">": "\\u003e", "&": "\\u0026", "\u2028": "\\u2028", "\u2029": "\\u2029" };
  const raw = JSON.stringify(canonical(grants).map(g => [g.kind, g.action, g.owner, g.resources]))
    .replace(/[<>&\u2028\u2029]/g, c => escapes[c]);
  return Buffer.from(raw, "utf8").toString("base64url");
}

/** Decode ADMITTED_KEY's value, or throw. It authenticates nothing: a module
 * reads admitted, which the Verifier established. */
export function grantsOf(value: string): Grant[] {
  const malformed = (): Error => new Error("hop: the admission stamp is malformed");
  // The header has one spelling, canonical unpadded base64url: no white
  // space, no line break, zero in the unused bits.
  const text = value;
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) throw malformed();
  let entries: unknown;
  try {
    const raw = Buffer.from(text, "base64url");
    if (raw.toString("base64url") !== text) throw malformed();
    entries = JSON.parse(raw.toString("utf8"));
  } catch {
    throw malformed();
  }
  if (entries === null) return [];
  if (!Array.isArray(entries)) throw malformed();
  const textOf = (field: unknown): string => {
    if (field === null) return "";
    if (typeof field !== "string") throw malformed();
    return field;
  };
  return entries.map(entry => {
    if (!Array.isArray(entry) || entry.length !== 4) throw malformed();
    const ids: unknown = entry[3] === null ? [] : entry[3];
    if (!Array.isArray(ids)) throw malformed();
    return { kind: textOf(entry[0]), action: textOf(entry[1]), owner: textOf(entry[2]), resources: ids.map(textOf) };
  });
}

/** How far a call reaches for what its method declares: the union of its
 * terms. A Selection of no terms reaches nothing.
 *
 * A term is lent when the call holds the declaration there only with the help
 * of a grant that selects no owner: the term of two permissions held together,
 * one on an owner and the other on the whole kind, names the owner and is
 * lent. ownerSelected drops it. Terms a caller builds are not. */
export class Selection {
  readonly #terms: readonly Named[];
  readonly #lent: readonly boolean[];

  constructor(terms: readonly Named[] = [], lent: readonly boolean[] = []) {
    this.#terms = terms.map(t => Object.freeze({ owner: t.owner, resources: Object.freeze([...t.resources]) }));
    this.#lent = this.#terms.map((_, i) => lent.length === terms.length && lent[i] === true);
  }

  /** Whether the selection reaches nothing. */
  empty(): boolean { return this.#terms.length === 0; }

  /** Whether the call holds the declaration on the whole kind, with no owner
   * selected. A module whose resources have owners decides for itself whether
   * an unselected grant reaches them; ownerSelected drops it. */
  whole(): boolean { return this.#terms.some(t => t.owner === "" && t.resources.length === 0); }

  /** The owners whose every resource the call reaches, sorted: what a list
   * narrows its query to. Never undefined, so "no owner" is never read as "no
   * filter". */
  owners(): string[] {
    return [...new Set(this.#terms.filter(t => t.owner !== "" && t.resources.length === 0).map(t => t.owner))].sort(bytewise);
  }

  /** The terms that name resources, for a module that honours them. */
  named(): Named[] {
    return this.#terms.filter(t => t.resources.length > 0).map(t => ({ owner: t.owner, resources: [...t.resources] }));
  }

  /** The selection as the grants that select an owner hold it: what a module
   * reads when a grant that selects no owner must reach none of its owned
   * resources. Such a grant is dropped, and so is what it lent: where a method
   * declares several permissions, the selection reaches an owner's resources
   * only where every one of them is held by a grant that selects that owner. It
   * is each permission cut to its owner-selected grants and then combined,
   * never the combination cut afterwards. */
  ownerSelected(): Selection { return new Selection(this.#terms.filter((t, i) => t.owner !== "" && !this.#lent[i])); }

  /** Whether the selection reaches the resource id that owner holds, as the
   * module's own record names them. An empty id asks for every resource of that
   * owner, which named resources never cover; a term naming an owner covers
   * only that owner. */
  allows(owner: string, id: string): boolean {
    return this.#terms.some(t => (t.owner === "" || t.owner === owner) &&
      (t.resources.length === 0 || (id !== "" && t.resources.includes(id))));
  }

  /** The selection both this and other reach: term by term, the owner both
   * name (a term naming none covers every owner) and the resources both name. A
   * term one side holds on an owner and the other on none is lent. */
  both(other: Selection): Selection {
    const out: Named[] = [], lent: boolean[] = [];
    for (const [i, x] of this.#terms.entries()) {
      for (const [j, y] of other.#terms.entries()) {
        if (x.owner !== "" && y.owner !== "" && x.owner !== y.owner) continue;
        const owner = x.owner !== "" ? x.owner : y.owner;
        let resources: readonly string[];
        if (x.resources.length === 0) resources = y.resources;
        else if (y.resources.length === 0) resources = x.resources;
        else {
          resources = x.resources.filter(id => y.resources.includes(id));
          if (resources.length === 0) continue;
        }
        const same = (have: Named): boolean => have.owner === owner && have.resources.length === resources.length &&
          have.resources.every((id, i) => id === resources[i]);
        const borrowed = this.#lent[i] || other.#lent[j] || x.owner === "" || y.owner === "";
        // The same term reached twice is lent only if it is lent both ways.
        const at = out.findIndex(same);
        if (at >= 0) lent[at] = lent[at] && borrowed;
        else {
          out.push({ owner, resources });
          lent.push(borrowed);
        }
      }
    }
    return new Selection(out, lent);
  }
}

/** One permission a method declares and how far the call holds it. carried is
 * true for what the method carries rather than requires. */
export interface Held {
  readonly permission: Permission;
  readonly carried: boolean;
  readonly selection: Selection;
}

/** What admitted one call: the method (the procedure, or the HTTP request, the
 * call was admitted on), what it declares, and how far the call holds each
 * permission of that declaration.
 *
 * declared is false when the module declares nothing for the method that this
 * verifier could read; nothing is then selected. anyCheckedCaller is the
 * method's declaration that it requires nothing: the call was admitted as a
 * checked caller, on no scope at all. stamped is false only for the admission
 * admitted() answers when the hop stamped none. */
export class Admission {
  readonly #held: readonly Held[];

  constructor(readonly method: string = "", readonly declared: boolean = false, readonly anyCheckedCaller: boolean = false,
              held: readonly Held[] = [], readonly stamped: boolean = true) {
    this.#held = Object.freeze(held.map(h => Object.freeze({ ...h, permission: Object.freeze({ ...h.permission }) })));
    Object.freeze(this);
  }

  /** How far the call holds everything the method requires: the intersection,
   * across the required permissions, of where each is held, owner by owner and,
   * for named resources, id by id. It is the whole kind only when every
   * required permission is held on the whole kind, and nothing when one of them
   * is held nowhere. A grant that selects no owner holds its permission on
   * every owner, so a permission held on the whole kind and another held on one
   * owner read as that owner here; a module where such a grant must reach no
   * owned resource reads requiredOwnerSelected. A method that requires nothing
   * selects nothing. When a method requires permissions of different kinds on
   * named resources, read each. */
  required(): Selection { return this.#all(false); }

  /** required for a module whose resources have owners: the owners, and the
   * resources named within an owner, on which every permission the method
   * requires is held by a grant that selects that owner. Each required
   * permission is cut to its owner-selected grants before they are combined, so
   * a write held on no owner beside a read held on one installation reaches
   * nothing. It is required().ownerSelected(), under the name a handler should
   * write. */
  requiredOwnerSelected(): Selection { return this.required().ownerSelected(); }

  /** carried for a module whose resources have owners: where every permission
   * the method carries and every permission it requires is held by a grant that
   * selects that owner. It is carried().ownerSelected(). */
  carriedOwnerSelected(): Selection { return this.carried().ownerSelected(); }

  /** How far the call holds everything the method carries, within what it
   * requires: the narrower of two declared scopes, such as content within
   * metadata. Empty when the call holds only what the method requires. */
  carried(): Selection {
    if (!this.#held.some(h => h.carried)) return new Selection();
    const carried = this.#all(true);
    return this.#held.some(h => !h.carried) ? this.#all(false).both(carried) : carried;
  }

  /** Whether this is a call the hop refuses: every permission the method
   * requires is held, and no owner is common to them all, so the call holds
   * them together on nothing. A grant that selects no owner holds its
   * permission on every owner; only owners are compared, never the resources
   * named within one. A hop of this contract forwards no such call, so a
   * handler reads true only behind a hop older than it, and required reaches
   * nothing either way. */
  apart(): boolean {
    let common: Set<string> | undefined;
    for (const h of this.#held) {
      if (h.carried) continue;
      if (h.selection.empty()) return false;
      const owners = new Set([...h.selection.owners(), ...h.selection.named().map(n => n.owner)]);
      if (h.selection.whole() || owners.has("")) continue;
      common = common === undefined ? owners : new Set([...common].filter(owner => owners.has(owner)));
    }
    return common !== undefined && common.size === 0;
  }

  /** Every permission the method declares with its own selection, for the
   * method that carries more than one thing. The permissions are the
   * declaration's; a handler still writes none. */
  each(): readonly Held[] { return this.#held; }

  #all(carried: boolean): Selection {
    let out: Selection | undefined;
    for (const h of this.#held) {
      if (h.carried === carried) out = out === undefined ? h.selection : out.both(h.selection);
    }
    return out ?? new Selection();
  }
}

/** What admitted() answers for a call the hop stamped no admission on: it
 * selects nothing, so a handler that narrows reaches nothing. */
const NOTHING = new Admission("", false, false, [], false);

/** What admitted the call Verifier authenticated, for a handler to narrow by.
 * For a call the hop stamped no admission on (a hop older than this contract),
 * and for no identity at all, it answers an admission that selects nothing,
 * with stamped false; identity.admitted is then undefined. Never read an absent
 * admission as "no filter". */
export function admitted(identity: { readonly admitted?: Admission } | undefined | null): Admission {
  return identity?.admitted ?? NOTHING;
}

/** Read grants against one method's declaration: for each permission the
 * method requires or carries, the selection of every grant that holds it. It is
 * what the Verifier hands a handler; a test of a module's own narrowing builds
 * one the same way. */
export function admissionOf(declared: Method, method: string, grants: readonly Grant[]): Admission {
  const any = declared.anyCheckedCaller === true, requires = declared.requires ?? [], carries = declared.carries ?? [];
  // A declaration that says two things was refused by the hop; it is never
  // read as one of them here.
  if (any && requires.length + carries.length > 0) return new Admission(method, false, any);
  const held: Held[] = [], seen = new Set<string>(), all = canonical(grants);
  // What a method requires is read first: a permission it also lists as
  // carried is required.
  for (const [carried, permissions] of [[false, requires], [true, carries]] as const) {
    for (const p of permissions) {
      const key = JSON.stringify([p.kind, p.action]);
      if (seen.has(key)) continue;
      seen.add(key);
      held.push({
        permission: { kind: p.kind, action: p.action }, carried,
        selection: new Selection(all.filter(g => g.kind === p.kind && (g.action === p.action || g.action === ANY_ACTION))
          .map(g => ({ owner: g.owner, resources: g.resources }))),
      });
    }
  }
  const name = (h: Held): string => `${h.permission.kind}:${h.permission.action}`;
  // Array.prototype.sort is stable, as Go's SortStableFunc is.
  held.sort((x, y) => x.carried !== y.carried ? (y.carried ? -1 : 1) : bytewise(name(x), name(y)));
  return new Admission(method, any || requires.length > 0, any, held);
}

/** What the module declares for method: an exact entry of the table it handed
 * over, keyed "/package.Service/Method" or, for an HTTP route,
 * "<VERB> <template>", or the one route template an HTTP request is an instance
 * of. A method the table does not hold declares nothing. */
export function declaration(declared: Readonly<Record<string, Method>> | undefined, method: string): Method {
  const table = declared ?? {};
  if (Object.hasOwn(table, method)) return table[method];
  const space = method.indexOf(" ");
  if (space < 0 || !method.startsWith("/", space + 1)) return {};
  const verb = method.slice(0, space), path = method.slice(space + 1);
  const found = Object.keys(table).filter(route => {
    const cut = route.indexOf(" ");
    return cut >= 0 && route.slice(0, cut) === verb && routeMatches(route.slice(cut + 1), path);
  });
  // Two templates matching one request is the ambiguity the authority refuses;
  // it selects nothing here.
  return found.length === 1 ? table[found[0]] : {};
}

/** Go's routing.CanonicalPath: rooted, no dot segment, no repeated or trailing
 * separator, no backslash and no escape. */
function canonicalPath(path: string): boolean {
  if (!path.startsWith("/") || path.includes("\\") || path.includes("%")) return false;
  return path === "/" || path.split("/").slice(1).every(segment => segment !== "" && segment !== "." && segment !== "..");
}

/** Go's routing.MaxTemplateLength, in bytes. */
export const MAX_TEMPLATE_LENGTH = 1024;
const IDENTIFIER_PATH = /^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$/;

interface Template {
  /** Each segment: its literal text, or a variable. */
  readonly segments: readonly { readonly literal: string; readonly variable: boolean }[];
  /** Whether the last segment is {name=**}. */
  readonly spanning: boolean;
  /** The ":literal" after a last segment that is a variable, with its colon. */
  readonly verb: string;
}

function checkLiteral(literal: string): string | undefined {
  if (literal === "") return "an empty segment: a template has no repeated or trailing separator";
  if (literal === "." || literal === "..") return "a dot segment matches no canonical path";
  if (literal.includes("%") || literal.includes("\\")) return `literal ${JSON.stringify(literal)} holds an escape or a backslash, which no canonical path does`;
  return undefined;
}

/** Go's routing.parseTemplate: the template, or the reason it is outside the
 * grammar. The grammar, strictly:
 *
 *     template = "/" | segment { segment } [ verb ]
 *     segment  = "/" literal | "/" "{" name "}"
 *     last     = "/" "{" name "=**}"       (in place of the last segment)
 *     verb     = ":" literal               (after a last segment that is a variable)
 *
 * A variable is a whole segment. Two variables in one segment, a literal
 * before a variable, a literal after one other than the last segment's verb,
 * {name=**} anywhere but last, any other pattern in braces, an empty or dot
 * segment and a trailing separator are refused: none is a shape a route needs,
 * and matching is then one pass with no backtracking. */
function parseTemplate(text: string): Template | string {
  if (Buffer.byteLength(text, "utf8") > MAX_TEMPLATE_LENGTH) return `a route template is at most ${MAX_TEMPLATE_LENGTH} bytes`;
  if (!text.startsWith("/")) return 'a route template begins with "/"';
  if (text === "/") return { segments: [{ literal: "", variable: false }], spanning: false, verb: "" };
  const segments: { literal: string; variable: boolean }[] = [];
  let spanning = false, verb = "";
  const parts = text.slice(1).split("/");
  for (let n = 0; n < parts.length; n++) {
    const part = parts[n], last = n === parts.length - 1, quoted = JSON.stringify(part);
    if (!part.includes("{") && !part.includes("}")) {
      const reason = checkLiteral(part);
      if (reason) return reason;
      segments.push({ literal: part, variable: false });
      continue;
    }
    const closing = part.indexOf("}");
    if (part[0] !== "{" || closing < 0) return `segment ${quoted}: a variable is a whole segment`;
    let name = part.slice(1, closing);
    const tail = part.slice(closing + 1);
    if (name.endsWith("=**")) {
      if (!last) return `segment ${quoted}: {name=**} is the last segment of a template or no part of it`;
      name = name.slice(0, -3);
      spanning = true;
    }
    if (!IDENTIFIER_PATH.test(name)) return `segment ${quoted}: a variable is {name} or, last, {name=**}; no other pattern is read`;
    if (tail !== "") {
      if (!last || tail[0] !== ":") return `segment ${quoted}: nothing follows a variable in its segment but the ":verb" that ends a template`;
      if (tail.includes("{") || tail.includes("}")) return `segment ${quoted}: a segment holds one variable`;
      const reason = checkLiteral(tail.slice(1));
      if (reason) return reason;
      verb = tail;
    }
    segments.push({ literal: "", variable: true });
  }
  return { segments, spanning, verb };
}

/** Go's routing.CheckTemplate: undefined for a route template inside the
 * grammar, otherwise what puts it outside. A template it refuses matches
 * nothing. */
export function checkTemplate(template: string): string | undefined {
  const parsed = parseTemplate(template);
  return typeof parsed === "string" ? parsed : undefined;
}

/** Go's routing.CheckRoute: checkTemplate for a declared HTTP route
 * "<VERB> <template>". A full procedure holds no space, is no route, and
 * answers undefined. */
export function checkRoute(method: string): string | undefined {
  const space = method.indexOf(" ");
  if (space < 0) return undefined;
  const verb = method.slice(0, space);
  if (!/^[A-Z]+$/.test(verb)) return `route ${JSON.stringify(method)} does not open with an HTTP verb in upper-case letters`;
  const reason = checkTemplate(method.slice(space + 1));
  return reason === undefined ? undefined : `route ${JSON.stringify(method)}: ${reason}`;
}

/** Hold a module's declaration table to the route grammar as it is loaded, or
 * throw naming the route: one outside the grammar matches no request, so the
 * method it was written for would read as undeclared on every call. */
export function checkDeclarations(declared: Readonly<Record<string, Method>> | undefined): void {
  for (const route of Object.keys(declared ?? {}).sort()) {
    const reason = checkRoute(route);
    if (reason !== undefined) throw new Error(`hop: the module's declarations name a route that is refused: ${reason}`);
  }
}

/** Go's routing.RouteMatches, the hop's own template matcher: whether the
 * canonical path is an instance of the template. A variable spans one or more
 * characters of one segment; a final {name=**} one or more of the rest of the
 * path. A template outside the grammar matches nothing. One pass: linear in
 * the template and the path. */
export function routeMatches(template: string, path: string): boolean {
  if (!canonicalPath(path)) return false;
  const parsed = parseTemplate(template);
  if (typeof parsed === "string") return false;
  const { segments, spanning, verb } = parsed;
  let got = path.slice(1).split("/");
  if (spanning) {
    if (got.length < segments.length) return false;
    got = [...got.slice(0, segments.length - 1), got.slice(segments.length - 1).join("/")];
  } else if (got.length !== segments.length) {
    return false;
  }
  return segments.every((segment, n) => {
    if (!segment.variable) return got[n] === segment.literal;
    if (n === segments.length - 1) return got[n].length > verb.length && got[n].endsWith(verb);
    return got[n] !== "";
  });
}
