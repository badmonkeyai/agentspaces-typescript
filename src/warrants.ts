/*
 * Copyright 2026 Bad Monkey, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/**
 * The warrants of a warranted group (SPEC §7.5a, v0.1.39 draft; srad/authorization.md phase 2, AZ-G-07, AZ-J-08):
 * the four built-in roles, the three postures, the permission grammar and its CBOR form, the reserved records
 * `RoleBook#v1` and `RoleGrant#v1` read strictly and signed under `aspace-warrants-v1`, the signer rules by standing,
 * the `aspace:roles` hint, and the judge a replica asks per entry. Ported from the Java reference
 * (`ai.badmonkey.agentspaces.api.warrants`, `space.warrants.WarrantsIndex`, `WarrantsAdmission`, `GroupWarrants`,
 * `JoinCredentials.provenDelegation`), decision for decision: standing rooted at the founder in chains of at most four,
 * officers listed in the book (D14), only peers sign (D21), the delegation expiry and the book's delegation keys
 * (D25), closed until the book arrives (D27) and the `warrants` space's own rule before it (D28).
 *
 * Four behaviours the owner accepted as built (srad/authorization.md D31, §10.8 items 1, 2, 4 and 5), the
 * same in Java and every client:
 *
 * 1. Only a forgery strikes. A book or grant in `warrants` that does not verify, names another group, or
 *    was written by a peer other than its signer can never count: it is dropped and counted `forged` (Java
 *    also strikes the writer; this client keeps no strikes). A record that verifies but whose signer has no
 *    standing yet, or that breaks a signer rule, is dropped and counted without a strike, because the grant
 *    giving the signer standing may still be on its way.
 * 2. A signer writes its own records. A `warrants` entry counts only when the record's `issuer` is the
 *    writing agent's peer; any other writer's copy is a forgery. Grants that travel by other hands ride the
 *    `aspace:roles` hint.
 * 3. Refusals are acknowledged until the warrants move. An entry refused on evidence that may be late is
 *    acknowledged in the digest, so partners stop re-offering it every round, and judged again when the
 *    index moves. A newer book is never fetched by entry id; it arrives by anti-entropy like any entry.
 * 4. A delegation is proved through `aspace:join`. A `delegation:<hash>` subject is proved by the delegated
 *    credential the peer presents to join (or a configured credential hint), never inside `aspace:roles`,
 *    which stays the vector-pinned array of grants; the expiry and the book's trusted keys (D25) apply at
 *    each judgement.
 *
 * A take or completion of an entry the replica does not hold yet is not judged (D50, 2026-12-11): the claim waits,
 * acknowledged like other late evidence (at most 8,192 entries, four claims each), and is judged by the entry's real
 * writer once its record arrives, so the owner's take of its own entry lands and a stranger's is still refused.
 *
 * A group that does not opt in never builds any of this: its frames, advertisements and records are those of a
 * legacy group, and it carries no capability hint. A warranted peer advertises `wire.authz=1`, as Java's
 * `GroupWarrants.prepare` does, so a warranted group's validator admits it.
 */

import { compare, toBase64Url, toHex, utf8 } from "./bytes.js";
import { CborValue, canonicalMap, dumps } from "./cbor.js";
import { cryptoPort } from "./crypto.js";
import { Identity, deriveId, instantIso } from "./identity.js";
import * as records from "./records.js";
import type { Kind, Schema } from "./records.js";
import * as social from "./social.js";
import * as wire from "./wire.js";

type Dict = { [key: string]: CborValue };

// ------------------------------------------------------------------ names (WarrantRules)

/** The reserved space a warranted group keeps its role books and grants in. */
export const SPACE = "warrants";
/** The self-advertisement hint a peer carries its own grants under. */
export const ROLES_HINT = "aspace:roles";
/** The capability hint every member of a warranted group advertises. */
export const AUTHZ_HINT = "wire.authz";
/** The value of {@link AUTHZ_HINT} this build implements. */
export const AUTHZ_HINT_VALUE = "1";
/** The label every book and grant signature is made under. */
export const SIGNING_LABEL = "aspace-warrants-v1";
/** The schema name of the reserved role book type. */
export const BOOK_TYPE = "ai.badmonkey.agentspaces.api.warrants.RoleBook#v1";
/** The schema name of the reserved role grant type. */
export const GRANT_TYPE = "ai.badmonkey.agentspaces.api.warrants.RoleGrant#v1";
/** The schema name of the space credential, the third reserved kind a bare permission never covers. */
export const CREDENTIAL_TYPE = "ai.badmonkey.agentspaces.space.replicated.SpaceCredential#v1";
/** The clock skew a grant's `notBefore` is judged with, the fabric's MAX_DRIFT. */
export const MAX_DRIFT_MILLIS = 10 * 60 * 1000;
/** A grant's lifetime when its signer names none; renewed daily. */
export const DEFAULT_GRANT_LIFETIME_MILLIS = 7 * 24 * 3600 * 1000;
/** The longest lifetime a grant may have. */
export const MAX_GRANT_LIFETIME_MILLIS = 30 * 24 * 3600 * 1000;
/**
 * WarrantRules.countsFor (srad/authorization.md D65; SPEC §7.5a, draft): whether a grant counts for an act. It does
 * when it is live on the judge's clock, or when it names at least one role and was live at the act's own time, an
 * instant strictly before `nowMillis`. A grant that names no role, a revocation, counts for no act whenever stamped;
 * an act with no stamp of its own (`actMillis` null or 0) is judged as it happens.
 */
export function countsFor(grant: RoleGrant, nowMillis: number, actMillis: number | null = null): boolean {
  if (grant.liveAt(nowMillis)) {
    return true;
  }
  return actMillis !== null && actMillis > 0 && actMillis < nowMillis && !grant.revokes && grant.liveAt(actMillis);
}
/** The write lease of a role book entry; renewed at two thirds. */
export const BOOK_LEASE_MILLIS = 365 * 24 * 3600 * 1000;
/** How often a signer renews each live grant it signed (D8). */
export const RENEW_EVERY_MILLIS = 24 * 3600 * 1000;
/** The longest chain of grants from the founder that gives standing. */
export const MAX_CHAIN = 4;
/** The most grants the roles hint carries. */
export const MAX_HINT_GRANTS = 4;
/** The most bytes the roles hint's decoded value holds. */
export const MAX_HINT_BYTES = 2048;

export const PEER_PREFIX = "peer:";
export const AGENT_PREFIX = "agent:";
export const DELEGATION_PREFIX = "delegation:";
/**
 * The prefix of a person subject (srad/person-subject.md; SPEC §7.5a "Person subjects", draft 2026-12-20): `person:`
 * and the SHA-256, in lower-case hex, of the UTF-8 text `issuer|sub`. Looked up only: a person never acts on the
 * fabric, so no agent is judged under it.
 */
export const PERSON_PREFIX = "person:";

/** The local name a peer-wide question is judged under: the peer's and its delegations' subjects, never an agent's. */
export const PEER_ASKS = "*";

const NANOS_PER_MILLI = 1_000_000n;
const MAX_DRIFT_NANOS = BigInt(MAX_DRIFT_MILLIS) * NANOS_PER_MILLI;
const MAX_GRANT_LIFETIME_NANOS = BigInt(MAX_GRANT_LIFETIME_MILLIS) * NANOS_PER_MILLI;

// ------------------------------------------------------------------ roles and postures

/** The four built-in roles; a group cannot redefine them. */
export const BUILT_IN_ROLES = ["officer", "steward", "member", "observer"] as const;
export const OFFICER = "officer";
export const STEWARD = "steward";
export const MEMBER = "member";
export const OBSERVER = "observer";

const CUSTOM_ROLE_NAME = /^[a-z][a-z0-9._-]{0,63}$/;

/** Role.validName: a built-in name, or 1 to 64 of `a-z`, digits, `.`, `_`, `-`, starting with a letter. */
export function validRoleName(name: unknown): name is string {
  return typeof name === "string" && CUSTOM_ROLE_NAME.test(name);
}

/** Role.isBuiltIn. */
export function isBuiltInRole(name: string): boolean {
  return (BUILT_IN_ROLES as readonly string[]).includes(name);
}

export type Posture = "open" | "guarded" | "closed";
export const POSTURES: readonly Posture[] = ["open", "guarded", "closed"];

function isPosture(name: unknown): name is Posture {
  return typeof name === "string" && (POSTURES as readonly string[]).includes(name);
}

/** Posture.memberMay: what a member with no grant may do in a space of the posture (SPEC §7.5a's table). */
export function memberMay(posture: Posture, verb: string, whose: string): boolean {
  if (posture === "closed") {
    return false;
  }
  switch (verb) {
    case READ: return true;
    case WRITE: return whose === OWN;
    case TAKE: return posture === "open" || whose === OWN;
    default: return false;
  }
}

// ------------------------------------------------------------------ the permission

export const READ = "read";
export const WRITE = "write";
export const TAKE = "take";
export const OP = "op";
export const OWN = "own";
export const ANY = "any";
export const STAMP = "stamp";
/** The space name that stands for every space but `warrants`. */
export const EVERY_SPACE = "*";
export const MAX_SPACE = 128;
export const MAX_KIND = 256;
export const MAX_TAG = 64;
export const MAX_STAMP = 16;
export const MAX_SCOPE = 256;
export const MAX_TEXT = 1024;

/** The operations an `op` permission may name: every Authorizer operation, SPACE_READ included (SPEC §11). */
export const OPERATIONS: readonly string[] = ["RAFT_VOTER", "RAFT_CLIENT", "DIRECTIVE_ISSUER", "CONNECTOR_SERVE",
  "KEY_HOLDER", "SPACE_WRITE", "SPACE_TAKE", "VOTE", "MODEL_SERVE", "KEY_ROTATE", "CONNECTOR_INVOKE", "CONTENT_FETCH",
  "SPACE_READ"];

/** Java's Character.isWhitespace over one UTF-16 unit. */
const JAVA_WHITESPACE = /[\t\n\v\f\r\x1c-\x20\u1680\u2000-\u2006\u2008-\u200a\u2028\u2029\u205f\u3000]/;

function validSpace(space: unknown): space is string {
  return typeof space === "string" && space.length > 0 && space.length <= MAX_SPACE
    && !JAVA_WHITESPACE.test(space) && !/[/,*]/.test(space);
}

/**
 * A kind: 1 to 256 characters with no white space or `,`. It may hold `/` to name a namespaced schema name
 * (D36, 2026-12-10); in the text form the first `/` still separates the space.
 */
export function validKind(kind: unknown): kind is string {
  return typeof kind === "string" && kind.length > 0 && kind.length <= MAX_KIND
    && !JAVA_WHITESPACE.test(kind) && !kind.includes(",");
}

function validTag(tag: unknown): tag is string {
  return typeof tag === "string" && tag.length > 0 && tag.length <= MAX_TAG
    && !JAVA_WHITESPACE.test(tag) && !tag.includes(",");
}

function validScope(scope: unknown): scope is string {
  return typeof scope === "string" && scope.length > 0 && scope.length <= MAX_SCOPE && !JAVA_WHITESPACE.test(scope);
}

/** CanonicalMaps.KEY_ORDER: shorter UTF-8 first, then bytewise. */
export function keyOrder(a: string, b: string): number {
  const x = utf8(a), y = utf8(b);
  return x.length - y.length || compare(x, y);
}

/** UTF-8 text compared bytewise unsigned (WarrantRules.BYTEWISE). */
function bytewise(a: string, b: string): number {
  return compare(utf8(a), utf8(b));
}

/** Whether `items` are distinct and already in canonical order (what Java's constructor would sort them into). */
function canonicalAndDistinct(items: readonly string[]): boolean {
  for (let i = 1; i < items.length; i++) {
    if (keyOrder(items[i - 1]!, items[i]!) >= 0) {
      return false;
    }
  }
  return true;
}

/** Permission.canonicalTags without throwing: 1 to 16 valid tags; sorted and distinct when `sorted` is asked. */
function tagsProblem(tags: readonly string[], field: string): string | null {
  if (tags.length === 0) {
    return `${field} is absent rather than empty`;
  }
  if (tags.length > MAX_STAMP) {
    return `${field} holds at most ${MAX_STAMP} tags`;
  }
  for (const tag of tags) {
    if (!validTag(tag)) {
      return `${field} holds tag keys of 1 to ${MAX_TAG} characters with no white space or ',': ${tag}`;
    }
  }
  return null;
}

/** A permission text the grammar refuses: the 0-based position of the first token it could not take, and what it expected. */
export class PermissionSyntaxError extends Error {
  constructor(readonly text: string, readonly position: number, readonly expected: string) {
    super(`permission '${text}' at ${position}: expected ${expected}`);
    this.name = "PermissionSyntaxError";
  }
}

/**
 * One right (SPEC §7.5a): a verb on a space, optionally one kind, own or any entries, and the attested tags a write
 * may set; or an Authorizer operation with its scope. {@link parse} reads the text form; {@link text} writes the
 * canonical text; {@link toDict} is the CBOR map a role book carries, `{v, verb, space?, kind?, whose?, stamp?, op?,
 * scope?}`, `cond` reserved and refused.
 */
export class Permission {
  readonly verb: string;
  readonly space: string | null;
  readonly kind: string | null;
  readonly whose: string | null;
  readonly stamp: readonly string[] | null;
  readonly op: string | null;
  readonly scope: string | null;

  private constructor(verb: string, space: string | null, kind: string | null, whose: string | null,
                      stamp: readonly string[] | null, op: string | null, scope: string | null) {
    this.verb = verb;
    this.space = space;
    this.kind = kind;
    this.whose = whose;
    this.stamp = stamp;
    this.op = op;
    this.scope = scope;
  }

  /** A data permission; the stamp is put in canonical order. Throws RangeError for what Java's constructor refuses. */
  static of(verb: string, space: string, kind: string | null, whose: string, stamp: readonly string[] | null = null): Permission {
    const sorted = stamp === null ? null : [...stamp].sort(keyOrder);
    const p = new Permission(verb, space, kind, whose, sorted, null, null);
    const problem = permissionProblem(p);
    if (problem !== null) {
      throw new RangeError(problem);
    }
    return p;
  }

  /** An operation permission. */
  static operation(op: string, scope: string | null = null): Permission {
    const p = new Permission(OP, null, null, null, null, op, scope);
    const problem = permissionProblem(p);
    if (problem !== null) {
      throw new RangeError(problem);
    }
    return p;
  }

  /** Whether this is an `op` permission. */
  get isOperation(): boolean {
    return this.verb === OP;
  }

  /** The canonical text: the grammar's form with `own` or `any` always named. */
  text(): string {
    if (this.isOperation) {
      return this.scope === null ? `${OP} ${this.op}` : `${OP} ${this.op} ${this.scope}`;
    }
    let out = `${this.verb} ${this.space}`;
    if (this.kind !== null) {
      out += `/${this.kind}`;
    }
    out += ` ${this.whose}`;
    if (this.stamp !== null) {
      out += ` ${STAMP} ${this.stamp.join(",")}`;
    }
    return out;
  }

  toString(): string {
    return this.text();
  }

  /** The canonical CBOR form, in wire order, absent fields omitted. */
  toDict(): Dict {
    const out: Dict = { v: 1, verb: this.verb };
    if (this.space !== null) out["space"] = this.space;
    if (this.kind !== null) out["kind"] = this.kind;
    if (this.whose !== null) out["whose"] = this.whose;
    if (this.stamp !== null) out["stamp"] = [...this.stamp];
    if (this.op !== null) out["op"] = this.op;
    if (this.scope !== null) out["scope"] = this.scope;
    return out;
  }

  /** The permission a conformed {@link PERMISSION} map holds. */
  static fromDict(d: Dict): Permission {
    const str = (key: string): string | null => (d[key] === undefined || d[key] === null ? null : String(d[key]));
    const stamp = Array.isArray(d["stamp"]) ? (d["stamp"] as string[]).map(String) : null;
    return new Permission(String(d["verb"]), str("space"), str("kind"), str("whose"), stamp, str("op"), str("scope"));
  }

  equals(other: Permission): boolean {
    return this.text() === other.text();
  }

  /**
   * Reads a permission text: tokens separated by spaces or tabs; `read` and `take` default to `any`, `write` to `own`.
   * Throws {@link PermissionSyntaxError} at the position of the first token the grammar refuses.
   */
  static parse(text: string): Permission {
    if (text.length > MAX_TEXT) {
      throw new PermissionSyntaxError(text, MAX_TEXT, `at most ${MAX_TEXT} characters`);
    }
    const tokens = tokensOf(text);
    let at = 0;
    if (tokens.length === 0) {
      throw new PermissionSyntaxError(text, text.length, "read, write, take or op");
    }
    const verb = tokens[at++]!;
    if (verb.value === OP) {
      const name = next(tokens, at++, text, "an operation name");
      if (!OPERATIONS.includes(name.value)) {
        throw new PermissionSyntaxError(text, name.position, "an operation name");
      }
      let scope: string | null = null;
      if (at < tokens.length) {
        const s = tokens[at++]!;
        if (!validScope(s.value)) {
          throw new PermissionSyntaxError(text, s.position, `a scope of 1 to ${MAX_SCOPE} characters`);
        }
        scope = s.value;
      }
      if (at < tokens.length) {
        throw new PermissionSyntaxError(text, tokens[at]!.position, "the end of the permission");
      }
      return Permission.operation(name.value, scope);
    }
    if (verb.value !== READ && verb.value !== WRITE && verb.value !== TAKE) {
      throw new PermissionSyntaxError(text, verb.position, "read, write, take or op");
    }
    const target = next(tokens, at++, text, "a space name or *");
    const slash = target.value.indexOf("/");
    const space = slash < 0 ? target.value : target.value.substring(0, slash);
    if (space !== EVERY_SPACE && !validSpace(space)) {
      throw new PermissionSyntaxError(text, target.position, "a space name or *");
    }
    let kind: string | null = null;
    if (slash >= 0) {
      kind = target.value.substring(slash + 1);
      if (!validKind(kind)) {
        throw new PermissionSyntaxError(text, target.position + slash + 1, `a kind of 1 to ${MAX_KIND} characters`);
      }
    }
    let whose = verb.value === WRITE ? OWN : ANY;
    if (at < tokens.length && (tokens[at]!.value === OWN || tokens[at]!.value === ANY)) {
      const w = tokens[at++]!;
      if (verb.value === WRITE && w.value === ANY) {
        throw new PermissionSyntaxError(text, w.position, "own (a write is always own)");
      }
      whose = w.value;
    }
    let stamp: string[] | null = null;
    if (at < tokens.length && tokens[at]!.value === STAMP) {
      const keyword = tokens[at++]!;
      if (verb.value !== WRITE) {
        throw new PermissionSyntaxError(text, keyword.position, "the end of the permission (only a write stamps)");
      }
      const tags = next(tokens, at++, text, "one or more tag keys separated by ','");
      stamp = [];
      const seen = new Set<string>();
      let offset = 0;
      for (const tag of tags.value.split(",")) {
        const fresh = !seen.has(tag);
        seen.add(tag);
        if (!validTag(tag) || !fresh || seen.size > MAX_STAMP) {
          throw new PermissionSyntaxError(text, tags.position + offset,
            `a distinct tag key of 1 to ${MAX_TAG} characters (at most ${MAX_STAMP})`);
        }
        stamp.push(tag);
        offset += tag.length + 1;
      }
    }
    if (at < tokens.length) {
      const extra = tokens[at]!;
      const expected = stamp !== null ? "the end of the permission"
        : verb.value === WRITE ? "own, stamp or the end of the permission"
          : "own, any or the end of the permission";
      throw new PermissionSyntaxError(text, extra.position, expected);
    }
    return Permission.of(verb.value, space, kind, whose, stamp);
  }
}

type Token = { value: string; position: number };

function tokensOf(text: string): Token[] {
  const out: Token[] = [];
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === " " || c === "\t") {
      i++;
      continue;
    }
    const start = i;
    while (i < text.length && text[i] !== " " && text[i] !== "\t") {
      i++;
    }
    out.push({ value: text.substring(start, i), position: start });
  }
  return out;
}

function next(tokens: Token[], at: number, text: string, expected: string): Token {
  if (at >= tokens.length) {
    throw new PermissionSyntaxError(text, text.length, expected);
  }
  return tokens[at]!;
}

/** Java's Permission constructor, as a refusal or null; the stamp must already be in canonical order. */
function permissionProblem(p: Permission): string | null {
  switch (p.verb) {
    case READ:
    case WRITE:
    case TAKE: {
      if (p.op !== null || p.scope !== null) return `a ${p.verb} permission names no op and no scope`;
      if (!(validSpace(p.space) || p.space === EVERY_SPACE)) {
        return `permission.space is * or 1 to ${MAX_SPACE} characters with no white space, '/' or ',': ${p.space}`;
      }
      if (p.kind !== null && !validKind(p.kind)) return `permission.kind is 1 to ${MAX_KIND} characters: ${p.kind}`;
      if (p.whose !== OWN && p.whose !== ANY) return `permission.whose is own or any: ${p.whose}`;
      if (p.verb === WRITE && p.whose !== OWN) return "a write is always own";
      if (p.stamp !== null) {
        if (p.verb !== WRITE) return "only a write stamps attested tags";
        const problem = tagsProblem(p.stamp, "permission.stamp");
        if (problem !== null) return problem;
        if (!canonicalAndDistinct(p.stamp)) return "permission.stamp is distinct and in canonical order";
      }
      return null;
    }
    case OP:
      if (p.space !== null || p.kind !== null || p.whose !== null || p.stamp !== null) {
        return "an op permission names no space, kind, whose or stamp";
      }
      if (p.op === null || !OPERATIONS.includes(p.op)) return `permission.op is an operation: ${p.op}`;
      if (p.scope !== null && !validScope(p.scope)) return `permission.scope is 1 to ${MAX_SCOPE} characters: ${p.scope}`;
      return null;
    default:
      return `permission.verb is read, write, take or op: ${p.verb}`;
  }
}

// ------------------------------------------------------------------ subjects

const PEER_ID = /^z[1-9A-HJ-NP-Za-km-z]{20,64}$/;
const LOCAL_NAME = /^[^ \t\n\x0b\f\r/:]{1,128}$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;

export function peerSubject(peer: string): string {
  return PEER_PREFIX + peer;
}

export function agentSubject(agent: string): string {
  return AGENT_PREFIX + agent;
}

export function delegationSubject(hash: Uint8Array): string {
  if (hash.length !== 32) {
    throw new RangeError("a delegation hash is 32 bytes");
  }
  return DELEGATION_PREFIX + toHex(hash);
}

export function isPeerSubject(subject: unknown): subject is string {
  return typeof subject === "string" && subject.startsWith(PEER_PREFIX) && PEER_ID.test(subject.substring(PEER_PREFIX.length));
}

export function isAgentSubject(subject: unknown): subject is string {
  if (typeof subject !== "string" || !subject.startsWith(AGENT_PREFIX)) {
    return false;
  }
  const agent = subject.substring(AGENT_PREFIX.length);
  const slash = agent.indexOf("/");
  return slash > 0 && PEER_ID.test(agent.substring(0, slash)) && LOCAL_NAME.test(agent.substring(slash + 1));
}

export function isDelegationSubject(subject: unknown): subject is string {
  return typeof subject === "string" && subject.startsWith(DELEGATION_PREFIX)
    && SHA256_HEX.test(subject.substring(DELEGATION_PREFIX.length));
}

/**
 * WarrantRules.personSubject: the subject that names a person by the pair a trusted door proved, `person:` and the
 * SHA-256 hex of the UTF-8 text `issuer|sub`, so no name or email reaches the replicated `warrants` space.
 */
export function personSubject(issuer: string, sub: string): string {
  if (typeof issuer !== "string" || issuer.length === 0) {
    throw new RangeError("a person subject needs an issuer");
  }
  if (typeof sub !== "string" || sub.length === 0) {
    throw new RangeError("a person subject needs a sub");
  }
  return PERSON_PREFIX + toHex(cryptoPort().sha256(utf8(`${issuer}|${sub}`)));
}

/**
 * WarrantRules.isPersonSubject: `person:<64 lower-case hex>`, a subject that is looked up only, names custom roles only,
 * and never acts, signs or rides the `aspace:roles` hint.
 */
export function isPersonSubject(subject: unknown): subject is string {
  return typeof subject === "string" && subject.startsWith(PERSON_PREFIX)
    && SHA256_HEX.test(subject.substring(PERSON_PREFIX.length));
}

/** Whether the text is a subject of one of the four forms. */
export function isSubject(subject: unknown): subject is string {
  return isPeerSubject(subject) || isAgentSubject(subject) || isDelegationSubject(subject) || isPersonSubject(subject);
}

/**
 * WarrantRules.personRole: whether a person grant's role counts under a book. The book defines it as a custom role that
 * carries no permission; a built-in role never does, and a role that carries a permission never counts for a person,
 * whatever book named it when the grant was signed.
 */
export function personRole(role: string, book: RoleBook | null): boolean {
  if (book === null || isBuiltInRole(role)) {
    return false;
  }
  const custom = book.roles.get(role);
  return custom !== undefined && custom.grants.length === 0;
}

/** Whether a subject names the peer or one of its agents. */
export function namesSigner(subject: string, peer: string): boolean {
  return subject === peerSubject(peer) || subject.startsWith(`${AGENT_PREFIX}${peer}/`);
}

/** The peer part of an AgentId (`<peer>/<local>`). */
export function peerOf(agent: string): string {
  const slash = agent.indexOf("/");
  return slash < 0 ? agent : agent.substring(0, slash);
}

function localOf(agent: string): string {
  const slash = agent.indexOf("/");
  return slash < 0 ? "" : agent.substring(slash + 1);
}

// ------------------------------------------------------------------ the records

const STRING: Kind = "String";
const STRINGS: Kind = { listOf: "String" };

function checkPermission(value: Dict): boolean {
  if (value["v"] !== 1) {
    return false;
  }
  return permissionProblem(Permission.fromDict(value)) === null;
}

/** The permission's CBOR map (`cond` reserved: a map that carries it names a field this schema does not, so it is refused). */
export const PERMISSION: Schema = {
  record: "Permission",
  fields: [["v", "int"], ["verb", STRING, "nonNull"], ["space", STRING, "omitNull"], ["kind", STRING, "omitNull"],
    ["whose", STRING, "omitNull"], ["stamp", STRINGS, "omitNull"], ["op", STRING, "omitNull"],
    ["scope", STRING, "omitNull"]],
  check: checkPermission,
};

export const MAX_OFFICERS = 4;
export const MAX_ROLES = 32;
export const MAX_PERMISSIONS = 64;
export const MAX_SPACES = 128;
export const MAX_ATTESTED = 16;
export const MAX_SAY = 200;
export const MAX_DELEGATION_KEYS = 8;
export const MAX_BOOK_BYTES = 32 * 1024;
export const MAX_GRANT_ROLES = 8;
const KEY_HEX = /^[0-9a-f]{64}$/;

export const CUSTOM_ROLE: Schema = {
  record: "RoleBook.CustomRole",
  fields: [["say", STRING, "nonNull"], ["grants", { listOf: PERMISSION }, "nonNull"]],
  check: (value) => {
    const say = value["say"] as string;
    const grants = (value["grants"] as Dict[]).map(Permission.fromDict);
    if (say.length > MAX_SAY || grants.length > MAX_PERMISSIONS) {
      return false;
    }
    const seen = new Set<string>();
    for (const p of grants) {
      if (seen.has(p.text()) || p.space === SPACE) {
        return false;
      }
      seen.add(p.text());
    }
    return true;
  },
};

export const SPACE_RULE: Schema = {
  record: "RoleBook.SpaceRule",
  fields: [["posture", STRING, "nonNull"], ["attested", STRINGS, "omitNull"]],
  check: (value) => {
    if (!isPosture(value["posture"])) {
      return false;
    }
    const attested = value["attested"] as string[] | undefined;
    return attested === undefined || (tagsProblem(attested, "space.attested") === null && canonicalAndDistinct(attested));
  },
};

/** The issuer's key hashes to the issuer, and a signature, when present, is 64 bytes (WarrantRules.checkKey). */
function keyChecks(value: Dict): boolean {
  const key = value["issuerKey"] as Uint8Array;
  const sig = value["sig"];
  return key.length === 32 && deriveId(key) === value["issuer"]
    && (sig === undefined || (sig instanceof Uint8Array && sig.length === 64));
}

function bigOf(value: CborValue | undefined): bigint {
  return typeof value === "bigint" ? value : BigInt(value as number);
}

function checkBook(value: Dict): boolean {
  if (value["v"] !== 1 || bigOf(value["version"]) < 1n || !isPosture(value["default"])) {
    return false;
  }
  const officers = value["officers"] as string[];
  if (officers.length > MAX_OFFICERS || !canonicalAndDistinct(officers)
      || !officers.every((o) => isPeerSubject(o) || isAgentSubject(o))) {
    return false;
  }
  const roles = value["roles"] as Dict;
  const roleNames = Object.keys(roles);
  if (roleNames.length > MAX_ROLES || roleNames.some((name) => !validRoleName(name) || isBuiltInRole(name))) {
    return false;
  }
  const spaces = value["spaces"] as Dict;
  const spaceNames = Object.keys(spaces);
  if (spaceNames.length > MAX_SPACES || spaceNames.some((name) => !validSpace(name) || name === SPACE)) {
    return false;
  }
  const keys = value["delegationKeys"] as string[] | undefined;
  if (keys !== undefined && (keys.length === 0 || keys.length > MAX_DELEGATION_KEYS || !canonicalAndDistinct(keys)
      || !keys.every((k) => KEY_HEX.test(k)))) {
    return false;
  }
  return keyChecks(value);
}

/** `RoleBook#v1`, its fields in wire order (SPEC §7.5a). */
export const ROLE_BOOK: Schema = {
  record: "RoleBook",
  fields: [["v", "int"], ["group", "id", "nonNull"], ["version", "long"], ["issuedAt", "stamp", "nonNull"],
    ["default", STRING, "nonNull"], ["officers", STRINGS, "nonNull"], ["roles", { mapOf: CUSTOM_ROLE }, "nonNull"],
    ["spaces", { mapOf: SPACE_RULE }, "nonNull"], ["delegationKeys", STRINGS, "omitNull"], ["issuer", "id", "nonNull"],
    ["issuerKey", "bytes", "nonNull"], ["sig", "bytes", "omitNull"]],
  check: checkBook,
};

/** An ISO-8601 instant as Java prints it, in nanoseconds since the epoch. */
export function instantNanos(text: string): bigint {
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z$/.exec(text);
  if (match === null) {
    throw new RangeError(`not an instant: ${text}`);
  }
  const [, y, mo, d, h, mi, s, fraction] = match;
  const date = new Date(0);
  date.setUTCFullYear(Number(y), Number(mo) - 1, Number(d));
  date.setUTCHours(Number(h), Number(mi), Number(s), 0);
  return BigInt(date.getTime()) * NANOS_PER_MILLI + BigInt((fraction ?? "").padEnd(9, "0") || "0");
}

function checkGrant(value: Dict): boolean {
  if (value["v"] !== 1 || !isSubject(value["subject"])) {
    return false;
  }
  const roles = value["roles"] as string[];
  if (roles.length > MAX_GRANT_ROLES || !canonicalAndDistinct(roles) || !roles.every(validRoleName)) {
    return false;
  }
  if (roles.includes(OFFICER) && isDelegationSubject(value["subject"])) {
    return false; // an officer is a peer: or agent: subject, never a delegation
  }
  if (isPersonSubject(value["subject"]) && roles.some(isBuiltInRole)) {
    return false; // a person: subject names custom roles only
  }
  if (bigOf(value["book"]) < 0n || bigOf(value["version"]) < 1n) {
    return false;
  }
  const notBefore = instantNanos(value["notBefore"] as string);
  const notAfter = instantNanos(value["notAfter"] as string);
  if (notAfter <= notBefore || notAfter > notBefore + MAX_GRANT_LIFETIME_NANOS) {
    return false;
  }
  return keyChecks(value);
}

/** `RoleGrant#v1`, its fields in wire order (SPEC §7.5a). */
export const ROLE_GRANT: Schema = {
  record: "RoleGrant",
  fields: [["v", "int"], ["group", "id", "nonNull"], ["subject", STRING, "nonNull"], ["roles", STRINGS, "nonNull"],
    ["book", "long"], ["version", "long"], ["issuedAt", "stamp", "nonNull"], ["notBefore", "Instant", "nonNull"],
    ["notAfter", "Instant", "nonNull"], ["issuer", "id", "nonNull"], ["issuerKey", "bytes", "nonNull"],
    ["sig", "bytes", "omitNull"]],
  check: checkGrant,
};

/** A custom role of a book. */
export type CustomRole = { readonly say: string; readonly grants: readonly Permission[] };
/** A space's rule in a book. */
export type SpaceRule = { readonly posture: Posture; readonly attested: readonly string[] | null };

/** A role book read strictly (or built and signed here); `dict` is its conformed map, `bytes` its canonical encoding. */
export class RoleBook {
  readonly group: string;
  readonly version: bigint;
  readonly issuedAt: string;
  readonly defaultPosture: Posture;
  readonly officers: readonly string[];
  readonly roles: ReadonlyMap<string, CustomRole>;
  readonly spaces: ReadonlyMap<string, SpaceRule>;
  readonly delegationKeys: readonly string[] | null;
  readonly issuer: string;
  readonly issuerKey: Uint8Array;
  readonly sig: Uint8Array | null;

  constructor(readonly dict: Dict, readonly bytes: Uint8Array) {
    this.group = dict["group"] as string;
    this.version = bigOf(dict["version"]);
    this.issuedAt = dict["issuedAt"] as string;
    this.defaultPosture = dict["default"] as Posture;
    this.officers = dict["officers"] as string[];
    const roles = new Map<string, CustomRole>();
    for (const [name, role] of Object.entries(dict["roles"] as Dict)) {
      const r = role as Dict;
      roles.set(name, { say: r["say"] as string, grants: (r["grants"] as Dict[]).map(Permission.fromDict) });
    }
    this.roles = roles;
    const spaces = new Map<string, SpaceRule>();
    for (const [name, rule] of Object.entries(dict["spaces"] as Dict)) {
      const r = rule as Dict;
      spaces.set(name, { posture: r["posture"] as Posture, attested: (r["attested"] as string[] | undefined) ?? null });
    }
    this.spaces = spaces;
    this.delegationKeys = (dict["delegationKeys"] as string[] | undefined) ?? null;
    this.issuer = dict["issuer"] as string;
    this.issuerKey = dict["issuerKey"] as Uint8Array;
    this.sig = (dict["sig"] as Uint8Array | undefined) ?? null;
  }

  /** The posture of a space under this book: its own, else the book's default. */
  postureOf(space: string): Posture {
    return this.spaces.get(space)?.posture ?? this.defaultPosture;
  }

  /** The attested tags of a space under this book; empty when it lists none. */
  attestedOf(space: string): readonly string[] {
    return this.spaces.get(space)?.attested ?? [];
  }

  /** Whether the book trusts a key to sign delegations (D25): the raw key as lower-case hex. */
  trustsDelegationKey(keyHex: string | null): boolean {
    return this.delegationKeys !== null && keyHex !== null && this.delegationKeys.includes(keyHex);
  }

  /** Whether the book lists the subject among its officers. */
  lists(subject: string): boolean {
    return this.officers.includes(subject);
  }

  /** Whether the book carries a signature that verifies under its issuer key. */
  verifies(): boolean {
    return verifiesRecord(this.dict);
  }

  /** The identity of this book among others: its encoding. */
  key(): string {
    return toHex(this.bytes);
  }
}

/** A role grant read strictly (or built and signed here). */
export class RoleGrant {
  readonly group: string;
  readonly subject: string;
  readonly roles: readonly string[];
  readonly book: bigint;
  readonly version: bigint;
  readonly issuedAt: string;
  readonly notBefore: string;
  readonly notAfter: string;
  readonly notBeforeNanos: bigint;
  readonly notAfterNanos: bigint;
  readonly issuer: string;
  readonly issuerKey: Uint8Array;
  readonly sig: Uint8Array | null;

  constructor(readonly dict: Dict, readonly bytes: Uint8Array) {
    this.group = dict["group"] as string;
    this.subject = dict["subject"] as string;
    this.roles = dict["roles"] as string[];
    this.book = bigOf(dict["book"]);
    this.version = bigOf(dict["version"]);
    this.issuedAt = dict["issuedAt"] as string;
    this.notBefore = dict["notBefore"] as string;
    this.notAfter = dict["notAfter"] as string;
    this.notBeforeNanos = instantNanos(this.notBefore);
    this.notAfterNanos = instantNanos(this.notAfter);
    this.issuer = dict["issuer"] as string;
    this.issuerKey = dict["issuerKey"] as Uint8Array;
    this.sig = (dict["sig"] as Uint8Array | undefined) ?? null;
  }

  /** Whether this grant revokes: it names no role. */
  get revokes(): boolean {
    return this.roles.length === 0;
  }

  names(role: string): boolean {
    return this.roles.includes(role);
  }

  /**
   * Whether the grant counts at an instant of the judge's clock: from `notBefore` less MAX_DRIFT until `notAfter`
   * exactly, with no allowance after it (it fails closed).
   */
  liveAt(nowMillis: number): boolean {
    const now = BigInt(Math.trunc(nowMillis)) * NANOS_PER_MILLI;
    return !(now < this.notBeforeNanos - MAX_DRIFT_NANOS) && now < this.notAfterNanos;
  }

  /** Whether `nowMillis` is at or past `notAfter`. */
  expiredAt(nowMillis: number): boolean {
    return BigInt(Math.trunc(nowMillis)) * NANOS_PER_MILLI >= this.notAfterNanos;
  }

  verifies(): boolean {
    return verifiesRecord(this.dict);
  }

  key(): string {
    return toHex(this.bytes);
  }
}

/** The bytes a signer signs: the ASCII label, then the canonical CBOR of the record without `sig`. */
export function signingBytes(dict: Dict): Uint8Array {
  const unsigned: Dict = {};
  for (const [key, value] of Object.entries(dict)) {
    if (key !== "sig") {
      unsigned[key] = value;
    }
  }
  const label = utf8(SIGNING_LABEL);
  const body = dumps(unsigned);
  const out = new Uint8Array(label.length + body.length);
  out.set(label, 0);
  out.set(body, label.length);
  return out;
}

function verifiesRecord(dict: Dict): boolean {
  const sig = dict["sig"];
  return sig instanceof Uint8Array && Identity.verify(dict["issuerKey"] as Uint8Array, signingBytes(dict), sig);
}

/** RoleBook.read: at most 32 KiB, the wire encoding of a book that keeps every bound and rule. Throws when it is not. */
export function readBook(bytes: Uint8Array): RoleBook {
  if (bytes.length > MAX_BOOK_BYTES) {
    throw new records.UndecodableError(`a role book encodes to at most ${MAX_BOOK_BYTES} bytes: ${bytes.length}`);
  }
  return new RoleBook(records.decodeRecord(bytes, ROLE_BOOK) as Dict, bytes);
}

/** RoleGrant.read. Throws when the bytes are no valid grant. */
export function readGrant(bytes: Uint8Array): RoleGrant {
  return new RoleGrant(records.decodeRecord(bytes, ROLE_GRANT) as Dict, bytes);
}

/** RoleBook.NEWEST: version, then issuedAt, then issuer bytewise, then sig bytewise; the newest compares greatest. */
export function compareBooks(a: RoleBook, b: RoleBook): number {
  return compareNewest(a.version, a.issuedAt, a.issuer, a.sig, b.version, b.issuedAt, b.issuer, b.sig);
}

/** RoleGrant.NEWEST. */
export function compareGrants(a: RoleGrant, b: RoleGrant): number {
  return compareNewest(a.version, a.issuedAt, a.issuer, a.sig, b.version, b.issuedAt, b.issuer, b.sig);
}

function compareNewest(va: bigint, ia: string, pa: string, sa: Uint8Array | null,
                       vb: bigint, ib: string, pb: string, sb: Uint8Array | null): number {
  if (va !== vb) {
    return va < vb ? -1 : 1;
  }
  return wire.compareHlc(ia, ib) || bytewise(pa, pb) || compare(sa ?? new Uint8Array(0), sb ?? new Uint8Array(0));
}

/** What a signer writes a book from. */
export type BookFields = {
  group: string;
  version: number | bigint;
  issuedAt: string;
  defaultPosture: Posture;
  officers?: readonly string[];
  roles?: { [name: string]: { say?: string; grants: readonly (Permission | string)[] } };
  spaces?: { [name: string]: { posture: Posture; attested?: readonly string[] } };
  delegationKeys?: readonly string[] | null;
};

/** Builds and signs a book with `signer`'s key; throws when Java's constructor would refuse it. */
export function signBook(fields: BookFields, signer: Identity): RoleBook {
  const roles: Dict = {};
  for (const [name, role] of Object.entries(fields.roles ?? {})) {
    roles[name] = { say: role.say ?? "",
      grants: role.grants.map((p) => (typeof p === "string" ? Permission.parse(p) : p).toDict()) };
  }
  const spaces: Dict = {};
  for (const [name, rule] of Object.entries(fields.spaces ?? {})) {
    const out: Dict = { posture: rule.posture };
    if (rule.attested !== undefined && rule.attested.length > 0) {
      out["attested"] = [...rule.attested].sort(keyOrder);
    }
    spaces[name] = out;
  }
  const dict: Dict = { v: 1, group: fields.group, version: fields.version, issuedAt: fields.issuedAt,
    default: fields.defaultPosture, officers: [...(fields.officers ?? [])].sort(keyOrder),
    roles: canonicalMap(roles), spaces: canonicalMap(spaces) };
  if (fields.delegationKeys !== undefined && fields.delegationKeys !== null && fields.delegationKeys.length > 0) {
    dict["delegationKeys"] = [...fields.delegationKeys].sort(keyOrder);
  }
  dict["issuer"] = signer.peerId;
  dict["issuerKey"] = signer.publicRaw;
  dict["sig"] = signer.sign(signingBytes(dict));
  return readBook(dumps(dict));
}

/** What a signer writes a grant from. */
export type GrantFields = {
  group: string;
  subject: string;
  roles: readonly string[];
  book: number | bigint;
  version: number | bigint;
  issuedAt: string;
  notBefore: string;
  notAfter: string;
};

/** Builds and signs a grant with `signer`'s key; throws when Java's constructor would refuse it. */
export function signGrant(fields: GrantFields, signer: Identity): RoleGrant {
  const dict: Dict = { v: 1, group: fields.group, subject: fields.subject, roles: [...fields.roles].sort(keyOrder),
    book: fields.book, version: fields.version, issuedAt: fields.issuedAt, notBefore: fields.notBefore,
    notAfter: fields.notAfter, issuer: signer.peerId, issuerKey: signer.publicRaw };
  dict["sig"] = signer.sign(signingBytes(dict));
  return readGrant(dumps(dict));
}

// ------------------------------------------------------------------ the signer rules

/** The standing a judge gives the signer of a book or grant. */
export type Standing = "founder" | "officer" | "steward" | "none";

/** WarrantRules.refusal(grant, standing): why a valid grant does not count from the signer, or null. */
export function grantRefusal(grant: RoleGrant, signer: Standing): string | null {
  switch (signer) {
    case "none": return "standing: the signer has no standing";
    case "founder":
    case "officer": return null;
    case "steward":
      if (grant.names(OFFICER)) return "officer: only the founder or an officer grants officer";
      if (namesSigner(grant.subject, grant.issuer)) return "self: a steward never grants to itself";
      return null;
  }
}

const RANK: Record<Standing, number> = { founder: 3, officer: 2, steward: 1, none: 0 };

/** WarrantRules.mayGrant (D46): the founder and an officer grant every role, a steward every role but officer. */
export function mayGrant(signer: Standing, role: string): boolean {
  if (signer === "founder" || signer === "officer") return true;
  return signer === "steward" && role !== OFFICER;
}

/**
 * WarrantRules.replaceRefusal (D46, outrank to replace, SPEC §7.5a): why a newer grant for a subject does not replace
 * the counted one, or null when it does. It replaces only when its signer stands at least as high as the counted
 * grant's signer and may grant every role either grant names; otherwise it is dropped as outranked, without a strike.
 */
export function replaceRefusal(olderSigner: Standing, olderRoles: readonly string[], newerSigner: Standing,
                               newerRoles: readonly string[]): string | null {
  if (RANK[newerSigner] < RANK[olderSigner]) {
    return `outranked: a grant a ${olderSigner} signed is replaced only by a signer that stands as high`;
  }
  for (const role of [...olderRoles, ...newerRoles]) {
    if (!mayGrant(newerSigner, role)) return `outranked: a ${newerSigner} may not grant ${role}, which the grants name`;
  }
  return null;
}

/**
 * WarrantRules.refusalAfter(book, standing, superseded): a steward signs no book with a sensitive permission and keeps
 * the officers and the delegation keys of the book counted before it.
 */
export function bookRefusal(book: RoleBook, signer: Standing, superseded: RoleBook | null): string | null {
  return bookRefusalWith(book, signer, superseded === null ? null : superseded.officers,
    superseded === null ? [] : superseded.delegationKeys ?? []);
}

/** WarrantRules.refusal(book, standing, supersededOfficers), the form the vectors' verdicts are judged by. */
export function bookRefusalWith(book: RoleBook, signer: Standing, supersededOfficers: readonly string[] | null,
                                supersededKeys: readonly string[] = book.delegationKeys ?? []): string | null {
  switch (signer) {
    case "none": return "standing: the signer has no standing";
    case "founder":
    case "officer": return null;
    case "steward": {
      for (const role of book.roles.values()) {
        for (const p of role.grants) {
          if (sensitive(p, book)) {
            return `sensitive: a steward signs no book with the sensitive permission ${p.text()}`;
          }
        }
      }
      const before = [...(supersededOfficers ?? [])].sort(keyOrder);
      if (before.length !== book.officers.length || before.some((o, i) => o !== book.officers[i])) {
        return "officers: a steward keeps the officers of the book it supersedes";
      }
      const keys = [...supersededKeys].sort(keyOrder);
      const mine = book.delegationKeys ?? [];
      if (keys.length !== mine.length || keys.some((k, i) => k !== mine[i])) {
        return "delegation keys: a steward keeps the delegation keys of the book it supersedes";
      }
      return null;
    }
  }
}

/**
 * WarrantRules.sensitive: a permission that stamps a tag, names an operation, or writes into a space the book makes
 * closed (`write *` counts as writing every space).
 */
export function sensitive(p: Permission, book: RoleBook): boolean {
  if (p.isOperation || p.stamp !== null) {
    return true;
  }
  if (p.verb !== WRITE) {
    return false;
  }
  if (p.space === EVERY_SPACE) {
    return book.defaultPosture === "closed" || [...book.spaces.values()].some((rule) => rule.posture === "closed");
  }
  return book.postureOf(p.space!) === "closed";
}

// ------------------------------------------------------------------ the roles hint

/** WarrantRules.hint: base64url without padding of the canonical CBOR array of 1 to 4 signed grants (2 KiB). */
export function hint(grants: readonly RoleGrant[]): string {
  if (grants.length === 0 || grants.length > MAX_HINT_GRANTS) {
    throw new RangeError(`the roles hint carries 1 to ${MAX_HINT_GRANTS} grants: ${grants.length}`);
  }
  if (grants.some((g) => g.sig === null)) {
    throw new RangeError("the roles hint carries signed grants only");
  }
  if (grants.some((g) => isPersonSubject(g.subject))) {
    throw new RangeError("the roles hint never carries a person: grant");
  }
  const bytes = dumps(grants.map((g) => g.dict));
  if (bytes.length > MAX_HINT_BYTES) {
    throw new RangeError(`the roles hint holds at most ${MAX_HINT_BYTES} bytes: ${bytes.length}`);
  }
  return toBase64Url(bytes);
}

const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** Java's Base64.getUrlDecoder over an unpadded value: the URL alphabet only, no padding, no lone final character. */
function fromBase64UrlStrict(text: string): Uint8Array {
  if (text.length % 4 === 1) {
    throw new RangeError("the roles hint is not base64url");
  }
  const out = new Uint8Array(Math.floor(text.length * 3 / 4));
  let bits = 0, value = 0, index = 0;
  for (const ch of text) {
    const digit = B64URL.indexOf(ch);
    if (digit < 0) {
      throw new RangeError("the roles hint is not base64url");
    }
    value = ((value << 6) | digit) & 0xffffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[index++] = (value >> bits) & 0xff;
    }
  }
  return out;
}

/** WarrantRules.readHint: the grants an `aspace:roles` value carries, read strictly. Throws when it is no valid hint. */
export function readHint(value: string): RoleGrant[] {
  if (value.includes("=")) {
    throw new RangeError("the roles hint is unpadded base64url");
  }
  const bytes = fromBase64UrlStrict(value);
  if (bytes.length > MAX_HINT_BYTES) {
    throw new RangeError(`the roles hint holds at most ${MAX_HINT_BYTES} bytes: ${bytes.length}`);
  }
  const items = records.decodeRecord(bytes, { listOf: ROLE_GRANT }) as Dict[];
  if (items.length === 0 || items.length > MAX_HINT_GRANTS) {
    throw new RangeError(`the roles hint carries 1 to ${MAX_HINT_GRANTS} grants: ${items.length}`);
  }
  const grants = items.map((item) => new RoleGrant(item, dumps(item)));
  if (grants.some((g) => g.sig === null)) {
    throw new RangeError("the roles hint carries signed grants only");
  }
  if (grants.some((g) => isPersonSubject(g.subject))) {
    throw new RangeError("the roles hint never carries a person: grant");
  }
  return grants;
}

/** GroupWarrants.fitHint: the first grants (at most four) whose hint fits the bound, dropping from the end. */
export function fitHint(grants: readonly RoleGrant[]): RoleGrant[] {
  const carried = grants.slice(0, MAX_HINT_GRANTS);
  while (carried.length > 0) {
    try {
      hint(carried);
      return carried;
    } catch {
      carried.pop();
    }
  }
  return carried;
}

/** GrantSource.parse: a configured roles hint's grants, each verifying. Throws naming where the text came from. */
export function parseGrants(text: string, where = "the configured grant"): RoleGrant[] {
  let grants: RoleGrant[];
  try {
    grants = readHint(text.trim());
  } catch (e) {
    throw new RangeError(`${where} is not a roles hint (base64url canonical CBOR of 1 to ${MAX_HINT_GRANTS} signed `
      + `role grants): ${e instanceof Error ? e.message : String(e)}`);
  }
  for (const grant of grants) {
    if (!grant.verifies()) {
      throw new RangeError(`${where} holds a role grant whose signature does not verify: ${grant.subject}`);
    }
  }
  return grants;
}

// ------------------------------------------------------------------ the delegation proof (AZ-J-09, D25)

/** What a delegated credential proves for its holder: the delegation's hash, its expiry, its signer. */
export type ProvenDelegation = { hash: Uint8Array; notAfterMillis: number; signerKey: Uint8Array; founder: boolean };

/**
 * JoinCredentials.provenDelegation: the delegation a delegated credential (`d1:`) proves for `candidate` in `group`,
 * whatever the delegation's expiry and whoever signed it, or null: the delegation names this group and verifies under
 * the key that signed it, and its invite key signed the candidate. The judge decides which signers count.
 */
export function provenDelegation(credential: unknown, candidate: string, group: string,
                                 groupIssuer: string): ProvenDelegation | null {
  if (typeof credential !== "string" || !credential.trim().startsWith(social.DELEGATED_PREFIX)) {
    return null;
  }
  const parsed = social.parseDelegatedCredential(credential.trim());
  if (parsed === null) {
    return null;
  }
  const d = parsed.delegation;
  if (d.founderKey.length !== 32 || d.inviteKey.length !== 32 || d.group !== group) {
    return null;
  }
  if (!Identity.verify(d.founderKey, social.delegationView(d.inviteKey, d.group, d.notAfterMillis, d.label), d.signature)) {
    return null;
  }
  if (!Identity.verify(d.inviteKey, social.credentialView(candidate, group), parsed.signature)) {
    return null;
  }
  const hash = social.delegationHash(credential.trim());
  if (hash === null) {
    return null;
  }
  return { hash, notAfterMillis: d.notAfterMillis, signerKey: d.founderKey, founder: deriveId(d.founderKey) === groupIssuer };
}

/** One delegation a peer proved: its subject, its expiry, and its signer's key (null when the founder signed it). */
export type ProvedDelegation = { subject: string; notAfterMillis: number; signerKeyHex: string | null };

function provesAt(p: ProvedDelegation, nowMillis: number, book: RoleBook | null): boolean {
  return nowMillis < p.notAfterMillis && (p.signerKeyHex === null || (book !== null && book.trustsDelegationKey(p.signerKeyHex)));
}

// ------------------------------------------------------------------ refusals

/** Refusals counted by space, verb and reason (AZ-E-07), and officer writes per officer (AZ-E-14). */
export class Refusals {
  readonly counts = new Map<string, number>();
  readonly officerWrites = new Map<string, { count: number; lastMillis: number }>();
  /** The explain text of the last refusal under each key, for an operator. */
  readonly lastExplain = new Map<string, string>();

  refused(space: string, verb: string, reason: string, explain: string): void {
    const key = `${space} ${verb} ${reason}`;
    this.counts.set(key, (this.counts.get(key) ?? 0) + 1);
    this.lastExplain.set(key, explain);
  }

  officerWrote(subject: string, nowMillis: number): void {
    const held = this.officerWrites.get(subject);
    this.officerWrites.set(subject, { count: (held?.count ?? 0) + 1, lastMillis: nowMillis });
  }

  /** How many refusals were counted, for one space, verb and reason, or every one. */
  count(space?: string, verb?: string, reason?: string): number {
    let n = 0;
    for (const [key, value] of this.counts) {
      const [s, v, r] = key.split(" ");
      if ((space === undefined || s === space) && (verb === undefined || v === verb) && (reason === undefined || r === reason)) {
        n += value;
      }
    }
    return n;
  }
}

// ------------------------------------------------------------------ the index

/** A decision about one act of one agent. */
export type Decision = { permitted: boolean; reason: string | null; explain: string; officer: boolean };
/** The verdict on one book or grant written into the `warrants` space. */
export type RecordVerdict = { counts: boolean; reason: string | null; strikes: boolean; explain: string };
type SignerStanding = { standing: Standing; depth: number };

type View = {
  book: RoleBook | null;
  standing: Map<string, SignerStanding>;
  newest: Map<string, RoleGrant>;
  lapsedNewer: Map<string, RoleGrant>;
  officers: Set<string>;
  rolePermissions: Map<string, readonly Permission[]>;
  liveDelegations: Map<string, Set<string>>;
  validFrom: number;
  validUntil: number;
  generation: number;
  contested: boolean;
};

export const MAX_SUBJECTS = 4096;
export const MAX_PER_ISSUER = 4;
export const MAX_BOOKS_PER_ISSUER = 4;
export const MAX_BOOK_ISSUERS = 64;
const MAX_ROUNDS = 2 * MAX_CHAIN + 4;

const allow = (explain: string, officer: boolean): Decision => ({ permitted: true, reason: null, explain, officer });
const refuse = (reason: string, explain: string): Decision => ({ permitted: false, reason, explain, officer: false });

/**
 * The warrants one replica holds for one warranted group (WarrantsIndex): every verified book and grant it was
 * offered, from the `warrants` space and from members' `aspace:roles` hints, compiled into one view: the newest valid
 * book, the newest valid grant per subject, and the standing of every signer, rooted at the founder. The view is
 * recompiled when a record is offered, a peer proves a delegation, or the clock passes one of its bounds; listeners
 * hear it move.
 */
export class WarrantsIndex {
  readonly refusals = new Refusals();
  private readonly books = new Map<string, RoleBook[]>();
  private readonly grants = new Map<string, Map<string, RoleGrant[]>>();
  private readonly delegations = new Map<string, Map<string, ProvedDelegation>>();
  private readonly spaceHeld = new Set<string>();
  private readonly listeners = new Set<() => void>();
  private generation = 0;
  private dirty = true;
  /** Offers a bound refused (AZ-J-10). */
  boundHits = 0;
  /** Times the view was compiled. */
  compiles = 0;
  private current: View;

  constructor(readonly group: string, readonly founder: string,
              private readonly signerRevoked: (peer: string) => boolean = () => false) {
    this.current = {
      book: null, standing: new Map([[founder, { standing: "founder", depth: 0 }]]), newest: new Map(),
      lapsedNewer: new Map(), officers: new Set(), rolePermissions: new Map(), liveDelegations: new Map(),
      validFrom: Number.NEGATIVE_INFINITY, validUntil: Number.NEGATIVE_INFINITY, generation: 0, contested: false,
    };
  }

  // ---- offers

  /** Offers a book: kept when it verifies and names this group. */
  offerBook(book: RoleBook, nowMillis: number): "added" | "known" | "invalid" | "bound" {
    if (book.group !== this.group || !book.verifies()) {
      return "invalid";
    }
    let held = this.books.get(book.issuer);
    if (held === undefined && this.books.size >= MAX_BOOK_ISSUERS) {
      this.boundHits += 1;
      return "bound";
    }
    if (held === undefined) {
      held = [];
      this.books.set(book.issuer, held);
    }
    if (held.some((b) => b.key() === book.key())) {
      return "known";
    }
    held.push(book);
    held.sort(compareBooks);
    if (held.length > MAX_BOOKS_PER_ISSUER) {
      held.shift();
    }
    const result = held.includes(book) ? "added" : "known";
    this.dirty = true;
    this.refresh(nowMillis);
    return result;
  }

  /** Offers a grant written into the `warrants` space. */
  offerGrant(grant: RoleGrant, nowMillis: number): "added" | "known" | "invalid" | "bound" {
    const result = this.add(grant);
    if (result === "added" || result === "known") {
      const fresh = this.markSpaceHeld(grant);
      if (fresh && result === "known") {
        this.fire(); // a hinted grant now read from the space: its grantee may drop it from the hint
      }
    }
    if (result === "added") {
      this.refresh(nowMillis);
    }
    return result;
  }

  private markSpaceHeld(grant: RoleGrant): boolean {
    if (this.spaceHeld.size >= MAX_SUBJECTS * MAX_PER_ISSUER) {
      this.spaceHeld.clear();
    }
    const key = grant.key();
    if (this.spaceHeld.has(key)) {
      return false;
    }
    this.spaceHeld.add(key);
    return true;
  }

  /** Whether the replica holds the grant as an entry of the `warrants` space, where every member reads it. */
  heldInSpace(grant: RoleGrant): boolean {
    return this.spaceHeld.has(grant.key());
  }

  /** Offers the grants of a member's roles hint; returns how many were added. */
  offerHint(grants: readonly RoleGrant[], nowMillis: number): number {
    let added = 0;
    for (const grant of grants) {
      if (this.add(grant) === "added") {
        added++;
      }
    }
    if (added > 0) {
      this.refresh(nowMillis);
    }
    return added;
  }

  private add(grant: RoleGrant): "added" | "known" | "invalid" | "bound" {
    if (grant.group !== this.group || !grant.verifies()) {
      return "invalid";
    }
    let bySigner = this.grants.get(grant.subject);
    if (bySigner === undefined && this.grants.size >= MAX_SUBJECTS && !this.forgetOneUnstood()) {
      this.boundHits += 1;
      return "bound";
    }
    if (bySigner === undefined) {
      bySigner = new Map();
      this.grants.set(grant.subject, bySigner);
    }
    let held = bySigner.get(grant.issuer);
    if (held === undefined) {
      held = [];
      bySigner.set(grant.issuer, held);
    }
    if (held.some((g) => g.key() === grant.key())) {
      return "known";
    }
    held.push(grant);
    held.sort(compareGrants);
    if (held.length > MAX_PER_ISSUER) {
      held.shift();
    }
    if (!held.includes(grant)) {
      return "known"; // older than every grant kept from this signer for this subject
    }
    this.dirty = true;
    return "added";
  }

  /** At the subject bound, forgets one subject no signer with standing named (AZ-J-10). */
  private forgetOneUnstood(): boolean {
    const standing = this.current.standing;
    for (const [subject, bySigner] of this.grants) {
      if (![...bySigner.keys()].some((signer) => standing.has(signer))) {
        this.grants.delete(subject);
        return true;
      }
    }
    return false;
  }

  /** Records the delegations a peer proved, replacing what it proved before (AZ-J-09, D25). */
  proveDelegations(peer: string, proofs: readonly ProvedDelegation[], nowMillis: number): void {
    const nextProofs = new Map<string, ProvedDelegation>();
    for (const p of proofs) {
      const held = nextProofs.get(p.subject);
      // the same delegation presented twice: the founder's signature, else the one that lives longer
      if (held === undefined || (held.signerKeyHex !== null && p.signerKeyHex === null)
          || (held.signerKeyHex === p.signerKeyHex && p.notAfterMillis > held.notAfterMillis)) {
        nextProofs.set(p.subject, p);
      }
    }
    const before = this.delegations.get(peer) ?? new Map<string, ProvedDelegation>();
    const same = before.size === nextProofs.size && [...nextProofs].every(([subject, p]) => {
      const b = before.get(subject);
      return b !== undefined && b.notAfterMillis === p.notAfterMillis && b.signerKeyHex === p.signerKeyHex;
    });
    if (nextProofs.size === 0) {
      this.delegations.delete(peer);
    } else {
      this.delegations.set(peer, nextProofs);
    }
    if (same) {
      return;
    }
    this.dirty = true;
    this.refresh(nowMillis);
  }

  /** The delegation subjects a peer proved that prove now. */
  delegationsOf(peer: string, nowMillis: number): Set<string> {
    return this.liveDelegations(peer, nowMillis, this.view(nowMillis).book);
  }

  private liveDelegations(peer: string, nowMillis: number, book: RoleBook | null): Set<string> {
    const out = new Set<string>();
    for (const [subject, p] of this.delegations.get(peer) ?? []) {
      if (provesAt(p, nowMillis, book)) {
        out.add(subject);
      }
    }
    return out;
  }

  private expiredDelegationsOf(peer: string, nowMillis: number): string[] {
    return [...(this.delegations.get(peer) ?? [])].filter(([, p]) => nowMillis >= p.notAfterMillis).map(([s]) => s).sort();
  }

  private untrustedDelegationsOf(peer: string, nowMillis: number, book: RoleBook | null): string[] {
    return [...(this.delegations.get(peer) ?? [])]
      .filter(([, p]) => nowMillis < p.notAfterMillis && !provesAt(p, nowMillis, book)).map(([s]) => s).sort();
  }

  /** Registers a listener run whenever the view moves; returns its removal. */
  onChange(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  }

  // ---- the view

  /** Recompiles the view when an offer moved it or the clock passed one of its bounds; listeners hear a move. */
  refresh(nowMillis: number): void {
    this.view(nowMillis);
  }

  private view(nowMillis: number): View {
    const v = this.current;
    if (!this.dirty && nowMillis >= v.validFrom && nowMillis < v.validUntil) {
      return v;
    }
    const after = this.compile(nowMillis);
    this.current = after;
    this.dirty = false;
    if (moved(v, after)) {
      this.fire();
    }
    return after;
  }

  private fire(): void {
    for (const listener of [...this.listeners]) {
      try {
        listener();
      } catch {
        // a listener's failure is its own
      }
    }
  }

  private compile(now: number): View {
    this.compiles += 1;
    let standing = new Map<string, SignerStanding>([[this.founder, { standing: "founder", depth: 0 }]]);
    let previous: Map<string, SignerStanding> | null = null;
    let book: RoleBook | null = null;
    let newest = new Map<string, RoleGrant>();
    let converged = false;
    for (let round = 0; round < MAX_ROUNDS; round++) {
      book = this.selectBook(standing);
      newest = this.newestGrants(standing);
      const nextStanding = this.deriveStanding(book, newest, now);
      if (sameStanding(nextStanding, standing)) {
        converged = true;
        break;
      }
      previous = standing;
      standing = nextStanding;
    }
    let contested = false;
    if (!converged) {
      // Two signers revoking each other in a loop: only the standing both of the last two rounds agree on counts.
      const agreed = new Map<string, SignerStanding>();
      for (const [peer, s] of standing) {
        const p = previous?.get(peer);
        if (p !== undefined && p.standing === s.standing && p.depth === s.depth) {
          agreed.set(peer, s);
        }
      }
      agreed.set(this.founder, { standing: "founder", depth: 0 });
      standing = agreed;
      book = this.selectBook(standing);
      newest = this.newestGrants(standing);
      contested = true;
    }
    if (newest.size > MAX_SUBJECTS && this.current.generation > 0) {
      this.boundHits += 1;
      return this.current; // keep the last complete view (AZ-J-10)
    }
    const officers = new Set<string>();
    for (const [subject, g] of newest) {
      if (g.names(OFFICER) && g.liveAt(now) && book !== null && book.lists(subject)) {
        const signer = standing.get(g.issuer);
        if (signer !== undefined && (signer.standing === "founder" || signer.standing === "officer")
            && signer.depth < MAX_CHAIN) {
          officers.add(subject);
        }
      }
    }
    const rolePermissions = new Map<string, readonly Permission[]>();
    if (book !== null) {
      for (const [name, role] of book.roles) {
        rolePermissions.set(name, role.grants);
      }
    }
    const liveDelegations = new Map<string, Set<string>>();
    for (const peer of this.delegations.keys()) {
      const live = this.liveDelegations(peer, now, book);
      if (live.size > 0) {
        liveDelegations.set(peer, live);
      }
    }
    const [validFrom, validUntil] = this.bounds(now);
    this.generation += 1;
    return { book, standing, newest, lapsedNewer: this.lapsedNewer(newest, standing), officers, rolePermissions,
      liveDelegations, validFrom, validUntil, generation: this.generation, contested };
  }

  /** The newest book whose signer has standing, walking every such book oldest first (D23 needs the one before). */
  private selectBook(standing: Map<string, SignerStanding>): RoleBook | null {
    const candidates: RoleBook[] = [];
    for (const [issuer, held] of this.books) {
      if (standing.has(issuer)) {
        candidates.push(...held);
      }
    }
    candidates.sort(compareBooks);
    let counted: RoleBook | null = null;
    for (const b of candidates) {
      if (bookRefusal(b, standing.get(b.issuer)!.standing, counted) === null) {
        counted = b;
      }
    }
    return counted;
  }

  /**
   * Per subject, the grant that counts: each signer's newest allowed grant, folded oldest first, each replacing the
   * counted one only when it outranks it (D46, replaceRefusal).
   */
  private newestGrants(standing: Map<string, SignerStanding>): Map<string, RoleGrant> {
    const out = new Map<string, RoleGrant>();
    for (const [subject, bySigner] of this.grants) {
      const candidates: RoleGrant[] = [];
      for (const [signer, list] of bySigner) {
        const s = standing.get(signer);
        if (s === undefined) {
          continue;
        }
        for (let i = list.length - 1; i >= 0; i--) {
          const g = list[i]!;
          if (grantRefusal(g, s.standing) === null) {
            candidates.push(g);
            break; // the newest from this signer that its rules allow
          }
        }
      }
      candidates.sort(compareGrants);
      let counted: RoleGrant | null = null;
      for (const g of candidates) {
        if (counted === null || replaceRefusal(standing.get(counted.issuer)!.standing, counted.roles,
            standing.get(g.issuer)!.standing, g.roles) === null) {
          counted = g;
        }
      }
      if (counted !== null) {
        out.set(subject, counted);
      }
    }
    return out;
  }

  /** Standing from the counted book and grants: a tree rooted at the founder, at most MAX_CHAIN grants deep. */
  private deriveStanding(book: RoleBook | null, newest: Map<string, RoleGrant>, now: number): Map<string, SignerStanding> {
    const out = new Map<string, SignerStanding>([[this.founder, { standing: "founder", depth: 0 }]]);
    for (let depth = 1; depth <= MAX_CHAIN; depth++) {
      let grew = false;
      for (const [subject, g] of newest) {
        if (!isPeerSubject(subject)) {
          continue; // D21: only peers sign
        }
        const peer = subject.substring(PEER_PREFIX.length);
        if (out.has(peer) || this.signerRevoked(peer) || !g.liveAt(now)) {
          continue;
        }
        const signer = out.get(g.issuer);
        if (signer === undefined || signer.depth !== depth - 1) {
          continue;
        }
        const signerIsOfficer = signer.standing === "founder" || signer.standing === "officer";
        if (g.names(OFFICER) && signerIsOfficer && book !== null && book.lists(subject)) {
          out.set(peer, { standing: "officer", depth });
          grew = true;
        } else if (g.names(STEWARD)) {
          // an officer grant the book does not list gives no standing; only steward does below officer
          out.set(peer, { standing: "steward", depth });
          grew = true;
        }
      }
      if (!grew) {
        break;
      }
    }
    return out;
  }

  /** Per subject, the newest grant from a signer without standing that is newer than the counted one (for explain). */
  private lapsedNewer(newest: Map<string, RoleGrant>, standing: Map<string, SignerStanding>): Map<string, RoleGrant> {
    const out = new Map<string, RoleGrant>();
    for (const [subject, bySigner] of this.grants) {
      const counted = newest.get(subject);
      for (const [signer, list] of bySigner) {
        if (standing.has(signer) || list.length === 0) {
          continue;
        }
        const g = list[list.length - 1]!;
        const held = out.get(subject);
        if ((counted === undefined || compareGrants(g, counted) > 0) && (held === undefined || compareGrants(g, held) > 0)) {
          out.set(subject, g);
        }
      }
    }
    return out;
  }

  /** The instants between which the view's liveness does not move, over every grant and proved delegation held. */
  private bounds(now: number): [number, number] {
    let from = Number.NEGATIVE_INFINITY;
    let until = Number.POSITIVE_INFINITY;
    const edge = (at: number): void => {
      if (at > now) {
        until = Math.min(until, at);
      } else {
        from = Math.max(from, at);
      }
    };
    for (const bySigner of this.grants.values()) {
      for (const list of bySigner.values()) {
        for (const g of list) {
          edge(floorMillis(g.notBeforeNanos - MAX_DRIFT_NANOS));
          edge(floorMillis(g.notAfterNanos));
        }
      }
    }
    for (const proved of this.delegations.values()) {
      for (const p of proved.values()) {
        edge(p.notAfterMillis);
      }
    }
    return [from, until];
  }

  // ---- reading the view

  /** The counted book, or null before any. */
  book(nowMillis: number): RoleBook | null {
    return this.view(nowMillis).book;
  }

  /** The version of the counted book, 0 before any. */
  bookVersion(nowMillis: number): bigint {
    return this.view(nowMillis).book?.version ?? 0n;
  }

  standing(signer: string, nowMillis: number): Standing {
    return this.view(nowMillis).standing.get(signer)?.standing ?? "none";
  }

  /** The newest counted grant for a subject, live or not. */
  grant(subject: string, nowMillis: number): RoleGrant | null {
    return this.view(nowMillis).newest.get(subject) ?? null;
  }

  /**
   * WarrantsIndex.personRoles (srad/person-subject.md; SPEC §7.5a "Person subjects", draft): of the counted grant of a
   * `person:` subject, when it is live, each role the counted book defines as a custom role carrying no permission
   * ({@link personRole}). A lookup only: no agent, peer or delegation is judged under a person subject
   * ({@link subjectsOf}), so a person grant admits no write, take or read, gives no standing and never rides the hint.
   * An app asks it at each act, so a revocation counts from the next act. Sorted; empty with no live grant or no book.
   * Throws when the subject is not a `person:` subject.
   */
  personRoles(subject: string, nowMillis: number): string[] {
    if (!isPersonSubject(subject)) {
      throw new RangeError(`not a person: subject: ${subject}`);
    }
    const v = this.view(nowMillis);
    const g = v.newest.get(subject);
    if (g === undefined || g.revokes || v.book === null || !g.liveAt(nowMillis)) {
      return [];
    }
    return g.roles.filter((role) => personRole(role, v.book)).sort();
  }

  /**
   * WarrantsIndex.heldUntil (task 3fd3cc49): the latest `notAfter`, in milliseconds, of every grant this index holds for
   * a subject, from any signer, counted or not: how long a revocation of the subject must be kept. Null when it holds
   * none.
   */
  heldUntil(subject: string): number | null {
    const bySigner = this.grants.get(subject);
    if (bySigner === undefined) {
      return null;
    }
    let latest: bigint | null = null;
    for (const list of bySigner.values()) {
      for (const g of list) {
        if (latest === null || g.notAfterNanos > latest) {
          latest = g.notAfterNanos;
        }
      }
    }
    return latest === null ? null : Number(latest / NANOS_PER_MILLI);
  }

  /** Every subject's newest counted grant. */
  countedGrants(nowMillis: number): ReadonlyMap<string, RoleGrant> {
    return this.view(nowMillis).newest;
  }

  contested(nowMillis: number): boolean {
    return this.view(nowMillis).contested;
  }

  /** The officers: the founder, then every listed subject with a live officer grant from the founder or an officer. */
  officers(nowMillis: number): string[] {
    return [peerSubject(this.founder), ...[...this.view(nowMillis).officers].sort()];
  }

  /** The subjects an agent is judged under: its peer, itself, and each delegation its peer proves now. */
  subjectsOf(agent: string, nowMillis: number): string[] {
    return this.subjectsIn(agent, nowMillis, this.view(nowMillis));
  }

  private subjectsIn(agent: string, nowMillis: number, v: View): string[] {
    const out = [peerSubject(peerOf(agent))];
    if (localOf(agent) !== PEER_ASKS) {
      out.push(agentSubject(agent));
    }
    out.push(...[...this.liveDelegations(peerOf(agent), nowMillis, v.book)].sort());
    return out;
  }

  isOfficer(agent: string, nowMillis: number): boolean {
    return this.officerIn(agent, this.view(nowMillis));
  }

  private officerIn(agent: string, v: View): boolean {
    if (peerOf(agent) === this.founder) {
      return true;
    }
    return v.officers.has(peerSubject(peerOf(agent)))
      || (localOf(agent) !== PEER_ASKS && v.officers.has(agentSubject(agent)));
  }

  // ---- read secrecy (SPEC §7.5a "Read secrecy"; srad/authorization.md D29, D29a, D29g)

  /** Per-peer answers of the view they were computed under, dropped when the view moves. */
  private peerAnswers: { view: View; answers: Map<string, boolean> } | null = null;

  /**
   * WarrantsIndex.peerReads: whether a peer reads a space now, as a holder judges whom it serves (D29a). The founder and
   * every officer peer do (an officer listed by its peer subject or by any of its agents); in a space that is not
   * `closed` every peer does; in a `closed` space a peer does when its peer subject, a delegation it proved that proves
   * now, or the subject of any of its agents holds a live counted grant of a role with `read` on the space for every
   * kind (`read <space>` or `read *`), or with `take` on it of any kind, own or any (D29g: take implies serving). A
   * `read` limited to one kind serves no stream, since a stream carries every kind. `warrants` is read by every peer.
   * Before any book counts every space is `closed` (D27), so only the founder reads.
   */
  peerReads(peer: string, space: string, nowMillis: number): boolean {
    return this.peerMay(peer, READ, space, nowMillis);
  }

  /**
   * WarrantsIndex.peerWrites: whether a peer may write into a space now by its roles (D29b), as {@link peerReads}
   * judges, with `write` of any kind, own or any. A `closed` space's writer without `read` is a drop box.
   */
  peerWrites(peer: string, space: string, nowMillis: number): boolean {
    return this.peerMay(peer, WRITE, space, nowMillis);
  }

  private peerMay(peer: string, verb: string, space: string, nowMillis: number): boolean {
    const v = this.view(nowMillis);
    let cache = this.peerAnswers;
    if (cache === null || cache.view !== v) {
      cache = { view: v, answers: new Map() };
      this.peerAnswers = cache;
    }
    const key = `${verb}\u0000${space}\u0000${peer}`;
    const known = cache.answers.get(key);
    if (known !== undefined) {
      return known;
    }
    const may = this.computePeerMay(v, peer, verb, space, nowMillis);
    if (cache.answers.size < PEER_ANSWERS_MAX) {
      cache.answers.set(key, may);
    }
    return may;
  }

  private computePeerMay(v: View, peer: string, verb: string, space: string, nowMillis: number): boolean {
    if (space === SPACE) {
      return verb === READ || peer === this.founder; // every member reads warrants
    }
    if (peer === this.founder) {
      return true;
    }
    for (const officer of v.officers) {
      if (namesSigner(officer, peer)) {
        return true;
      }
    }
    if (postureOf(v.book, space) !== "closed") {
      return true;
    }
    const subjects: string[] = [];
    for (const subject of v.newest.keys()) {
      if (namesSigner(subject, peer)) {
        subjects.push(subject);
      }
    }
    subjects.push(...(v.liveDelegations.get(peer) ?? []));
    for (const subject of subjects) {
      const g = v.newest.get(subject);
      if (g === undefined || !g.liveAt(nowMillis)) {
        continue;
      }
      for (const role of g.roles) {
        for (const p of v.rolePermissions.get(role) ?? []) {
          if (!p.isOperation && coversSpace(p, space) && grantsServing(verb, p)) {
            return true;
          }
        }
      }
    }
    return false;
  }

  /** The roles an agent holds now: its live grants' roles, `member` unless observer alone, `officer` for an officer. */
  roles(agent: string, nowMillis: number): string[] {
    const v = this.view(nowMillis);
    const granted = this.granted(agent, v, nowMillis);
    const out = new Set(granted);
    if (this.officerIn(agent, v)) {
      out.add(OFFICER);
    } else {
      out.delete(OFFICER);
    }
    if (!observerOnly(granted)) {
      out.add(MEMBER);
    }
    return [...out].sort();
  }

  /**
   * The roles an agent holds for an act (D65): of each of its subjects' counted grants, one live on the judge's clock,
   * or one that names roles and was live at the act's own time (`actMillis`, before the judge's clock; 0 for an act
   * judged as it happens). A grant that names no role, a revocation, counts for no act.
   */
  private granted(agent: string, v: View, nowMillis: number, actMillis = 0): Set<string> {
    const roles = new Set<string>();
    for (const subject of this.subjectsIn(agent, nowMillis, v)) {
      const g = v.newest.get(subject);
      if (g !== undefined && countsFor(g, nowMillis, actMillis > 0 ? actMillis : null)) {
        g.roles.forEach((r) => roles.add(r));
      }
    }
    return roles;
  }

  // ---- judging

  /**
   * WarrantsIndex.judge: one act of one agent on one entry. An officer may do anything; a reserved kind needs a
   * permission naming it; an attested tag needs `stamp` for it; otherwise the space's posture gives a member what
   * SPEC §7.5a says and the agent's roles add their permissions. Before any book counts every space is closed (D27).
   *
   * `actMillis` (D65) is the act's own time, for a merged entry's write, renewal or completion, or a merged take
   * claim: a grant that names roles and was live then counts for the act even after it ended, so what a party did
   * while it held the role still merges here after the party retired; a revocation counts for no act. 0 judges the
   * act as it happens.
   */
  judge(agent: string, verb: string, space: string, kind: string | null, own: boolean,
        tags: { readonly [key: string]: unknown }, nowMillis: number, actMillis = 0): Decision {
    const v = this.view(nowMillis);
    const whose = own ? OWN : ANY;
    if (this.officerIn(agent, v)) {
      return allow("officer: every right", true);
    }
    const granted = [...this.granted(agent, v, nowMillis, actMillis)].sort();
    const member = !observerOnly(new Set(granted));
    const book = v.book;
    const posture = postureOf(book, space);
    const isReserved = reserved(kind);
    const attested = book === null ? [] : book.attestedOf(space);
    const claimed: string[] = [];
    if (verb === WRITE && attested.length > 0) {
      for (const key of Object.keys(tags)) {
        if (attested.includes(key)) {
          claimed.push(key);
        }
      }
      claimed.sort();
    }
    const byPosture = !isReserved && (member ? memberMay(posture, verb, whose) : verb === READ && posture !== "closed");
    let covering: Permission | null = null;
    let spaceNamed = false;
    let ownOnly = false;
    search:
    for (const role of granted) {
      const perms = v.rolePermissions.get(role);
      if (perms === undefined) {
        continue;
      }
      for (const p of perms) {
        if (p.isOperation || p.verb !== verb || !coversSpace(p, space)) {
          continue;
        }
        spaceNamed = true;
        if (!coversKind(p, kind)) {
          continue;
        }
        if (p.whose !== ANY && !own) {
          ownOnly = true;
          continue;
        }
        covering = p;
        break search;
      }
    }
    const acts = byPosture || covering !== null;
    const stamps = claimed.length === 0 || this.stampsAll(v, granted, space, kind, claimed);
    const neededWhose = verb === WRITE ? OWN : whose;
    const neededKind = shortKind(kind);
    let needed: string;
    try {
      needed = Permission.of(verb, space, neededKind, neededWhose, claimed.length === 0 ? null : claimed).text();
    } catch {
      // D36: a space or tag no permission can hold is written as it is; the refusal is counted either way
      needed = `${verb} ${space}${neededKind === null ? "" : `/${neededKind}`} ${neededWhose}`
        + (claimed.length === 0 ? "" : ` ${STAMP} ${[...claimed].sort(keyOrder).join(",")}`);
    }
    if (acts && stamps) {
      return allow(covering !== null ? `allowed by ${covering.text()} (roles ${granted.join(",")})`
        : `allowed by posture ${posture}${member ? "" : " (observer)"}`, false);
    }
    const reason = acts ? "stamp" : this.refusalReason(agent, v, nowMillis, isReserved, spaceNamed, ownOnly, granted);
    const explain = `${needed} needs ${this.holders(v, verb, space, kind, own, claimed)}; posture ${posture}`
      + `${member ? "" : ", observer only"}; roles ${granted.length === 0 ? "none" : granted.join(",")}; book `
      + `${book === null ? "none" : `v${book.version}`}${this.reasonDetail(reason, agent, v, nowMillis)}`;
    return refuse(reason, explain);
  }

  private stampsAll(v: View, granted: string[], space: string, kind: string | null, claimed: string[]): boolean {
    const covered = new Set<string>();
    for (const role of granted) {
      for (const p of v.rolePermissions.get(role) ?? []) {
        if (p.verb === WRITE && p.stamp !== null && coversSpace(p, space) && coversKind(p, kind)) {
          p.stamp.forEach((t) => covered.add(t));
        }
      }
    }
    return claimed.every((t) => covered.has(t));
  }

  private refusalReason(agent: string, v: View, now: number, isReserved: boolean, spaceNamed: boolean,
                        ownOnly: boolean, granted: string[]): string {
    const subjects = this.subjectsIn(agent, now, v);
    if (subjects.some((s) => v.lapsedNewer.has(s))) {
      return "standing";
    }
    for (const subject of subjects) {
      const g = v.newest.get(subject);
      if (g !== undefined && !g.revokes && g.expiredAt(now)) {
        return "expired";
      }
    }
    for (const subject of this.expiredDelegationsOf(peerOf(agent), now)) {
      const g = v.newest.get(subject);
      if (g !== undefined && !g.revokes) {
        return "expired"; // the grant may be live, but the delegation that proved the subject is not
      }
    }
    for (const subject of this.untrustedDelegationsOf(peerOf(agent), now, v.book)) {
      const g = v.newest.get(subject);
      if (g !== undefined && !g.revokes) {
        return "standing"; // D25: the delegation's signer is no key the counted book trusts
      }
    }
    if (v.book === null) {
      return "no-book"; // D27: closed until the book arrives
    }
    const version = v.book.version;
    if (subjects.some((s) => (v.newest.get(s)?.book ?? 0n) > version)) {
      return "late-book";
    }
    if (ownOnly) {
      return "others";
    }
    if (spaceNamed || isReserved) {
      return "kind";
    }
    if (granted.length === 0) {
      return "no-grant";
    }
    return "posture";
  }

  private reasonDetail(reason: string, agent: string, v: View, now: number): string {
    switch (reason) {
      case "standing": {
        for (const subject of this.subjectsIn(agent, now, v)) {
          const lapsed = v.lapsedNewer.get(subject);
          if (lapsed !== undefined) {
            return `; the newest grant for ${subject} (v${lapsed.version}) is from ${lapsed.issuer}, which has no standing`;
          }
        }
        const untrusted = this.untrustedDelegationsOf(peerOf(agent), now, v.book);
        return untrusted.length === 0 ? "" : `; the delegation that proves ${untrusted.join(",")} was signed by a key `
          + "the book does not trust (delegationKeys)";
      }
      case "expired":
        return this.expiredDelegationsOf(peerOf(agent), now).some((d) => v.newest.has(d))
          ? "; the delegation that proves the granted subject has expired" : "; the newest grant has passed notAfter";
      case "late-book":
        return "; a grant names a newer book than this replica holds";
      case "no-book":
        return "; this replica holds no counted role book yet, so every space is closed until it arrives (D27)";
      default:
        return "";
    }
  }

  /** Who holds a permission covering the act: the book's custom roles that do, and officer. */
  private holders(v: View, verb: string, space: string, kind: string | null, own: boolean, claimed: string[]): string {
    const names = new Set<string>();
    for (const [name, perms] of v.rolePermissions) {
      for (const p of perms) {
        if (!p.isOperation && p.verb === verb && coversSpace(p, space) && coversKind(p, kind)
            && (own || p.whose === ANY)
            && (claimed.length === 0 || (p.stamp !== null && claimed.every((t) => p.stamp!.includes(t))))) {
          names.add(name);
        }
      }
    }
    names.add(OFFICER);
    return `role ${[...names].sort().join(" or ")}`;
  }

  /**
   * WarrantsIndex.judgeOperation: null when the book names no `op` permission for the operation (the group's other
   * authorizer answers); else whether the agent's roles hold one for the scope.
   */
  judgeOperation(agent: string, operation: string, scope: string, nowMillis: number): boolean | null {
    const v = this.view(nowMillis);
    let named = false;
    for (const perms of v.rolePermissions.values()) {
      if (perms.some((p) => p.isOperation && p.op === operation)) {
        named = true;
      }
    }
    if (!named) {
      return null;
    }
    if (this.officerIn(agent, v)) {
      return true;
    }
    for (const role of this.granted(agent, v, nowMillis)) {
      for (const p of v.rolePermissions.get(role) ?? []) {
        if (p.isOperation && p.op === operation && (p.scope === null || p.scope === scope)) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * WarrantsIndex.judgeRecord: a book or grant written into `warrants` must verify, name this group, be signed by the
   * writer's own peer, and come from a signer whose standing allows it. A forgery strikes; late evidence does not.
   */
  judgeRecord(value: RoleBook | RoleGrant | null, writer: string, nowMillis: number): RecordVerdict {
    if (value instanceof RoleBook) {
      if (value.group !== this.group || !value.verifies() || value.issuer !== peerOf(writer)) {
        return { counts: false, reason: "forged", strikes: true, explain: "a role book that does not verify, names "
          + "another group or was written by a peer other than its signer" };
      }
      const v = this.view(nowMillis);
      const s = v.standing.get(value.issuer)?.standing ?? "none";
      const refusal = bookRefusal(value, s, v.book);
      return refusal !== null ? { counts: false, reason: reasonOf(refusal), strikes: false, explain: refusal }
        : { counts: true, reason: null, strikes: false, explain: `book v${value.version} from a ${s}` };
    }
    if (value instanceof RoleGrant) {
      if (value.group !== this.group || !value.verifies() || value.issuer !== peerOf(writer)) {
        return { counts: false, reason: "forged", strikes: true, explain: "a role grant that does not verify, names "
          + "another group or was written by a peer other than its signer" };
      }
      const v = this.view(nowMillis);
      const s = v.standing.get(value.issuer)?.standing ?? "none";
      let refusal = grantRefusal(value, s);
      const counted = v.newest.get(value.subject);
      if (refusal === null && counted !== undefined && compareGrants(value, counted) > 0) {
        // D46: a newer grant that does not outrank the counted one never counts; it verifies, so no strike
        refusal = replaceRefusal(v.standing.get(counted.issuer)?.standing ?? "none", counted.roles, s, value.roles);
      }
      return refusal !== null ? { counts: false, reason: reasonOf(refusal), strikes: false, explain: refusal }
        : { counts: true, reason: null, strikes: false, explain: `grant v${value.version} for ${value.subject} from a ${s}` };
    }
    return { counts: false, reason: "forged", strikes: true,
      explain: "an entry of a reserved warrants kind that does not decode" };
  }

  /** A stable digest of the view (the book, the standing and the counted grants), to compare replicas in tests. */
  digest(nowMillis: number): string {
    const v = this.view(nowMillis);
    const out: string[] = [`book=${v.book === null ? "none" : `${v.book.version}/${v.book.issuer}/${toHex(v.book.sig ?? new Uint8Array())}`}`];
    for (const [p, s] of [...v.standing].sort(([a], [b]) => (a < b ? -1 : 1))) {
      out.push(`s:${p}=${s.standing}@${s.depth}`);
    }
    for (const [subject, g] of [...v.newest].sort(([a], [b]) => (a < b ? -1 : 1))) {
      out.push(`g:${subject}=${g.version}/${g.issuer}/${g.roles.join(",")}`);
    }
    out.push(`officers=${[...v.officers].sort().join(",")}`);
    return out.join(";");
  }
}

function floorMillis(nanos: bigint): number {
  const q = nanos / NANOS_PER_MILLI;
  return Number(nanos < 0n && q * NANOS_PER_MILLI !== nanos ? q - 1n : q);
}

function sameStanding(a: Map<string, SignerStanding>, b: Map<string, SignerStanding>): boolean {
  if (a.size !== b.size) {
    return false;
  }
  for (const [peer, s] of a) {
    const t = b.get(peer);
    if (t === undefined || t.standing !== s.standing || t.depth !== s.depth) {
      return false;
    }
  }
  return true;
}

function sameKeys<V>(a: Map<string, V>, b: Map<string, V>, same: (x: V, y: V) => boolean): boolean {
  if (a.size !== b.size) {
    return false;
  }
  for (const [k, x] of a) {
    const y = b.get(k);
    if (y === undefined || !same(x, y)) {
      return false;
    }
  }
  return true;
}

function sameSet(a: Set<string>, b: Set<string>): boolean {
  return a.size === b.size && [...a].every((x) => b.has(x));
}

function moved(a: View, b: View): boolean {
  return a.book !== b.book || !sameStanding(a.standing, b.standing)
    || !sameKeys(a.newest, b.newest, (x, y) => x.key() === y.key())
    || !sameSet(a.officers, b.officers)
    || !sameKeys(a.liveDelegations, b.liveDelegations, sameSet);
}

/** The most per-peer answers kept for one view (WarrantsIndex.PEER_ANSWERS_MAX); past it each is computed afresh. */
export const PEER_ANSWERS_MAX = 65_536;

/**
 * WarrantsIndex.grantsServing: whether a permission counts toward a peer's `verb` on a closed space for serving (D29a,
 * D29g): for `read`, a `read` without a kind, or a `take` of any kind, own or any; for `write`, a `write` of any kind.
 */
function grantsServing(verb: string, p: Permission): boolean {
  if (verb === READ) {
    return (p.verb === READ && p.kind === null) || p.verb === TAKE;
  }
  return p.verb === verb;
}

function observerOnly(granted: Set<string>): boolean {
  const rest = new Set(granted);
  rest.delete(MEMBER);
  return rest.size === 1 && rest.has(OBSERVER);
}

/** A space's posture under the counted book; closed before any book counts (D27). */
export function postureOf(book: RoleBook | null, space: string): Posture {
  return book === null ? "closed" : book.postureOf(space);
}

/** Whether a permission's space covers a space: the same name, or `*` for every space but `warrants`. */
export function coversSpace(p: Permission, space: string): boolean {
  return p.space === EVERY_SPACE ? space !== SPACE : p.space === space;
}

/** Whether a permission's kind covers an entry's schema name: none covers every unreserved kind; else {@link kindCovers}. */
export function coversKind(p: Permission, kind: string | null): boolean {
  if (p.kind === null) {
    return !reserved(kind);
  }
  return kindCovers(p.kind, kind);
}

/**
 * Whether a permission's kind covers an entry's schema name (SPEC §7.5a, D36): the two are equal, or the kind is
 * the name's tail after a `.`, `$` or `/` boundary (`ChatMessage` covers `https://example.org/a2ui/v1/ChatMessage`).
 */
export function kindCovers(kind: string, schemaName: string | null): boolean {
  if (schemaName === null || !schemaName.endsWith(kind)) {
    return false;
  }
  const at = schemaName.length - kind.length;
  return at === 0 || ".$/".includes(schemaName.charAt(at - 1));
}

/** Whether a schema name is one of the reserved kinds: the two warrants records and the space credential. */
export function reserved(kind: string | null): boolean {
  return kind !== null && (kind === BOOK_TYPE || kind === GRANT_TYPE || kind === CREDENTIAL_TYPE);
}

/**
 * The kind a refusal names a schema name by (D36): its tail after the last `.`, `$` or `/` when that tail is a
 * valid kind, else the full name when it is one, else null.
 */
export function shortKind(kind: string | null): string | null {
  if (kind === null) {
    return null;
  }
  const cut = Math.max(kind.lastIndexOf("."), kind.lastIndexOf("$"), kind.lastIndexOf("/"));
  const tail = kind.substring(cut + 1);
  if (validKind(tail)) {
    return tail;
  }
  return validKind(kind) ? kind : null;
}

/** A refusal's reason word: the text before its first colon. */
function reasonOf(refusal: string): string {
  const colon = refusal.indexOf(":");
  return colon < 0 ? refusal : refusal.substring(0, colon);
}

// ------------------------------------------------------------------ admission (WarrantsAdmission)

/** Scope of an act, as SpaceAdmission names it. */
export type Scope = "WRITE" | "TAKE";

/**
 * ReconcilableState.Serving (SPEC §7.5a "Read secrecy", §5.3 "Gated streams"; srad/authorization.md D29): how a replica
 * serves a stream to one member. `FULL`: both read, every path as before. `COLLECT`: this replica reads and the member
 * only writes (a drop box): it pulls the member's own entries with acknowledgements and serves it nothing else.
 * `DELIVER`: this replica only writes and the member reads: it pushes its own entries and answers the member's pulls
 * with them, and offers the stream in nothing it opens. `NONE`: left out both ways.
 */
export type Serving = "FULL" | "COLLECT" | "DELIVER" | "NONE";

/** Serving.pushes: whether a replica pushes the stream's items to the member (rumors). */
export function servingPushes(serving: Serving): boolean {
  return serving === "FULL" || serving === "DELIVER";
}

/** Serving.answers: whether a replica answers the member's pulls of the stream (deltas, fetches by id, payloads). */
export function servingAnswers(serving: Serving): boolean {
  return serving === "FULL" || serving === "DELIVER";
}

/**
 * GossipBus.WITHHELD_KINDS: what a holder counts when a member asks of a stream that is not served to it. No honest
 * member asks, so each count is a stale view or a member trying a way in.
 */
export const WITHHELD_KINDS: readonly string[] = ["digest", "want", "pull", "fetch", "audit", "displaced", "graft",
  "probe", "relay", "payload"];

/** GroupWarrants.spaceOf: the space a gossip stream belongs to (`space:<name>`, `pdt:<space>:<ref>`), or null. */
export function spaceOfStream(streamId: string): string | null {
  if (streamId.startsWith("space:")) {
    return streamId.substring("space:".length);
  }
  if (streamId.startsWith("pdt:")) {
    const end = streamId.indexOf(":", "pdt:".length);
    return end < 0 ? null : streamId.substring("pdt:".length, end);
  }
  return null;
}

/** What a replica knows of one entry for a judgement (SpaceAdmission.EntryFacts). */
export type EntryFacts = {
  kind: string | null;
  /** The entry's writer (an AgentId), or null when unknown. */
  owner: string | null;
  tags: { readonly [key: string]: unknown };
  /** The decoded value: for the warrants kinds, the record, or null when it does not decode. */
  value: () => RoleBook | RoleGrant | null;
  /**
   * The act's own time, the physical part of its stamp (a merged record's `issued`, a renewal's lease stamp, a merged
   * claim's `stamp`), or absent or 0 for an act this replica judges as it happens (D65).
   */
  actMillis?: number;
};

/** The value of a `warrants` entry's payload, read strictly as its reserved kind, or null when it does not decode. */
export function decodeWarrantsValue(kind: unknown, payload: Uint8Array | null): RoleBook | RoleGrant | null {
  if (payload === null) {
    return null;
  }
  try {
    return kind === BOOK_TYPE ? readBook(payload) : kind === GRANT_TYPE ? readGrant(payload) : null;
  } catch {
    return null;
  }
}

/** What the group binds to: its peer's identity, clock and revocations, and how it writes into `warrants`. */
export interface WarrantsHost {
  readonly identity: Identity;
  readonly group: string;
  now(): number;
  /** Whether the group revoked a peer: a revoked signer has no standing. */
  peerRevoked(peer: string): boolean;
  /** Whether the group revoked a delegation (a JOIN_CREDENTIAL revocation of its hash): it proves nothing. */
  delegationRevoked(hash: Uint8Array): boolean;
  /** Writes one entry into the `warrants` space as this peer's agent; returns its id. */
  writeWarrantsEntry(type: string, value: Dict, leaseMillis: number): string;
}

/** Options of a warranted group: the founder that roots standing, the grants a launcher handed this peer, more credential hint keys. */
export type WarrantsOptions = {
  /** The founder's PeerID; the verified founding's issuer when the peer joined by GroupID. */
  founder?: string;
  /** GrantSource: `aspace:roles` texts (base64url of 1 to 4 signed grants), or grants already read. */
  grants?: readonly (string | RoleGrant)[];
  /** Hint keys beside `aspace:join` whose delegated credentials prove `delegation:` subjects (D25, `bma.credential`). */
  credentialHints?: readonly string[];
};

/**
 * One warranted group as this peer binds it (GroupWarrants plus the per-space WarrantsAdmission): the index, the hint
 * this peer carries, the delegations members prove, the judge a replica asks per entry, and, for founders, officers
 * and stewards, the writers of books and grants.
 */
export class Warrants {
  readonly index: WarrantsIndex;
  readonly sourced: readonly RoleGrant[];
  readonly credentialHints: readonly string[];
  /** The `aspace:roles` value this peer carries now, or null when it carries none. */
  publishedHint: string | null = null;
  private ownProved: string | null = null;
  private lastBookWrite: number | null = null;
  private readonly hintListeners = new Set<(value: string | null) => void>();

  constructor(private readonly host: WarrantsHost, readonly founder: string, options: WarrantsOptions = {}) {
    this.index = new WarrantsIndex(host.group, founder, (peer) => host.peerRevoked(peer));
    const grants: RoleGrant[] = [];
    for (const g of options.grants ?? []) {
      for (const grant of typeof g === "string" ? parseGrants(g, "the configured grant") : [g]) {
        // a person: grant never rides the roles hint (srad/person-subject.md decision 3)
        if (grant.group === host.group && grant.verifies() && !grants.some((h) => h.key() === grant.key())
            && !isPersonSubject(grant.subject)) {
          grants.push(grant);
        }
      }
    }
    grants.sort((a, b) => compareGrants(b, a));
    this.sourced = fitHint(grants);
    const keys = [social.JOIN_HINT];
    for (const key of options.credentialHints ?? []) {
      if (key.trim().length > 0 && !keys.includes(key.trim())) {
        keys.push(key.trim());
      }
    }
    this.credentialHints = keys;
    this.index.offerHint(this.sourced, host.now());
    this.index.onChange(() => this.republish());
    this.republish();
  }

  /** Hears the hint value change (the peer re-advertises). */
  onHintChange(listener: (value: string | null) => void): () => void {
    this.hintListeners.add(listener);
    return () => { this.hintListeners.delete(listener); };
  }

  /** GroupWarrants.onHints: a member's roles hint and the delegations its credential hints prove. */
  onHints(peer: string, hints: { readonly [key: string]: unknown }): void {
    const now = this.host.now();
    const roles = hints[ROLES_HINT];
    if (typeof roles === "string") {
      try {
        this.index.offerHint(readHint(roles), now);
      } catch {
        // a roles hint that does not read counts as absent
      }
    }
    this.index.proveDelegations(peer, this.delegationsOf(peer, this.credentialHints.map((k) => hints[k])), now);
  }

  /** GroupWarrants.ownCredentials: the delegations this peer's own credential hints prove, for its own judgements. */
  proveOwn(hints: { readonly [key: string]: unknown }): void {
    const values = this.credentialHints.map((k) => (typeof hints[k] === "string" ? hints[k] as string : ""));
    const key = values.join("\n");
    if (key === this.ownProved) {
      return;
    }
    this.ownProved = key;
    this.index.proveDelegations(this.host.identity.peerId, this.delegationsOf(this.host.identity.peerId, values),
      this.host.now());
    this.republish();
  }

  private delegationsOf(peer: string, credentials: readonly unknown[]): ProvedDelegation[] {
    const out: ProvedDelegation[] = [];
    for (const credential of credentials) {
      const proof = provenDelegation(credential, peer, this.host.group, this.founder);
      if (proof === null || this.host.delegationRevoked(proof.hash)) {
        continue;
      }
      out.push({ subject: delegationSubject(proof.hash), notAfterMillis: proof.notAfterMillis,
        signerKeyHex: proof.founder ? null : toHex(proof.signerKey) });
    }
    return out;
  }

  /**
   * GroupWarrants.republish: the grants only this peer holds (its own subjects' grants not read in `warrants`, and the
   * sourced ones not superseded), peer subjects first, then delegations, newest first, fitted to the hint's bounds.
   */
  private republish(): void {
    const now = this.host.now();
    const self = this.host.identity.peerId;
    const mine = this.index.subjectsOf(`${self}/${PEER_ASKS}`, now);
    const agentPrefix = `${AGENT_PREFIX}${self}/`;
    const grants: RoleGrant[] = [];
    for (const [subject, g] of this.index.countedGrants(now)) {
      if ((mine.includes(subject) || subject.startsWith(agentPrefix)) && !this.index.heldInSpace(g)) {
        grants.push(g);
      }
    }
    for (const g of this.sourced) {
      const counted = this.index.grant(g.subject, now);
      if (!grants.some((h) => h.key() === g.key()) && !this.index.heldInSpace(g)
          && (counted === null || compareGrants(g, counted) >= 0)) {
        grants.push(g);
      }
    }
    const rank = (g: RoleGrant): number => (g.subject.startsWith(PEER_PREFIX) ? 0 : g.subject.startsWith(DELEGATION_PREFIX) ? 1 : 2);
    grants.sort((a, b) => rank(a) - rank(b) || compareGrants(b, a));
    const carried = fitHint(grants);
    const value = carried.length === 0 ? null : hint(carried);
    if (value !== this.publishedHint) {
      this.publishedHint = value;
      for (const listener of [...this.hintListeners]) {
        listener(value);
      }
    }
  }

  // ---- the Warrants view

  /** The roles an agent holds now (this peer, judged as a peer, when none is named). */
  roles(agent: string = `${this.host.identity.peerId}/${PEER_ASKS}`): string[] {
    return this.index.roles(agent, this.host.now());
  }

  /** Whether an agent may act: `verb` read, write or take, on its own entry or another's. */
  permits(agent: string, verb: string, space: string, kind: string | null = null, own = true): boolean {
    return this.index.judge(agent, verb, space, kind, own, {}, this.host.now()).permitted;
  }

  /** Why an act is allowed or refused. */
  explain(agent: string, verb: string, space: string, kind: string | null = null, own = true): string {
    return this.index.judge(agent, verb, space, kind, own, {}, this.host.now()).explain;
  }

  officers(): string[] {
    return this.index.officers(this.host.now());
  }

  book(): RoleBook | null {
    return this.index.book(this.host.now());
  }

  onChange(listener: () => void): () => void {
    return this.index.onChange(listener);
  }

  /**
   * WarrantsAuthorizer for the space questions and the book's `op` permissions: SPACE_WRITE, SPACE_TAKE and
   * SPACE_READ judged from the index, KEY_HOLDER for a space the book names as `read` on it, any operation the book
   * names in an `op` permission from the roles; null when the book does not answer (the group's other rules do).
   */
  permitsOperation(agent: string, operation: string, scope = ""): boolean | null {
    const now = this.host.now();
    if (this.index.isOfficer(agent, now)) {
      return true;
    }
    if (operation === "SPACE_WRITE" || operation === "SPACE_TAKE" || operation === "SPACE_READ") {
      if (scope.length === 0) {
        return null;
      }
      const verb = operation === "SPACE_WRITE" ? WRITE : operation === "SPACE_TAKE" ? TAKE : READ;
      return this.index.judge(agent, verb, scope, null, false, {}, now).permitted
        || (verb !== READ && this.index.judge(agent, verb, scope, null, true, {}, now).permitted);
    }
    if (operation === "KEY_HOLDER" && scope.length > 0 && (this.index.book(now)?.spaces.has(scope) ?? false)) {
      return this.index.judge(agent, READ, scope, null, false, {}, now).permitted;
    }
    return this.index.judgeOperation(agent, operation, scope, now);
  }

  // ---- admission, per space

  /** The posture of a space now; closed before any book counts (D27); `warrants` reads as guarded. */
  posture(space: string): Posture {
    return space === SPACE ? "guarded" : postureOf(this.index.book(this.host.now()), space);
  }

  /** WarrantsAdmission.admitsRead: whether the agent may read the space now (SPACE_READ). */
  admitsRead(agent: string, space: string, nowMillis: number = this.host.now()): boolean {
    return space === SPACE || this.index.judge(agent, READ, space, null, false, {}, nowMillis).permitted;
  }

  // ---- read secrecy (SPEC §7.5a "Read secrecy", §5.3 "Gated streams"; srad/authorization.md D29)

  /**
   * WarrantsAdmission.serving: how this replica serves a space to a member, judged by this replica's own counted book
   * for both peers ({@link WarrantsIndex.peerReads}, {@link WarrantsIndex.peerWrites}). Only a `closed` space is ever
   * withheld; `warrants`, `guarded` and `open` spaces are served to every member, as before. Both read, `FULL`; this
   * peer reads and the member writes without reading, `COLLECT` (the member is a drop box); this peer writes without
   * reading and the member reads, `DELIVER` (this replica is the drop box); anything else `NONE`, both ways.
   */
  serving(self: string, peer: string, space: string, nowMillis: number = this.host.now()): Serving {
    if (space === SPACE || postureOf(this.index.book(nowMillis), space) !== "closed") {
      return "FULL";
    }
    const selfReads = this.index.peerReads(self, space, nowMillis);
    const peerReads = this.index.peerReads(peer, space, nowMillis);
    if (selfReads && peerReads) {
      return "FULL";
    }
    if (selfReads && this.index.peerWrites(peer, space, nowMillis)) {
      return "COLLECT";
    }
    if (peerReads && this.index.peerWrites(self, space, nowMillis)) {
      return "DELIVER";
    }
    return "NONE";
  }

  /**
   * GroupWarrants.servingTo, the bus's stream gate (D29c): how a stream this peer holds no replica of is served to a
   * member. A space's stream (`space:<name>`) and a ref's push stream (`pdt:<space>:<ref>`) go to the space's readers;
   * every other stream, and every space that is not `closed`, to everyone.
   */
  streamServing(streamId: string, peer: string, nowMillis: number = this.host.now()): Serving {
    const space = spaceOfStream(streamId);
    return space === null || this.index.peerReads(peer, space, nowMillis) ? "FULL" : "NONE";
  }

  /**
   * WarrantsAdmission.readsAll (D29h): an agent reads every entry of the space when the space is not `closed`, when it
   * is an officer, or when a role of its subjects holds `read <space>` (or `read *`) without a kind. Before the book
   * every space is `closed` (D27), so only the founder's agents read.
   */
  readsAll(agent: string, space: string, nowMillis: number = this.host.now()): boolean {
    if (space === SPACE || postureOf(this.index.book(nowMillis), space) !== "closed") {
      return true;
    }
    return this.index.judge(agent, READ, space, null, false, {}, nowMillis).permitted;
  }

  /**
   * WarrantsAdmission.readsAny (D29h): an agent may read some entry when it reads all of them, or when a role of its
   * subjects holds `read` or `take` on the space for some kind (D29g per agent). A refusal is counted (verb `read`).
   * The peer does not ask when the agent issued an entry it holds (D44: the agent then reads its own entries).
   */
  readsAny(agent: string, space: string, nowMillis: number = this.host.now()): boolean {
    if (this.readsAll(agent, space, nowMillis) || this.anyKind(agent, READ, space, nowMillis)
        || this.anyKind(agent, TAKE, space, nowMillis)) {
      return true;
    }
    const decision = this.index.judge(agent, READ, space, null, false, {}, nowMillis);
    this.index.refusals.refused(space, READ, decision.reason ?? "posture", decision.explain);
    return false;
  }

  /**
   * WarrantsAdmission.admitsRead per entry (D29h): the agent may read the entry when a permission of its roles covers
   * reading its kind, or taking it (its own, or any). D44: an agent always reads the entries it issued itself, whatever
   * its read rights, as its replica holds them; it learns nothing more of what became of them (D29i).
   */
  admitsReadEntry(agent: string, space: string, facts: EntryFacts | null, nowMillis: number = this.host.now()): boolean {
    const own = facts !== null && facts.owner !== null && facts.owner === agent;
    if (own || this.readsAll(agent, space, nowMillis)) {
      return true;
    }
    const kind = facts === null ? null : facts.kind;
    return this.index.judge(agent, READ, space, kind, false, {}, nowMillis).permitted
      || this.index.judge(agent, TAKE, space, kind, own, {}, nowMillis).permitted;
  }

  /** WarrantsAdmission.explainRead: why the agent may not read the space, in words it can act on. */
  explainRead(agent: string, space: string, nowMillis: number = this.host.now()): string {
    return this.index.judge(agent, READ, space, null, false, {}, nowMillis).explain;
  }

  /** WarrantsAdmission.dropBox (D29b): this peer may write the `closed` space and may not read it. */
  dropBox(self: string, space: string, nowMillis: number = this.host.now()): boolean {
    return space !== SPACE && postureOf(this.index.book(nowMillis), space) === "closed"
      && !this.index.peerReads(self, space, nowMillis) && this.index.peerWrites(self, space, nowMillis);
  }

  /**
   * WarrantsAdmission.refusesAttach (AZ-E-04): with a counted book, a peer that may neither read nor write a `closed`
   * space attaches no replica of it; the refusal is counted `no-read`. Before the book counts (D27) the attach proceeds
   * and holders serve it nothing until their books say this peer reads. Null when the attach may proceed.
   */
  refusesAttach(self: string, space: string, nowMillis: number = this.host.now()): string | null {
    const book = this.index.book(nowMillis);
    if (space === SPACE || book === null || postureOf(book, space) !== "closed"
        || this.index.peerReads(self, space, nowMillis) || this.index.peerWrites(self, space, nowMillis)) {
      return null;
    }
    this.index.refusals.refused(space, READ, "no-read",
      `attach ${space} needs read ${space}: the space is closed (SPEC §7.5a, AZ-E-04)`);
    return `cannot attach the closed space '${space}': peer ${self} holds no read on it (SPEC §7.5a, AZ-E-04); `
      + `a steward or an officer may grant read ${space}, or write ${space} to use it as a drop box`;
  }

  /** WarrantsAdmission.admits: the coarse question, whether the agent may perform the scope on some entry of the space. */
  admits(agent: string, scope: Scope, space: string, nowMillis: number = this.host.now()): boolean {
    if (this.index.isOfficer(agent, nowMillis)) {
      return true;
    }
    if (space === SPACE) {
      return scope === "WRITE";
    }
    const verb = scope === "TAKE" ? TAKE : WRITE;
    return this.index.judge(agent, verb, space, null, true, {}, nowMillis).permitted
      || this.index.judge(agent, verb, space, null, false, {}, nowMillis).permitted
      || this.anyKind(agent, verb, space, nowMillis);
  }

  private anyKind(agent: string, verb: string, space: string, nowMillis: number): boolean {
    const book = this.index.book(nowMillis);
    if (book === null) {
      return false;
    }
    for (const role of this.index.roles(agent, nowMillis)) {
      for (const p of book.roles.get(role)?.grants ?? []) {
        if (!p.isOperation && p.verb === verb && coversSpace(p, space)) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * WarrantsAdmission.admitsEntry: one act on one entry. In `warrants` a book or grant counts when its signer is the
   * writer's peer and has the standing its rules need (it is then offered to the index); any other kind and every
   * take need officer. Elsewhere the index judges by posture, roles, kind, own or any, and attested tags. A refusal is
   * counted.
   */
  admitsEntry(agent: string, scope: Scope, space: string, facts: EntryFacts | null,
              nowMillis: number = this.host.now()): boolean {
    if (facts === null) {
      return this.admits(agent, scope, space, nowMillis);
    }
    const verb = scope === "TAKE" ? TAKE : WRITE;
    if (space === SPACE) {
      return this.admitsWarrants(agent, scope, verb, facts, nowMillis);
    }
    const own = scope === "WRITE" || (facts.owner !== null && facts.owner === agent);
    const decision = this.index.judge(agent, verb, space, facts.kind, own, facts.tags, nowMillis, facts.actMillis ?? 0);
    if (!decision.permitted) {
      this.index.refusals.refused(space, verb, decision.reason!, decision.explain);
      return false;
    }
    if (decision.officer && scope === "WRITE") {
      this.index.refusals.officerWrote(this.officerSubject(agent, nowMillis), nowMillis);
    }
    return true;
  }

  private admitsWarrants(agent: string, scope: Scope, verb: string, facts: EntryFacts, nowMillis: number): boolean {
    const recordKind = facts.kind === BOOK_TYPE || facts.kind === GRANT_TYPE;
    if (scope === "WRITE" && recordKind) {
      const value = facts.value();
      const verdict = this.index.judgeRecord(value, agent, nowMillis);
      if (!verdict.counts) {
        this.index.refusals.refused(SPACE, verb, verdict.reason!, verdict.explain);
        return false;
      }
      if (value instanceof RoleBook) {
        this.index.offerBook(value, nowMillis);
      } else if (value instanceof RoleGrant) {
        this.index.offerGrant(value, nowMillis);
      }
      if (this.index.isOfficer(agent, nowMillis)) {
        this.index.refusals.officerWrote(this.officerSubject(agent, nowMillis), nowMillis);
      }
      return true;
    }
    if (this.index.isOfficer(agent, nowMillis)) {
      if (scope === "WRITE") {
        this.index.refusals.officerWrote(this.officerSubject(agent, nowMillis), nowMillis);
      }
      return true;
    }
    this.index.refusals.refused(SPACE, verb, "posture", `${verb} ${SPACE} needs officer: only books and grants from `
      + "signers with standing are written there");
    return false;
  }

  /** WarrantsAdmission.strikesOnRefusal: only a forged book or grant in `warrants`, which can never count. */
  strikesOnRefusal(agent: string, space: string, facts: EntryFacts | null, nowMillis: number = this.host.now()): boolean {
    if (space !== SPACE || facts === null || (facts.kind !== BOOK_TYPE && facts.kind !== GRANT_TYPE)) {
      return false;
    }
    return this.index.judgeRecord(facts.value(), agent, nowMillis).strikes;
  }

  /** WarrantsAdmission.explain. */
  explainEntry(agent: string, scope: Scope, space: string, facts: EntryFacts | null,
               nowMillis: number = this.host.now()): string {
    const verb = scope === "TAKE" ? TAKE : WRITE;
    if (space === SPACE) {
      if (facts !== null && scope === "WRITE") {
        return this.index.judgeRecord(facts.value(), agent, nowMillis).explain;
      }
      return `${verb} ${SPACE} needs officer`;
    }
    if (facts === null) {
      const any = this.index.judge(agent, verb, space, null, false, {}, nowMillis);
      const own = this.index.judge(agent, verb, space, null, true, {}, nowMillis);
      return (own.permitted ? any : own).explain;
    }
    const own = scope === "WRITE" || (facts.owner !== null && facts.owner === agent);
    return this.index.judge(agent, verb, space, facts.kind, own, facts.tags, nowMillis, facts.actMillis ?? 0).explain;
  }

  private officerSubject(agent: string, nowMillis: number): string {
    const subject = agentSubject(agent);
    return peerOf(agent) !== this.founder && localOf(agent) !== PEER_ASKS && this.index.officers(nowMillis).includes(subject)
      ? subject : peerSubject(peerOf(agent));
  }

  // ---- writing (founder, officers and stewards)

  private stamp(now: number): string {
    return `${Math.trunc(now)}:0:${this.host.identity.peerId}`;
  }

  /** GroupWarrants.writeBook: signs the next book version and writes it into `warrants` under a 365-day lease. */
  writeBook(fields: Omit<BookFields, "group" | "version" | "issuedAt">): RoleBook {
    const now = this.host.now();
    const book = signBook({ ...fields, group: this.host.group, version: this.index.bookVersion(now) + 1n,
      issuedAt: this.stamp(now) }, this.host.identity);
    this.host.writeWarrantsEntry(BOOK_TYPE, book.dict, BOOK_LEASE_MILLIS);
    this.lastBookWrite = now;
    return book;
  }

  /** GroupWarrants.signGrant: the next grant version for a subject, signed, not written. */
  signGrant(subject: string, roles: readonly string[], lifetimeMillis = DEFAULT_GRANT_LIFETIME_MILLIS,
            now: number = this.host.now()): RoleGrant {
    const version = (this.index.grant(subject, now)?.version ?? 0n) + 1n;
    const at = Math.trunc(now);
    return signGrant({ group: this.host.group, subject, roles, book: this.index.bookVersion(now), version,
      issuedAt: this.stamp(now), notBefore: instantIso(at), notAfter: instantIso(at + lifetimeMillis) }, this.host.identity);
  }

  /**
   * GroupWarrants.grant: signs and writes a grant, under a lease that ends at its `notAfter`. A `person:` grant names
   * custom roles without permissions only (srad/person-subject.md decision 3); an empty `roles` revokes ({@link revoke}).
   */
  grant(subject: string, roles: readonly string[], lifetimeMillis = DEFAULT_GRANT_LIFETIME_MILLIS): RoleGrant {
    const now = this.host.now();
    if (isPersonSubject(subject)) {
      this.refusePermissionBearing(subject, roles, now);
    }
    if (roles.length === 0) {
      return this.revokeFor(subject, lifetimeMillis, now);
    }
    const grant = this.signGrant(subject, roles, lifetimeMillis, now);
    this.host.writeWarrantsEntry(GRANT_TYPE, grant.dict, Math.max(1, Math.trunc(lifetimeMillis)));
    return grant;
  }

  /**
   * A newer, empty grant: revokes every role the subject held, for DEFAULT_GRANT_LIFETIME or until the latest grant held
   * for the subject would have expired, whichever is later (task 3fd3cc49).
   */
  revoke(subject: string): RoleGrant {
    return this.grant(subject, []);
  }

  /**
   * GroupWarrants.revoke (task 3fd3cc49; SPEC §7.5a "Revocations", draft): a revocation is kept until every grant it
   * revokes would have expired. Its `notAfter` reaches the latest `notAfter` this replica holds for the subject (at most
   * MAX_GRANT_LIFETIME from now, the record's own bound), and its entry's lease reaches that instant even past the bound,
   * so a replica that joins later never finds the revoked grant alone.
   */
  private revokeFor(subject: string, lifetimeMillis: number, now: number): RoleGrant {
    const at = Math.trunc(now);
    const revoked = this.index.heldUntil(subject) ?? at;
    let life = lifetimeMillis;
    const covering = revoked - at;
    if (covering > life) {
      life = Math.min(covering, MAX_GRANT_LIFETIME_MILLIS);
    }
    const revocation = this.signGrant(subject, [], life, now);
    const kept = Math.max(Number(revocation.notAfterNanos / NANOS_PER_MILLI), revoked) - at;
    this.host.writeWarrantsEntry(GRANT_TYPE, revocation.dict, Math.max(1, kept));
    return revocation;
  }

  /**
   * A `person:` grant names custom roles only (srad/person-subject.md decision 3): the signer refuses a role the counted
   * book gives permissions, since a person never acts on the fabric. A built-in role is refused by the record itself.
   */
  private refusePermissionBearing(subject: string, roles: readonly string[], now: number): void {
    const book = this.index.book(now);
    for (const role of roles) {
      const custom = book?.roles.get(role);
      if (book !== null && custom !== undefined && custom.grants.length > 0) {
        throw new RangeError(`a person: grant names custom roles without permissions only; ${role} carries `
          + `${custom.grants.length} permission(s) in book v${book.version} (${subject})`);
      }
    }
  }

  /**
   * GroupWarrants.end (srad/authorization.md D65): ends a subject's roles without disowning its past acts, with a
   * newer grant naming the same roles from MAX_GRANT_LIFETIME ago until now. It counts for no act from now on, and for
   * every act stamped in its span, so what the party did while it held the roles still merges at a replica that hears
   * it late. It is written under a lease of the grant's longest span, so it outlives the grant it ends while such acts
   * can arrive. Null when the subject has no counted grant naming roles. Revoke ({@link revoke}) for cause.
   */
  end(subject: string): RoleGrant | null {
    const now = Math.trunc(this.host.now());
    const current = this.index.grant(subject, now);
    if (current === null || current.revokes) {
      return null;
    }
    const ended = signGrant({ group: this.host.group, subject, roles: current.roles, book: this.index.bookVersion(now),
      version: current.version + 1n, issuedAt: this.stamp(now), notBefore: instantIso(now - MAX_GRANT_LIFETIME_MILLIS),
      notAfter: instantIso(now) }, this.host.identity);
    this.host.writeWarrantsEntry(GRANT_TYPE, ended.dict, MAX_GRANT_LIFETIME_MILLIS);
    return ended;
  }

  /**
   * GroupWarrants.renewDue: re-signs each live grant this peer signed that is a day old, with the same lifetime (D8),
   * and re-writes a book it wrote at two thirds of its lease. Returns how many entries it wrote. A host calls it on
   * its own schedule (Java checks hourly).
   */
  renewDue(now: number = this.host.now()): number {
    const self = this.host.identity.peerId;
    if (this.index.standing(self, now) === "none") {
      return 0;
    }
    let written = 0;
    for (const [subject, g] of this.index.countedGrants(now)) {
      if (g.issuer !== self || g.revokes || !g.liveAt(now)
          || BigInt(Math.trunc(now)) * NANOS_PER_MILLI < g.notBeforeNanos + BigInt(RENEW_EVERY_MILLIS) * NANOS_PER_MILLI) {
        continue;
      }
      const lifetime = Number((g.notAfterNanos - g.notBeforeNanos) / NANOS_PER_MILLI);
      try {
        const renewed = this.signGrant(subject, g.roles, lifetime, now);
        this.host.writeWarrantsEntry(GRANT_TYPE, renewed.dict, Math.max(1, lifetime));
        written++;
      } catch {
        // refused here: the renewal waits for the next check
      }
    }
    const book = this.index.book(now);
    if (book !== null && book.issuer === self) {
      const last = this.lastBookWrite ?? Number(wire.parseHlc(book.issuedAt)?.physical ?? 0n);
      if (now >= last + BOOK_LEASE_MILLIS * 2 / 3) {
        this.host.writeWarrantsEntry(BOOK_TYPE, book.dict, BOOK_LEASE_MILLIS);
        this.lastBookWrite = now;
        written++;
      }
    }
    return written;
  }
}
