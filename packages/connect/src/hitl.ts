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
 * The source gate of a desk of people (SPEC §6.1a conventions, v0.1.38), the twin of
 * agentspaces-connect-core's `hitl.Hitl`, `HitlClient.resolve`/`ask`/`decided` and `ApprovalGate`
 * (and of Python's `agentspaces.capabilities.hitl`): an operation whose own card says
 * `hitl.<operation> = <desk>` runs only with a person's approval, whatever agent calls it. The caller
 * asks the desk (`ask`, then `invoke(space, desk, "ask", ...)`) and passes `approval=<invocationId>`
 * (the id of its ask); the gate reads the desk's decision by that id from the desk's issuer and admits
 * the call only when it approves, its arguments' hash is this call's, it is still valid, and it was not
 * used before. A value of `chat` or `alert` names a step another part of the connector checks, not a
 * desk, and passes here.
 *
 *     const gate = new ApprovalGate(() => assetCards(peer), (desk) => new Space(peer, spaceOf(desk), null, "gate"));
 *     const runtime = new ConnectorRuntime(peer, provider, { connectorName: "ts-claims", approvalGate: gate });
 */

import { Space, Template, bytes, cryptoPort, eq, parseDurationMillis } from "@agentspaces/client";
import type { wire } from "@agentspaces/client";
import { AssetInvocation, AssetInvocationResult } from "./entries.js";
import type { StringMap } from "./entries.js";

type Dict = wire.Dict;

export const SHAPE_PREFIX = "hitl:";
/** The parameter a call carries its approval in (`ApprovalGate.PARAM`). */
export const PARAM = "approval";
/** The access key prefix of an operation's required approval: `hitl.<operation>` (`ApprovalGate.KEY`). */
export const KEY = "hitl.";
export const SPACE = "space";
export const DEFAULT_SPACE = "data";
export const DECIDE_WITHIN = "decide-within";
export const ACTION = "action";
export const ARGUMENTS = "arguments";
export const ARGS_HASH = "argsHash";
export const QUESTION = "question";
export const SUMMARY = "summary";
export const REQUESTER = "requester";
export const ON_BEHALF_OF = "onBehalfOf";
export const WITHIN = "within";
export const CONTEXT = "context";
export const VERDICT = "verdict";
export const BY = "by";
export const REASON = "reason";
export const DECIDED_AT = "decidedAt";
export const VALID_UNTIL = "validUntil";
export const TICKET = "ticket";
export const APPROVED = "approved";
export const AMENDED = "amended";
/** `Hitl.DEFAULT_VALIDITY`, one hour. */
export const DEFAULT_VALIDITY_MS = 3_600_000;
/** An approval is remembered five minutes past its validity, so one approval runs one call. */
export const USED_GRACE_MS = 300_000;

function peerOf(issuer: string): string {
  const slash = issuer.indexOf("/");
  return slash < 0 ? issuer : issuer.slice(0, slash);
}

function accessOf(card: Dict): StringMap {
  return ((card["access"] ?? {}) as StringMap);
}

/** Whether a card is a desk's (`hitl:<kind>`). */
export function isDesk(card: Dict | null | undefined): boolean {
  return !!card && String(card["shape"] ?? "").startsWith(SHAPE_PREFIX);
}

/** The space a desk takes its asks in: its `access.space`, the group's `data` space when absent. */
export function spaceOf(desk: Dict): string {
  const s = String(accessOf(desk)[SPACE] ?? "").trim();
  return s.length > 0 ? s : DEFAULT_SPACE;
}

function quoted(s: string): string {
  let out = "\"";
  for (const c of s ?? "") {
    const code = c.charCodeAt(0);
    if (c === "\"") out += "\\\"";
    else if (c === "\\") out += "\\\\";
    else if (c === "\n") out += "\\n";
    else if (c === "\r") out += "\\r";
    else if (c === "\t") out += "\\t";
    else if (code < 0x20) out += `\\u${code.toString(16).padStart(4, "0")}`;
    else out += c;
  }
  return out + "\"";
}

/**
 * The arguments of a call as text (`Hitl.argumentsOf`): the `arguments` parameter when the call carries
 * its arguments whole, else every other parameter as canonical JSON (keys sorted by UTF-16 code unit, as
 * Java's `TreeMap`), without `approval`.
 */
export function argumentsOf(params: StringMap): string {
  if (Object.prototype.hasOwnProperty.call(params, ARGUMENTS)) {
    return String(params[ARGUMENTS]);
  }
  const keys = Object.keys(params).filter((k) => k !== PARAM).sort();
  return "{" + keys.map((k) => `${quoted(k)}:${quoted(String(params[k]))}`).join(",") + "}";
}

/** The hash that binds a decision to one call: hex SHA-256 of `<action>#<arguments>` (`Hitl.argsHash`). */
export function argsHash(action: string, args: string): string {
  return bytes.toHex(cryptoPort().sha256(bytes.utf8(`${action}#${args}`)));
}

/** The hash of one call, as an approving decision must name it. */
export function callHash(invocation: AssetInvocation): string {
  return argsHash(`${invocation.asset}#${invocation.operation}`, argumentsOf(invocation.params));
}

function instantMs(text: unknown): number | null {
  if (text === undefined || text === null || String(text).trim() === "") {
    return null;
  }
  const t = String(text).trim();
  if (!/(Z|[+-]\d\d:\d\d)$/.test(t)) {
    return null;
  }
  const ms = Date.parse(t);
  return Number.isFinite(ms) ? ms : null;
}

/** An instant as Java's `Instant.toString` writes it: no fraction when the millis are zero. */
function javaInstant(ms: number): string {
  return new Date(ms).toISOString().replace(".000Z", "Z");
}

/** A desk's decision on an ask (`Hitl.Decision`), read from the desk's `AssetInvocationResult`. */
export class Decision {
  constructor(readonly invocationId: string, readonly verdict: string, readonly by: string[], readonly reason: string,
              readonly argsHash: string, readonly decidedAtMs: number | null, readonly validUntilMs: number | null,
              readonly error: string | null = null, readonly ticketed = false) {}

  static of(result: AssetInvocationResult): Decision {
    const m = (result.result ?? {}) as StringMap;
    if (!result.ok) {
      return new Decision(result.invocationId, "refused", [], String(m["detail"] ?? ""), "", null, null,
        result.error ?? "refused");
    }
    const by = String(m[BY] ?? "");
    const decided = instantMs(m[DECIDED_AT]);
    let until = instantMs(m[VALID_UNTIL]);
    if (until === null && decided !== null) {
      until = decided + DEFAULT_VALIDITY_MS;
    }
    return new Decision(result.invocationId, String(m[VERDICT] ?? ""),
      by.trim() === "" ? [] : by.split(",").map((b) => b.trim()), String(m[REASON] ?? ""), String(m[ARGS_HASH] ?? ""),
      decided, until, null, String(m[TICKET] ?? "").toLowerCase() === "true");
  }

  get approves(): boolean {
    return this.verdict === APPROVED || this.verdict === AMENDED;
  }
}

/**
 * The desk an operation's card requires (`ApprovalGate.required`), or null when it requires none or names
 * a step this gate does not check (`chat`, `alert`).
 */
export function required(card: Dict, operation: string): string | null {
  const ref = String(accessOf(card)[KEY + operation] ?? "").trim();
  return ref.startsWith("#") || ref.startsWith("aspace://") ? ref : null;
}

/**
 * The issuers a connector trusts for `#name` desks (`HitlClient.Trust`): pinned peers, and optionally a
 * predicate that proves an issuer is a deployment of the desk. Open core (the default) trusts none by name.
 */
export class Trust {
  constructor(readonly pinned: Set<string> = new Set(), readonly provesDeployment: ((issuer: string) => boolean) | null = null,
              readonly sameDeployment: ((a: string, b: string) => boolean) | null = null) {}

  trusts(issuer: string): boolean {
    return this.pinned.has(peerOf(issuer)) || (this.provesDeployment !== null && this.provesDeployment(issuer));
  }

  get names(): boolean {
    return this.pinned.size > 0 || this.provesDeployment !== null;
  }
}

/** A resolved desk, or why none resolved. */
export type Resolution = { desk: Dict | null; refusal: string | null };

/**
 * The desk a reference names (`HitlClient.resolve`): a full card id, or `#name` from a trusted issuer, or
 * from the only issuer in a group that is not open.
 */
export function resolve(reference: string, cards: Dict[], policy: string = "OPEN", trust: Trust | null = null): Resolution {
  const no = (refusal: string): Resolution => ({ desk: null, refusal });
  if (!reference || reference.trim() === "") {
    return no("no desk named");
  }
  const ref = reference.trim();
  const desks = cards.filter((c) => isDesk(c));
  if (ref.startsWith("aspace://")) {
    const found = desks.find((c) => c["id"] === ref);
    return found !== undefined ? { desk: found, refusal: null } : no(`no live desk card ${ref}`);
  }
  if (!ref.startsWith("#") || ref.length < 2) {
    return no(`a desk is named #name or by its full card id, not ${ref}`);
  }
  const name = ref.slice(1);
  const named = desks.filter((c) => c["asset"] === name);
  if (named.length === 0) {
    return no(`no live desk named ${ref}`);
  }
  const t = trust ?? new Trust();
  if (t.names) {
    const trusted = named.filter((c) => t.trusts(String(c["issuer"])));
    if (trusted.length === 0) {
      return no(`no trusted issuer offers ${ref}; pin the desk's card id`);
    }
    const first = trusted[0]!;
    const one = trusted.every((c) => peerOf(String(c["issuer"])) === peerOf(String(first["issuer"]))
      || (t.sameDeployment !== null && t.sameDeployment(String(first["issuer"]), String(c["issuer"]))));
    return one ? { desk: first, refusal: null } : no(`two trusted issuers offer ${ref} and are not one desk; pin the card id`);
  }
  const issuers = new Set(named.map((c) => peerOf(String(c["issuer"]))));
  if (issuers.size !== 1) {
    return no(`${issuers.size} issuers offer ${ref}; pin the desk's card id`);
  }
  if (policy === null || policy === undefined || String(policy).toUpperCase() === "OPEN") {
    return no(`the group is open, so anyone could offer ${ref}; pin the desk's card id`);
  }
  return { desk: named[0]!, refusal: null };
}

/** An ask of a desk (`HitlClient.Ask`). */
export type Ask = {
  /** The action the approval binds, `<asset>#<operation>`. */
  action: string;
  /** The call's arguments as text (`argumentsOf`); default `{}`. */
  arguments?: string;
  question: string;
  summary?: string;
  requester?: string;
  onBehalfOf?: string;
  /** The wait the requester accepts, an ISO 8601 duration; the desk's `decide-within` caps it; default PT4H. */
  within?: string;
  context?: string;
};

/**
 * The ask as an asset call on the desk (`HitlClient.ask`), its id minted once; the parameters carry the
 * arguments' hash that binds the decision. Write it with `invoke(space, desk, "ask", call.params,
 * { invocationId: call.invocationId })`, then pass `approval=<call.invocationId>` on the gated call.
 */
export function ask(desk: Dict, a: Ask): AssetInvocation {
  const capText = String(accessOf(desk)[DECIDE_WITHIN] ?? "").trim();
  let cap: number | null = null;
  try {
    cap = capText === "" ? null : parseDurationMillis(capText);
  } catch {
    cap = null;
  }
  let within = a.within ?? null;
  if (within === null || (cap !== null && cap > 0 && parseDurationMillis(within) > cap)) {
    within = cap !== null && cap > 0 ? capText : (within ?? "PT4H");
  }
  const args = a.arguments ?? "{}";
  const params: StringMap = { [ACTION]: a.action, [ARGUMENTS]: args, [ARGS_HASH]: argsHash(a.action, args),
    [QUESTION]: a.question };
  if (a.summary) params[SUMMARY] = a.summary;
  params[REQUESTER] = a.requester ?? "";
  if (a.onBehalfOf) params[ON_BEHALF_OF] = a.onBehalfOf;
  params[WITHIN] = within;
  if (a.context) params[CONTEXT] = a.context;
  return new AssetInvocation(String(desk["asset"]), "ask", params, bytes.randomUuid());
}

/** The desk's decision on an ask, as the desk's issuer wrote it (`HitlClient.decided`), or null. */
export function decided(space: Space, deskIssuer: string, invocationId: string): Decision | null {
  for (const e of space.entries(new Template<Dict>(AssetInvocationResult.schema, { invocationId: eq(invocationId) }), 16)) {
    if (peerOf(e.issuer) === peerOf(deskIssuer)) {
      return Decision.of(AssetInvocationResult.from(e.value));
    }
  }
  return null;
}

/**
 * The source gate (`ApprovalGate`): `refusal(card, invocation)` says why a call may not run, as
 * `<rule>: <detail>` with the rule one of `approval-required`, `approval-used`, `approval-desk`,
 * `approval-pending`, `approval-refused`, `approval-mismatch`, `approval-expired`; or null when it may.
 * A call that passes uses its approval up, so one approval runs one call. `admit` is the same for a call
 * about to run: its approval is held in flight, a second call on it meanwhile is `approval-pending`, and
 * `settle` leaves it used when the answer is final or gives it back when it is not (the provider was
 * `unavailable`), so a resend runs on it (owner approved 2026-12-28). Decisions are read from each
 * desk's space (`spaceOf(desk)`); a ticketed decision is used up in this process, as Java's gate without
 * ticket spaces does.
 */
export class ApprovalGate {
  private readonly used = new Map<string, number>();
  private readonly inFlight = new Set<string>();
  private readonly clock: () => number;

  constructor(readonly cards: () => Dict[], readonly spaceOfDesk: (desk: Dict) => Space,
              readonly policy: () => string = () => "OPEN", readonly trust: Trust = new Trust(),
              clock: (() => number) | null = null) {
    this.clock = clock ?? (() => Date.now());
  }

  /** The desk an operation's card requires, or null (`ApprovalGate.required`). */
  static required(card: Dict, operation: string): string | null {
    return required(card, operation);
  }

  refusal(card: Dict, call: AssetInvocation): string | null {
    return this.judge(card, call, false);
  }

  /** As `refusal`, for a call about to run: its approval is held until `settle`; settle every call admitted. */
  admit(card: Dict, call: AssetInvocation): string | null {
    return this.judge(card, call, true);
  }

  /** Settles an admitted call: a final answer leaves its approval used; one that is not final gives it back. */
  settle(card: Dict, call: AssetInvocation, final: boolean): void {
    const approval = String(call.params[PARAM] ?? "");
    if (required(card, call.operation) === null || !this.inFlight.delete(approval)) {
      return;
    }
    if (!final) {
      this.used.delete(approval);
    }
  }

  private judge(card: Dict, call: AssetInvocation, hold: boolean): string | null {
    const deskRef = required(card, call.operation);
    if (deskRef === null) {
      return null;
    }
    const approval = String(call.params[PARAM] ?? "");
    if (approval.trim() === "") {
      return `approval-required: ${call.asset}#${call.operation} runs only with an approval of ${deskRef}; `
        + "ask the desk and pass approval=<its invocation id>";
    }
    const now = this.clock();
    for (const [id, until] of this.used) {
      if (until < now) {
        this.used.delete(id);
      }
    }
    if (this.inFlight.has(approval)) {
      return `approval-pending: the approval ${approval} runs a call now; ask again once it answers`;
    }
    if (this.used.has(approval)) {
      return `approval-used: the approval ${approval} ran a call already; one approval runs one call`;
    }
    const r = resolve(deskRef, this.cards(), this.policy(), this.trust);
    if (r.desk === null) {
      return `approval-desk: ${r.refusal}`;
    }
    const d = decided(this.spaceOfDesk(r.desk), String(r.desk["issuer"]), approval);
    if (d === null) {
      return `approval-pending: ${deskRef} has not decided ${approval}`;
    }
    if (!d.approves) {
      return `approval-refused: ${deskRef} decided ${d.verdict}` + (d.reason ? ` (${d.reason})` : "");
    }
    if (d.argsHash !== callHash(call)) {
      return "approval-mismatch: the approval was for other arguments";
    }
    if (d.validUntilMs !== null && now >= d.validUntilMs) {
      return `approval-expired: the approval was valid until ${javaInstant(d.validUntilMs)}`;
    }
    this.used.set(approval, (d.validUntilMs ?? now + DEFAULT_VALIDITY_MS) + USED_GRACE_MS);
    if (hold) {
      this.inFlight.add(approval);
    }
    return null;
  }
}
