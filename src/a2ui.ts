/*
 * Copyright 2026 Bad Monkey, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/**
 * The open A2UI records and component builders of agentspaces-a2ui in the TypeScript client (SPEC §6.1a.7).
 * The four records an application's agents write beside its surfaces,
 * `ChatMessage` (versions 1 to 3), `SharedFile` (versions 1 and 2), `WorkingOn` and `ChatProgress`, as `@entry`
 * classes whose fields are in Java's declared order, so a record encodes to the bytes the Java vectors pin; a version
 * 2 field is left out of a version 1 record. Each factory refuses what the Java constructor refuses. The
 * builders shape the components of the open catalogs as `Surfaces` does in Java: `titleBar`, `menu`, `split`, `form`,
 * `visualize`, `dataTable`, `stat` and the chrome (`drawer`, `filterBar`, `badge`, `progressBar`, `breadcrumb`,
 * `emptyState`, `diffViewer`) of agentspaces-viz; `stepper`, `board`, `calendar` and `richEditor` of agentspaces-work;
 * and `chat`, `fileTree`, `filePreview` of agentspaces-widgets. Actions are an `event` for the agent, a `functionCall`
 * of the agent's own function, or a `clientCall` of a client function the renderer runs (`toggleFilter`, `sequence`).
 * They hold each component to A2UI 1.0 as Java does: a binding is `{ "@path": ... }`, an id is an identifier, and a
 * component's kept keys carry their `@`.
 */

import { entry } from "./space.js";

/** The open namespace of the records. */
export const A2UI_NAMESPACE = "https://badmonkey.ai/agentspaces/a2ui/v1/";
/** The member hint a reader advertises, and its value: the level of the records it reads (4, ChatProgress version 2). */
export const A2UI_RECORDS_HINT = "a2ui.records";
export const A2UI_RECORDS_VERSION = "4";
/** The six A2A task states of A2A 0.2, which WorkingOn and ChatProgress version 1 take. */
export const TASK_STATES_V1 = ["submitted", "working", "input-required", "completed", "failed", "canceled"] as const;
/** A2A 1.0's eight writable states (ChatProgress version 2): the six, then rejected and auth-required. */
export const TASK_STATES = [...TASK_STATES_V1, "rejected", "auth-required"] as const;
export type TaskState = (typeof TASK_STATES)[number];
/** The longest ChatProgress message, in UTF-16 code units. */
export const MAX_PROGRESS_MESSAGE = 512;
export const PLAIN = "text/plain";
export const MARKDOWN = "text/markdown";
export const MAX_CITES = 16;
export const MAX_STEPS = 20;
export const MAX_TASK = 120;
export const STEP_KINDS = ["read", "tool", "write"] as const;

/** Whether a writer may write version 2: every reader's hints carry `a2ui.records` at 2 or later (and there may be none). */
export function writesV2(readerHints: Iterable<Record<string, string>>): boolean {
  for (const h of readerHints) {
    const v = h[A2UI_RECORDS_HINT];
    if (v === undefined || !/^\d{1,9}$/.test(v) || Number(v) < 2) return false;
  }
  return true;
}

/** The version a writer writes for these readers: 2 when every one reads it, else 1. */
export const versionFor = (readerHints: Iterable<Record<string, string>>): 1 | 2 => (writesV2(readerHints) ? 2 : 1);

/** The newest version of a record by its simple name or IRI: 3 for ChatMessage, 2 for SharedFile and ChatProgress, 1 for the rest. */
export function latest(type: string): number {
  const simple = type.slice(type.lastIndexOf("/") + 1);
  return simple === "ChatMessage" ? 3 : simple === "SharedFile" || simple === "ChatProgress" ? 2 : 1;
}

/**
 * The hint level a reader must advertise to be written a version of a record: 1 for every version 1, the version's own
 * number for ChatMessage and SharedFile, and 4 for ChatProgress version 2 (its new states would break a reader at 3).
 */
export function level(type: string, version: number): number {
  if (version <= 1) return 1;
  return type.slice(type.lastIndexOf("/") + 1) === "ChatProgress" ? 4 : version;
}

/** The version a writer writes of a record for its readers: the newest whose `level` every reader advertises (1 for none). */
export function versionOf(type: string, readerHints: Iterable<Record<string, string>>): number {
  let lowest = Infinity;
  for (const h of readerHints) {
    const s = h[A2UI_RECORDS_HINT];
    lowest = Math.min(lowest, s !== undefined && /^\d{1,9}$/.test(s) ? Math.max(1, Number(s)) : 1);
  }
  for (let v = latest(type); v > 1; v--) if (level(type, v) <= lowest) return v;
  return 1;
}

/** The version a writer writes of a record whose newest is `latest`: the lowest level its readers advertise (1 for none), never above `latest`. */
export function versionAt(readerHints: Iterable<Record<string, string>>, newest: number): number {
  let v = newest;
  for (const h of readerHints) {
    const s = h[A2UI_RECORDS_HINT];
    const level = s !== undefined && /^\d{1,9}$/.test(s) ? Number(s) : 1;
    v = Math.min(v, Math.max(1, level));
  }
  return v;
}

/** A path in a tree of files: relative, `/`-separated, at most 512 bytes, no empty, `.` or `..` segment, no backslash or control character. */
export function validPath(path: string): boolean {
  if (!path || new TextEncoder().encode(path).length > 512 || path.startsWith("/")) return false;
  for (const ch of path) {
    const c = ch.codePointAt(0)!;
    if (ch === "\\" || c < 0x20 || c === 0x7f) return false;
  }
  return path.split("/").every(s => s !== "" && s !== "." && s !== "..");
}

const requirePath = (path: string, what: string): string => {
  if (!validPath(path)) throw new RangeError(`${what} path must be relative and /-separated, at most 512 bytes, with no empty, . or .. segment and no backslash or control character: ${path}`);
  return path;
};
const requireState = (state: string, states: readonly string[] = TASK_STATES_V1): string => {
  if (!states.includes(state)) throw new RangeError(`state must be one of the A2A task states ${states.join(", ")}: ${state}`);
  return state;
};
const version = (v: number, record: string): 1 | 2 => {
  if (v !== 1 && v !== 2) throw new RangeError(`a ${record} has schemaVersion 1 or 2: ${v}`);
  return v;
};

export interface From { kind: "person" | "agent"; name: string; peer: string }
export interface Cite { file: string; path: string; name: string }

export const CONFIRM_KINDS = ["approval", "confirm", "review", "choice", "input"] as const;
export const CONFIRM_OPTIONS = ["approve", "reject", "amend"] as const;
export const CONFIRM_REASONS = ["none", "optional", "required"] as const;
export const CONFIRM_VERDICTS = ["approved", "rejected", "amended", "expired", "cancelled"] as const;
/** The longest question, summary or reason a line carries, in characters. */
export const MAX_CONFIRM_TEXT = 2000;

/**
 * A desk's request as a chat shows it (ChatMessage version 3, SPEC §6.1a.7): the request, its state, the decision once
 * there is one, and the verdicts a person may give. Fields in Java's declared order.
 */
export interface Confirm {
  invocationId: string; desk: string; kind: string; question: string; action: string; arguments: string; summary: string;
  deadline?: string | null; options: string[]; reasons: string; code: string; state: string; verdict: string; by: string[];
  reason: string; approvals: number; quorum: number;
}

/** A person's answer to a confirm (ChatMessage version 3). */
export interface Answer { invocationId: string; verdict: string; reason: string; amendedArguments: string }

/** A confirm, checked as the Java record checks it, with its defaults. */
export function confirm(v: Partial<Confirm> & { invocationId: string; question: string }): Confirm {
  if (!v.invocationId || !v.invocationId.trim()) throw new RangeError("a confirm names the request it is for");
  const kind = v.kind || "approval";
  if (!(CONFIRM_KINDS as readonly string[]).includes(kind)) throw new RangeError(`a confirm's kind is one of ${CONFIRM_KINDS.join(", ")}: ${kind}`);
  const question = v.question ?? "";
  if (!question.trim()) throw new RangeError("a confirm carries the question a person answers");
  const summary = v.summary ?? "";
  if (question.length > MAX_CONFIRM_TEXT || summary.length > MAX_CONFIRM_TEXT) throw new RangeError("a confirm's question and summary are at most 2000 characters each");
  const options = v.options && v.options.length ? [...v.options] : ["approve", "reject"];
  for (const o of options) if (!(CONFIRM_OPTIONS as readonly string[]).includes(o)) throw new RangeError(`a confirm's options are approve, reject and amend: ${o}`);
  const reasons = v.reasons || "optional";
  if (!(CONFIRM_REASONS as readonly string[]).includes(reasons)) throw new RangeError(`a confirm's reasons is none, optional or required: ${reasons}`);
  const state = v.state || "pending";
  if (state !== "pending" && state !== "decided") throw new RangeError(`a confirm's state is pending or decided: ${state}`);
  const verdict = v.verdict ?? "";
  if ((state === "decided") !== (CONFIRM_VERDICTS as readonly string[]).includes(verdict)) {
    throw new RangeError(`a decided confirm carries its verdict, a pending one none: ${verdict}`);
  }
  if ((v.approvals ?? 0) < 0) throw new RangeError("a confirm's approvals are not negative");
  const c: Confirm = {
    invocationId: v.invocationId, desk: v.desk ?? "", kind, question, action: v.action ?? "", arguments: v.arguments && v.arguments.trim() ? v.arguments : "{}",
    summary, deadline: v.deadline ?? null, options, reasons, code: v.code ?? "", state, verdict, by: [...(v.by ?? [])], reason: v.reason ?? "",
    approvals: v.approvals ?? 0, quorum: Math.max(1, v.quorum ?? 1),
  };
  if (c.deadline === null) delete c.deadline;   // absent from the wire, as Java leaves a null field out
  return c;
}

/** An answer, checked as the Java record checks it. */
export function answer(v: Partial<Answer> & { invocationId: string; verdict: string }): Answer {
  if (!v.invocationId || !v.invocationId.trim()) throw new RangeError("an answer names the request it answers");
  if (!(CONFIRM_OPTIONS as readonly string[]).includes(v.verdict)) throw new RangeError(`an answer's verdict is approve, reject or amend: ${v.verdict}`);
  const reason = v.reason ?? "";
  if (reason.length > MAX_CONFIRM_TEXT) throw new RangeError("an answer's reason is at most 2000 characters");
  const amendedArguments = v.amendedArguments ?? "";
  if (amendedArguments && v.verdict !== "amend") throw new RangeError("only an amend carries amended arguments");
  return { invocationId: v.invocationId, verdict: v.verdict, reason, amendedArguments };
}

/** One line of a thread in `conversations`; version 2 adds `format` and `cites`, version 3 `confirm` and `answer`. */
@entry(A2UI_NAMESPACE + "ChatMessage")
export class ChatMessage {
  schemaVersion: 1 | 2 | 3 = 1;
  id = "";
  key = "";
  from: From = { kind: "person", name: "", peer: "" };
  text = "";
  attachments: string[] = [];
  inReplyTo = "";
  at = "";
  format?: string;
  cites?: Cite[];
  confirm?: Confirm;
  answer?: Answer;
}

/**
 * A line, checked as the Java record checks it; a version 2 line takes `format` (plain by default) and `cites`, and a
 * version 3 line may carry a `confirm` or an `answer`, never both.
 */
export function chatMessage(v: { schemaVersion?: number; id: string; key: string; from?: Partial<From>; text?: string; attachments?: string[];
  inReplyTo?: string; at: string; format?: string; cites?: Array<Partial<Cite>>; confirm?: Partial<Confirm> | null; answer?: Partial<Answer> | null }): ChatMessage {
  const m = new ChatMessage();
  const sv = v.schemaVersion ?? 1;
  if (sv !== 1 && sv !== 2 && sv !== 3) throw new RangeError(`a ChatMessage has schemaVersion 1, 2 or 3: ${sv}`);
  m.schemaVersion = sv;
  const hasConfirm = v.confirm !== undefined && v.confirm !== null;
  const hasAnswer = v.answer !== undefined && v.answer !== null;
  if (sv < 3 && (hasConfirm || hasAnswer)) throw new RangeError(`a version ${sv} ChatMessage carries no confirm and no answer; write version 3 for them`);
  if (hasConfirm && hasAnswer) throw new RangeError("a ChatMessage carries a confirm or an answer, not both");
  m.id = v.id;
  m.key = v.key;
  const kind = v.from?.kind || "person";
  if (kind !== "person" && kind !== "agent") throw new RangeError(`a chat message is from a person or an agent: ${kind}`);
  m.from = { kind, name: v.from?.name ?? "", peer: v.from?.peer ?? "" };
  m.text = v.text ?? "";
  m.attachments = [...(v.attachments ?? [])];
  m.inReplyTo = v.inReplyTo ?? "";
  m.at = v.at;
  if (m.schemaVersion === 1) {
    if (v.format !== undefined || v.cites !== undefined) throw new RangeError("a version 1 ChatMessage carries no format and no cites; write version 2 for them");
    delete m.format;
    delete m.cites;
  } else {
    const format = v.format ?? PLAIN;
    if (format !== PLAIN && format !== MARKDOWN) throw new RangeError(`format must be text/plain or text/markdown: ${format}`);
    const cites = (v.cites ?? []).map(c => {
      if (!c.file) throw new RangeError("a cite names its file");
      return { file: c.file, path: c.path ? requirePath(c.path, "a cite's") : "", name: c.name ?? "" };
    });
    if (cites.length > MAX_CITES) throw new RangeError(`a ChatMessage cites at most 16 files: ${cites.length}`);
    m.format = format;
    m.cites = cites;
  }
  delete m.confirm;
  delete m.answer;
  if (hasConfirm) m.confirm = confirm(v.confirm as Confirm);
  if (hasAnswer) m.answer = answer(v.answer as Answer);
  return m;
}

/** A file on the content swarm in `shared`; version 2 adds `path` and `replaces`. */
@entry(A2UI_NAMESPACE + "SharedFile")
export class SharedFile {
  schemaVersion: 1 | 2 = 1;
  id = "";
  name = "";
  mediaType = "application/octet-stream";
  bytes = 0;
  root = "";
  sha256 = "";
  by = "";
  sharedWith: string[] = [];
  at = "";
  path?: string;
  replaces?: string;
}

export function sharedFile(v: { schemaVersion?: number; id: string; name: string; mediaType?: string; bytes?: number; root?: string; sha256?: string; by?: string;
  sharedWith?: string[]; at: string; path?: string; replaces?: string }): SharedFile {
  const f = new SharedFile();
  f.schemaVersion = version(v.schemaVersion ?? 1, "SharedFile");
  if (!v.name || !v.name.trim()) throw new RangeError("a shared file has a name");
  if ((v.bytes ?? 0) < 0) throw new RangeError("a file's size is not negative");
  f.id = v.id;
  f.name = v.name;
  f.mediaType = v.mediaType && v.mediaType.trim() ? v.mediaType : "application/octet-stream";
  f.bytes = v.bytes ?? 0;
  f.root = v.root ?? "";
  f.sha256 = v.sha256 ?? "";
  f.by = v.by ?? "";
  f.sharedWith = [...(v.sharedWith ?? [])];
  f.at = v.at;
  if (f.schemaVersion === 1) {
    if (v.path !== undefined || v.replaces !== undefined) throw new RangeError("a version 1 SharedFile carries no path and no replaces; write version 2 for them");
    delete f.path;
    delete f.replaces;
  } else {
    f.path = v.path ? requirePath(v.path, "a shared file's") : "";
    f.replaces = v.replaces ?? "";
  }
  return f;
}

/** What an agent holds while it works, in `views`: one per agent and key, leased 60 s and renewed every 20 s. */
@entry(A2UI_NAMESPACE + "WorkingOn")
export class WorkingOn {
  schemaVersion = 1;
  id = "";
  agent = "";
  key = "";
  files: string[] = [];
  task = "";
  state = "working";
  since = "";
}

/** The one entry an agent keeps per key. */
export const workingOnId = (agent: string, key: string): string => `working-${agent}-${key}`;

export function workingOn(v: { agent: string; key?: string; files?: string[]; task?: string; state?: string; since: string; id?: string }): WorkingOn {
  const w = new WorkingOn();
  w.id = v.id ?? workingOnId(v.agent, v.key ?? "");
  w.agent = v.agent;
  w.key = v.key ?? "";
  w.files = (v.files ?? []).map(p => requirePath(p, "a held file's"));
  w.task = v.task ?? "";
  if (w.task.length > MAX_TASK) throw new RangeError(`a task line is at most 120 characters: ${w.task.length}`);
  w.state = requireState(v.state ?? "working");
  w.since = v.since;
  return w;
}

export interface Step { label: string; kind: (typeof STEP_KINDS)[number]; ref: string; at: string }

/**
 * An agent's progress on one line of a chat, in `views`: one per line, leased 30 s and renewed every 10 s while working,
 * 5 minutes once it ended short of completed. Version 2 adds `message` (the sentence a person reads) and `code` (a short
 * machine word), and the states rejected and auth-required.
 */
@entry(A2UI_NAMESPACE + "ChatProgress")
export class ChatProgress {
  schemaVersion: 1 | 2 = 1;
  id = "";
  key = "";
  inReplyTo = "";
  agent = "";
  state = "submitted";
  steps: Step[] = [];
  at = "";
  message?: string;
  code?: string;
}

/** The one entry per line. */
export const chatProgressId = (inReplyTo: string): string => `progress-${inReplyTo}`;

/**
 * A line's progress, checked as the Java record checks it: version 1 takes the six states and no message or code;
 * version 2 the eight, a message of at most 512 UTF-16 code units with no control character, and a code that is empty
 * or `[a-z][a-z0-9-]{0,63}`, each empty when absent.
 */
export function chatProgress(v: { schemaVersion?: number; key: string; inReplyTo: string; agent: string; state?: string; steps?: Array<Partial<Step>>; at: string; id?: string;
  message?: string; code?: string }): ChatProgress {
  const p = new ChatProgress();
  const sv = v.schemaVersion ?? 1;
  if (sv !== 1 && sv !== 2) throw new RangeError(`a ChatProgress has schemaVersion 1 or 2: ${sv}`);
  p.schemaVersion = sv;
  p.id = v.id ?? chatProgressId(v.inReplyTo);
  p.key = v.key;
  p.inReplyTo = v.inReplyTo;
  p.agent = v.agent;
  const state = v.state ?? "submitted";
  if (sv === 1) {
    if (!(TASK_STATES_V1 as readonly string[]).includes(state)) {
      throw new RangeError(`a version 1 ChatProgress takes the six A2A task states ${TASK_STATES_V1.join(", ")}; write version 2 for ${state}`);
    }
    if (v.message !== undefined || v.code !== undefined) throw new RangeError("a version 1 ChatProgress carries no message and no code; write version 2 for them");
    delete p.message;
    delete p.code;
  } else {
    requireState(state, TASK_STATES);
    const message = v.message ?? "";
    // eslint-disable-next-line no-control-regex
    if (message.length > MAX_PROGRESS_MESSAGE || /[\u0000-\u001f\u007f-\u009f]/.test(message)) {
      throw new RangeError("a progress message is at most 512 characters with no control character");
    }
    const code = v.code ?? "";
    if (code && !/^[a-z][a-z0-9-]{0,63}$/.test(code)) throw new RangeError(`a progress code is empty or [a-z][a-z0-9-]{0,63}: ${code}`);
    p.message = message;
    p.code = code;
  }
  p.state = state;
  const steps = (v.steps ?? []).map(s => {
    if (!(STEP_KINDS as readonly string[]).includes(String(s.kind))) throw new RangeError(`a step's kind is read, tool or write: ${s.kind}`);
    if (!s.at) throw new RangeError("a step has its time");
    return { label: s.label ?? "", kind: s.kind as Step["kind"], ref: s.ref ?? "", at: s.at };
  });
  if (steps.length > MAX_STEPS) throw new RangeError(`a progress entry keeps at most 20 steps: ${steps.length}`);
  p.steps = steps;
  p.at = v.at;
  return p;
}

// ---- the component builders, each the shape Surfaces writes in Java, held to A2UI 1.0 as Java holds them

type Component = Record<string, unknown>;

/** An A2UI 1.0 data binding: a JSON pointer into the surface's data model. v0.9.1's `{ path }` is not one. */
export type Binding = { "@path": string };

/**
 * A2UI 1.0's component envelope keys (spec §2.9): the only `@`-prefixed keys at a component's top level. `id` and
 * `component` stay bare. The open catalogs declare the first three on every component, so a builder takes them as options.
 */
export const ENVELOPE_KEYS = ["@catalogId", "@accessibility", "@metadata", "@checks"] as const;

const ID = /^[\p{Alphabetic}_][\p{Alphabetic}\p{Nd}_]*$/u;

/**
 * Refuses a component id A2UI 1.0 refuses, naming a form it takes: an id is a Unicode identifier (UAX #31), so
 * `barMenu` and `bar_menu` pass and `bar-menu` does not. Returns the id. Java's pen checks the same rule as it writes.
 */
export function componentId(id: string): string {
  const s = String(id ?? "");
  if (!ID.test(s)) {
    const words = s.split(/[^\p{Alphabetic}\p{Nd}_]+/u).filter(w => w);
    const hint = words.length ? words.reduce((a, b) => a + b[0].toUpperCase() + b.slice(1)) : "root";
    throw new RangeError(`component id '${s}' is not an A2UI 1.0 identifier (UAX #31): use letters, digits and _ only, such as ${hint}`);
  }
  return s;
}

/** A key in 1.0's reserved single-`@` namespace, `^@([^@]|$)`; a doubled `@@` is a literal. */
const reserved = (key: string): boolean => key.startsWith("@") && !key.startsWith("@@");

/**
 * Walks a value to its leaves as Java's `Surfaces.binding` does: v0.9.1's `{ path }` binding and `{ call }` function call
 * are refused, naming where they sit, as is a key in 1.0's reserved `@` namespace other than `@path` and `@call` (a
 * literal one is written doubled, `@@type`). An action's `context` is a record whose keys are names, so an entry called
 * `path` there passes, and its values are walked like any other.
 */
function binding(where: string, value: unknown, keysAreNames = false): void {
  if (Array.isArray(value)) {
    value.forEach((v, i) => binding(`${where}[${i}]`, v));
    return;
  }
  if (value === null || typeof value !== "object") return;
  const m = value as Record<string, unknown>;
  if (!keysAreNames && m["@call"] === "sequence") {
    sequenceCall(where, m);
    return;
  }
  if (!keysAreNames && "path" in m && !("@path" in m)) throw new RangeError(`${where} binds with A2UI 1.0's {"@path": ...}, not v0.9.1's {"path": ...}`);
  if (!keysAreNames && "call" in m && !("@call" in m)) throw new RangeError(`${where} calls a function with A2UI 1.0's {"@call": ...}, not v0.9.1's {"call": ...}`);
  for (const [k, v] of Object.entries(m)) {
    if (reserved(k) && k !== "@path" && k !== "@call") throw new RangeError(`${where}.${k} is a reserved A2UI 1.0 key; a literal key that starts with @ is written @${k}`);
    binding(`${where}.${k}`, v, k === "context" && !keysAreNames && "name" in m);
  }
}

/**
 * Holds one built component to A2UI 1.0, as Java's `Surfaces.bindings` does: its id is an identifier, its kept keys
 * carry their `@` (a bare `catalogId`, `accessibility`, `metadata` or `checks` is refused, naming the `@` key), no
 * other top-level key starts with a single `@`, and every property is walked by {@link binding}. Returns the component.
 */
function checked(m: Component): Component {
  const name = String(m.component);
  componentId(String(m.id));
  for (const [k, v] of Object.entries(m)) {
    if ((ENVELOPE_KEYS as readonly string[]).includes("@" + k)) throw new RangeError(`${name}.${k} is A2UI 1.0's @${k} envelope key, not ${k}`);
    if (reserved(k) && !(ENVELOPE_KEYS as readonly string[]).includes(k)) throw new RangeError(`${name}.${k} is a reserved A2UI 1.0 key; a component's top level takes only ${ENVELOPE_KEYS.join(", ")}`);
    if (k !== "id" && k !== "component") binding(`${name}.${k}`, v);
  }
  return m;
}

const comp = (id: string, component: string): Component => ({ id, component });
const putText = (m: Component, key: string, value: string | undefined | null) => { if (value && value.trim()) m[key] = value; };
const sorted = (options: Record<string, unknown>): Record<string, unknown> => Object.fromEntries(Object.keys(options).sort().map(k => [k, options[k]]));

/**
 * Refuses an option a component does not take, or a word outside its list, as the Java builders check the catalog.
 * The envelope keys the open catalogs declare on every component (`@catalogId`, `@accessibility`, `@metadata`) are
 * taken, and a bare one is refused naming its `@` key.
 */
function check(component: string, options: Record<string, unknown>, known: Record<string, readonly string[] | null>, max: Record<string, number> = {}) {
  for (const [k, v] of Object.entries(options)) {
    if (k === "@catalogId" || k === "@accessibility" || k === "@metadata") continue;
    if (!(k in known) && (ENVELOPE_KEYS as readonly string[]).includes("@" + k)) throw new RangeError(`${component}.${k} is A2UI 1.0's @${k} envelope key, not ${k}`);
    if (!(k in known)) throw new RangeError(`${component} has no property ${k}; it takes ${Object.keys(known).join(", ")}`);
    const words = known[k];
    if (words) for (const w of Array.isArray(v) ? v : [v]) if (!words.includes(String(w))) throw new RangeError(`${component}.${k} takes ${words.join(", ")}, not ${w}`);
    if (typeof v === "number" && k in max && v > max[k]) throw new RangeError(`${component}.${k} is at most ${max[k]}${max[k] === 16777216 ? " (16 MiB)" : ""}: ${v}`);
  }
}

/** The page's one bar: a title (a literal or `{ "@path": ... }`), a subtitle, an icon, a status, buttons, and a menu by id. */
export function titleBar(id: string, title: string | Binding, subtitle = "", icon = "", status?: Component | null, actions: Component[] = [], menu = ""): Component {
  const m = comp(id, "TitleBar");
  m.title = title;
  putText(m, "subtitle", subtitle);
  putText(m, "icon", icon);
  if (status && Object.keys(status).length) m.status = status;
  if (actions.length) m.actions = [...actions];
  putText(m, "menu", menu);
  return checked(m);
}

/** A title bar's status: the path of the WorkingOn rows, and the words for working and for idle. */
export function titleStatus(from: string, working = "", idle = ""): Component {
  const labels: Component = {};
  putText(labels, "working", working);
  putText(labels, "idle", idle);
  return Object.keys(labels).length ? { from, labels } : { from };
}

/** A button in a header: its id, its words, an icon name (blank for none), and the action it dispatches. */
export function titleAction(id: string, label: string, icon: string, actionName: string): Component {
  const m: Component = { id, label };
  putText(m, "icon", icon);
  m.action = { name: actionName };
  return m;
}

/** A menu behind a trigger, over items, or over the items a data model path holds. */
export function menu(id: string, trigger: Component, items: Component[] | string): Component {
  const m = comp(id, "Menu");
  m.trigger = trigger;
  m.items = Array.isArray(items) ? [...items] : items;
  return checked(m);
}

/** What opens a menu: `button`, `overflow`, or `context`, and its words. */
export function trigger(kind: "button" | "overflow" | "context", label = ""): Component {
  const m: Component = { kind };
  putText(m, "label", label);
  return m;
}

/** A menu item that dispatches an action, with `shortcut`, `group`, `disabled`, `checked` or an action `context` in `more`. */
export function menuItem(id: string, label: string, actionName: string, more: Record<string, unknown> = {}): Component {
  const m: Component = { id, label };
  const action: Component = { name: actionName };
  for (const [k, v] of Object.entries(more)) {
    if (k === "context") action.context = v;
    else if (v !== null && v !== undefined && !(typeof v === "string" && !v.trim())) m[k] = v;
  }
  m.action = action;
  binding("Menu.items[]", m);
  return m;
}

/** A submenu: an item whose items open beside it, one level deep. */
export function submenu(id: string, label: string, items: Component[]): Component {
  for (const i of items) if ("items" in i) throw new RangeError(`a menu has one level of submenu: ${i.id} holds items of its own`);
  const m: Component = { id, label, items: [...items] };
  binding("Menu.items[]", m);
  return m;
}

/** Two or three panes, side by side or one over another, kept under `persist`, stacked below `stackBelow` pixels. */
export function split(id: string, orientation: "horizontal" | "vertical" | "" = "horizontal", persist = "", stackBelow = 0, panes: Component[] = []): Component {
  if (panes.length < 2 || panes.length > 3) throw new RangeError(`a split has two or three panes: ${panes.length}`);
  const o = orientation || "horizontal";
  if (o !== "horizontal" && o !== "vertical") throw new RangeError(`a split's orientation is horizontal or vertical: ${orientation}`);
  const m = comp(id, "Split");
  m.orientation = o;
  putText(m, "persist", persist);
  if (stackBelow > 0) m.stackBelow = stackBelow;
  m.panes = [...panes];
  return checked(m);
}

/** One pane of a split: its id, its child (blank for an empty pane), its share, its minimum in pixels, whether it collapses, and its name. */
export function pane(id: string, child: string, size: number, min = 0, collapsible = false, label = ""): Component {
  const m: Component = { id };
  putText(m, "child", child);
  m.size = size;
  if (min > 0) m.min = min;
  if (collapsible) m.collapsible = true;
  putText(m, "label", label);
  return m;
}

const CHAT = { reads: null, progress: null, files: null, suggestions: null, placeholder: null, attach: null, format: [PLAIN, MARKDOWN], controls: ["copy", "retry", "stop", "feedback"],
  max: null, preview: null, writeAction: null } as const;
const TREE = { working: null, label: null, upload: null, preview: null, chat: null, actions: ["ask", "download", "share", "rename", "remove"], badges: ["working", "new", "changed", "agent"],
  agents: null, flat: null, accept: null, maxBytes: null, reads: null } as const;
const PREVIEW = { files: null, maxBytes: null, csvRows: null, kinds: ["text/plain", "text/markdown", "text/csv", "image/png", "image/jpeg", "application/pdf"] } as const;

/** The one agentic chat of agentspaces-widgets: the agent named over the thread, its key, and its other options. */
export function chat(id: string, agent: string, key: string, options: Record<string, unknown> = {}): Component {
  check("Chat", options, CHAT, { max: 1000 });
  suggestions(options.suggestions);
  const m = comp(id, "Chat");
  putText(m, "agent", agent);
  m.key = key ?? "";
  return checked(Object.assign(m, sorted(options)));
}

/**
 * A Chat's `suggestions` is a list of strings, or one binding `{ "@path": "/..." }` to the rows the agent writes, as the
 * catalog's `oneOf` says; anything else is refused here, and an old form is named by {@link binding}.
 */
function suggestions(value: unknown): void {
  if (value === undefined || value === null) return;
  binding("Chat.suggestions", value);
  if (Array.isArray(value) && value.every(v => typeof v === "string")) return;
  const m = value as Record<string, unknown>;
  if (m && typeof m === "object" && !Array.isArray(m) && Object.keys(m).length === 1 && typeof m["@path"] === "string" && (m["@path"] as string).startsWith("/")) return;
  throw new RangeError(`Chat.suggestions is a list of strings or one binding {"@path": "/..."} to the agent's rows, not ${JSON.stringify(value)}`);
}

/** A tree of files over the SharedFile rows at `reads`. */
export function fileTree(id: string, reads = "/files", options: Record<string, unknown> = {}): Component {
  check("FileTree", options, TREE);
  const m = comp(id, "FileTree");
  m.reads = reads || "/files";
  return checked(Object.assign(m, sorted(options)));
}

/** One file by its media type: a file id, or `{ "@path": ... }` where a tree puts the person's choice. */
export function filePreview(id: string, file: string | Binding, options: Record<string, unknown> = {}): Component {
  check("FilePreview", options, PREVIEW, { maxBytes: 16777216, csvRows: 5000 });
  const m = comp(id, "FilePreview");
  m.file = file;
  return checked(Object.assign(m, sorted(options)));
}

// ---- actions: an event for the agent, the agent's own function, or a client function the renderer runs

/** An A2UI 1.0 action. */
export type Action = Component;

/** An action that sends an event to the agent: its name, and a context whose keys are names and whose values may bind. */
export function event(name: string, context: Record<string, unknown> = {}): Action {
  if (!name || !name.trim()) throw new RangeError("an event names itself");
  const e: Component = { name };
  if (Object.keys(context).length) e.context = { ...context };
  const a = { event: e };
  binding("event", a);
  return a;
}

/**
 * The functions the basic catalog runs in the renderer itself (A2UI 1.0's `anyFunction`). A call to one of them never
 * reaches the agent, so an agent function may not take one of these names.
 */
export const RENDERER_FUNCTIONS = ["required", "regex", "length", "numeric", "email", "formatString", "formatNumber", "formatCurrency", "formatDate",
  "pluralize", "openUrl", "and", "or", "not"] as const;
/** The client functions of agentspaces-viz, in the catalog's order: the renderer runs each on a person's press. */
export const CLIENT_FUNCTIONS = ["setValue", "toggleFilter", "clearFilters", "openPage", "openOverlay", "closeOverlay", "copy", "export", "sequence"] as const;
export type ClientFunction = (typeof CLIENT_FUNCTIONS)[number];
/** The most steps a sequence runs. */
export const SEQUENCE_MAX = 16;
const FUNCTION_NAME = /^[\p{Alphabetic}_][\p{Alphabetic}\p{Nd}_]{0,63}$/u;
/** Where setValue may write: the page's state or a form's values, never the data an agent wrote. */
export const WRITABLE = /^\/(_page|form)(\/[^/]+)+$/;
const FILTER_FIELD = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/;
const WIDTH = /^\d{1,4}(px|rem|%)$/;
const CHART = /^[A-Za-z0-9_.:-]{1,128}$/;
/** Each client function's arguments: the names it takes, and the ones it needs. */
const CLIENT_ARGS: Record<ClientFunction, { known: readonly string[]; required: readonly string[]; needsArgs: boolean }> = {
  setValue: { known: ["path", "value"], required: ["path"], needsArgs: true },
  toggleFilter: { known: ["field", "value"], required: ["field", "value"], needsArgs: true },
  clearFilters: { known: ["fields"], required: [], needsArgs: false },
  openPage: { known: ["page", "params"], required: ["page"], needsArgs: true },
  openOverlay: { known: ["surface", "as", "title", "width"], required: ["surface", "as"], needsArgs: true },
  closeOverlay: { known: [], required: [], needsArgs: false },
  copy: { known: ["value"], required: ["value"], needsArgs: true },
  export: { known: ["binding", "format", "name", "chart", "filterBy"], required: ["binding", "format"], needsArgs: true },
  sequence: { known: ["calls"], required: ["calls"], needsArgs: true },
};

const isBinding = (v: unknown): boolean => v !== null && typeof v === "object" && !Array.isArray(v) && "@path" in (v as object);

/** Refuses a client function's arguments as the catalog's schema does; returns them. */
function clientArgs(fn: ClientFunction, args: Record<string, unknown>, where: string): Record<string, unknown> {
  const spec = CLIENT_ARGS[fn];
  for (const k of Object.keys(args)) if (!spec.known.includes(k)) throw new RangeError(`${where}: ${fn} has no argument ${k}${spec.known.length ? `; it takes ${spec.known.join(", ")}` : "; it takes none"}`);
  for (const k of spec.required) if (args[k] === undefined) throw new RangeError(`${where}: ${fn} needs the argument ${k}`);
  if (fn === "setValue" && (typeof args.path !== "string" || !WRITABLE.test(args.path))) {
    throw new RangeError(`${where}: setValue writes under /_page/ or /form/ only: ${String(args.path)}`);
  }
  if (fn === "toggleFilter" && !isBinding(args.field) && (typeof args.field !== "string" || !FILTER_FIELD.test(args.field))) {
    throw new RangeError(`${where}: a filter's field is a name, or a binding: ${String(args.field)}`);
  }
  if (fn === "clearFilters" && args.fields !== undefined && (!Array.isArray(args.fields) || args.fields.length > 64 || args.fields.some(f => typeof f !== "string"))) {
    throw new RangeError(`${where}: clearFilters takes at most 64 field names`);
  }
  if (fn === "openPage" && args.params !== undefined && (typeof args.params !== "object" || Array.isArray(args.params) || Object.keys(args.params as object).length > 32)) {
    throw new RangeError(`${where}: openPage's params is a record of at most 32 page values`);
  }
  if (fn === "openOverlay") {
    if (args.as !== "drawer" && args.as !== "modal") throw new RangeError(`${where}: an overlay opens as a drawer or a modal: ${String(args.as)}`);
    if (args.width !== undefined && (typeof args.width !== "string" || !WIDTH.test(args.width))) throw new RangeError(`${where}: an overlay's width is a size such as 480px, 30rem or 40%: ${String(args.width)}`);
  }
  if (fn === "export" && args.format !== "csv" && args.format !== "png") throw new RangeError(`${where}: export saves csv or png: ${String(args.format)}`);
  if (fn === "export" && args.chart !== undefined && (typeof args.chart !== "string" || !CHART.test(args.chart))) {
    throw new RangeError(`${where}: export's chart is a component id: ${String(args.chart)}`);
  }
  if (fn === "export" && args.filterBy !== undefined && (!Array.isArray(args.filterBy) || args.filterBy.length > 16 || args.filterBy.some(f => typeof f !== "string"))) {
    throw new RangeError(`${where}: export's filterBy names at most 16 page filters`);
  }
  // the arguments' keys are names; each value is a literal or a 1.0 binding, never v0.9.1's
  for (const [k, v] of Object.entries(args)) if (fn !== "sequence") binding(`${where}.args.${k}`, v, k === "params");
  return args;
}

/** A sequence's call, checked step by step: each step is `{call, args}` of a client function, or `{event}` for the agent. */
function sequenceCall(where: string, m: Record<string, unknown>): void {
  for (const k of Object.keys(m)) if (k !== "@call" && k !== "args") throw new RangeError(`${where}.${k} is not part of a sequence's call`);
  const args = m.args as Record<string, unknown> | undefined;
  if (!args || typeof args !== "object") throw new RangeError(`${where}: a sequence needs its calls`);
  clientArgs("sequence", args, where);
  const calls = args.calls;
  if (!Array.isArray(calls) || calls.length < 1 || calls.length > SEQUENCE_MAX) {
    throw new RangeError(`${where}: a sequence runs 1 to ${SEQUENCE_MAX} steps: ${Array.isArray(calls) ? calls.length : String(calls)}`);
  }
  calls.forEach((step, i) => {
    const at = `${where}.args.calls[${i}]`;
    if (step === null || typeof step !== "object" || Array.isArray(step)) throw new RangeError(`${at} is {call, args} or {event}`);
    const s = step as Record<string, unknown>;
    if ("event" in s) {
      if (Object.keys(s).length !== 1) throw new RangeError(`${at}: an event step holds the event alone`);
      const e = s.event as Record<string, unknown>;
      if (!e || typeof e.name !== "string" || !e.name) throw new RangeError(`${at}: an event step names its event`);
      for (const k of Object.keys(e)) if (k !== "name" && k !== "context") throw new RangeError(`${at}.event takes name and context, not ${k}`);
      binding(`${at}.event`, e);
      return;
    }
    // a step is plain {call, args}: a nested @call would run when the surface draws, before the press
    if ("@call" in s) throw new RangeError(`${at} is a plain {call, args} step, not a nested {"@call": ...}`);
    for (const k of Object.keys(s)) if (k !== "call" && k !== "args") throw new RangeError(`${at} takes call and args, not ${k}`);
    const fn = String(s.call);
    if (!(CLIENT_FUNCTIONS as readonly string[]).includes(fn) || fn === "sequence") {
      throw new RangeError(`${at}: a step calls one of ${CLIENT_FUNCTIONS.filter(f => f !== "sequence").join(", ")}: ${fn}`);
    }
    clientArgs(fn as ClientFunction, (s.args ?? {}) as Record<string, unknown>, at);
  });
}

/**
 * An action that calls a client function of agentspaces-viz (A2UI 1.0's `functionCall`): the renderer runs it on a
 * person's press, and it never reaches the agent. `toggleFilter` cross-filters a page, `openPage` and `openOverlay`
 * move, `export` saves rows. Build a `sequence` with {@link sequence}.
 */
export function clientCall(fn: ClientFunction, args: Record<string, unknown> = {}): Action {
  if (!(CLIENT_FUNCTIONS as readonly string[]).includes(fn)) throw new RangeError(`${fn} is not a client function; they are ${CLIENT_FUNCTIONS.join(", ")}`);
  const call: Component = { "@call": fn };
  if (fn === "sequence") {
    call.args = { ...args };
    sequenceCall("functionCall", call);
    return { functionCall: call };
  }
  clientArgs(fn, args, "functionCall");
  if (CLIENT_ARGS[fn].needsArgs || Object.keys(args).length) call.args = { ...args };
  return { functionCall: call };
}

/** One step of a sequence: a client function and its arguments. */
export function callStep(fn: Exclude<ClientFunction, "sequence">, args: Record<string, unknown> = {}): Component {
  const s: Component = { call: fn };
  if (Object.keys(args).length) s.args = { ...args };
  return s;
}

/** The step of a sequence that sends an event to the agent, usually the last. */
export function eventStep(name: string, context: Record<string, unknown> = {}): Component {
  return event(name, context);
}

/** An action that runs steps in order on one press; a step that fails stops the rest. */
export function sequence(...steps: Component[]): Action {
  return clientCall("sequence", { calls: steps });
}

/**
 * An action that calls one of the drawing agent's functions (A2UI 1.0's `functionCall`): the name is an identifier and
 * neither a function the renderer runs itself nor a client function; each argument is a literal or a 1.0 binding.
 */
export function functionCall(fn: string, args: Record<string, unknown> = {}): Action {
  const name = String(fn ?? "");
  if (!FUNCTION_NAME.test(name)) throw new RangeError(`an agent function's name is an identifier of at most 64 letters, digits and _: '${name}'`);
  if ((RENDERER_FUNCTIONS as readonly string[]).includes(name)) throw new RangeError(`'${name}' is a function the renderer runs itself (the basic catalog's); name the agent's function otherwise`);
  if ((CLIENT_FUNCTIONS as readonly string[]).includes(name)) throw new RangeError(`'${name}' is a client function the renderer runs itself (agentspaces-viz's); use clientCall for it`);
  const call: Component = { "@call": name };
  if (Object.keys(args).length) {
    for (const [k, v] of Object.entries(args)) binding(`functionCall.args.${k}`, v);
    call.args = { ...args };
  }
  return { functionCall: call };
}

// ---- agentspaces-viz: forms, figures, tables and the page's chrome

export const VIZ_CATALOG_ID = "agentspaces-viz";
const TONES = ["neutral", "info", "success", "warning", "danger"] as const;
const FIELD_TYPES = ["text", "textarea", "number", "currency", "email", "url", "select", "multiselect", "radio", "checkbox", "switch", "date", "datetime", "time",
  "slider", "rating", "file", "geopoint"] as const;
const FIELD_KEYS = ["name", "type", "label", "help", "required", "placeholder", "options", "min", "max", "step", "pattern", "currency", "accept", "visibleWhen"];

/** One field of a form or a step: its name, its type (text by default), and its label, help, options, bounds or visibleWhen in `more`. */
export function fieldSpec(name: string, type: (typeof FIELD_TYPES)[number] | "" = "", more: Record<string, unknown> = {}): Component {
  if (!name || !name.trim()) throw new RangeError("a field names itself");
  const f: Component = { name };
  if (type) {
    if (!(FIELD_TYPES as readonly string[]).includes(type)) throw new RangeError(`a field's type is one of ${FIELD_TYPES.join(", ")}: ${type}`);
    f.type = type;
  }
  for (const [k, v] of Object.entries(more)) {
    if (!FIELD_KEYS.includes(k) || k === "name" || k === "type") throw new RangeError(`a field has no key ${k}; it takes ${FIELD_KEYS.join(", ")}`);
    if (v !== undefined && v !== null) f[k] = v;
  }
  if (Array.isArray(f.options) && f.options.length > 200) throw new RangeError(`a field offers at most 200 options: ${f.options.length}`);
  if (f.currency !== undefined && !/^[A-Z]{3}$/.test(String(f.currency))) throw new RangeError(`a currency is three capital letters: ${String(f.currency)}`);
  return f;
}

const FORM = { fragment: null, fields: null, schemaRef: null, sections: null, submitLabel: null, cancelLabel: null, cancelAction: null, values: null, errors: null } as const;

/**
 * Form v2: a form over a schema (`schemaRef`) or named fields, in titled sections of one to three columns, its values
 * from `values` and the server's field errors at `errors`; a submit dispatches `submitAction`.
 */
export function form(id: string, submitAction: string, options: Record<string, unknown> = {}): Component {
  check("Form", options, FORM);
  if (!submitAction || !submitAction.trim()) throw new RangeError("a form names the action its submit dispatches");
  if (Array.isArray(options.sections)) {
    if (options.sections.length > 20) throw new RangeError(`a form has at most 20 sections: ${options.sections.length}`);
    for (const s of options.sections as Component[]) if (s.columns !== undefined && ![1, 2, 3].includes(Number(s.columns))) throw new RangeError(`a section has 1 to 3 columns: ${String(s.columns)}`);
  }
  if (Array.isArray(options.fields) && options.fields.length > 100) throw new RangeError(`a form has at most 100 fields: ${options.fields.length}`);
  const m = comp(id, "Form");
  m.submitAction = submitAction;
  return checked(Object.assign(m, sorted(options)));
}

/** One section of a form: its fields (names or field specs), a title, help, and one to three columns. */
export function formSection(fields: Array<string | Component>, title = "", columns: 1 | 2 | 3 | 0 = 0, help = ""): Component {
  const s: Component = {};
  putText(s, "title", title);
  putText(s, "help", help);
  if (columns) s.columns = columns;
  s.fields = [...fields];
  return s;
}

const MARKS = ["bar", "column", "line", "area", "scatter", "table", "heatmap", "donut", "sparkline"] as const;
const EXPORTS = ["csv", "png"] as const;
const VISUALIZE = { color: null, aggregate: ["sum", "mean", "count", "none"], sort: null, title: null, unit: null, table: ["toggle", "below"], row: null, xOrder: null,
  rowOrder: null, facet: null, pick: null, map: null, focus: null, cellAction: null, cellLabel: null, cellOpen: null, selected: null, stack: null, markAction: null,
  filterBy: null, export: EXPORTS } as const;

/**
 * A chart over the rows at `rows`: a mark (bar, column, line, area, scatter, table, heatmap, donut, sparkline), its x
 * column and its y column or columns. `markAction` (often `clientCall("toggleFilter", ...)`) runs on a mark's press,
 * `filterBy` names the page filters it follows (its marks dim), and `export` offers csv or png.
 */
export function visualize(id: string, rows: string, mark: (typeof MARKS)[number], x: string, y: string | string[] = "", options: Record<string, unknown> = {}): Component {
  if (!(MARKS as readonly string[]).includes(mark)) throw new RangeError(`Visualize.mark takes ${MARKS.join(", ")}, not ${mark}`);
  check("Visualize", options, VISUALIZE);
  filterList("Visualize", options.filterBy);
  const m = comp(id, "Visualize");
  m.rows = rows;
  m.mark = mark;
  m.x = x;
  if (Array.isArray(y) ? y.length : y) m.y = Array.isArray(y) ? [...y] : y;
  return checked(Object.assign(m, sorted(options)));
}

const TABLE = { sort: null, filter: null, pageSize: null, rowAction: null, rowActionLabel: null, rowActions: null, select: null, emptyText: null, rowFilter: null,
  activateAction: null, filterBy: null, export: EXPORTS, bulk: null } as const;

/**
 * A table of the rows at `rows`. `activateAction` runs when a person opens a row (often `clientCall("setValue", ...)` to
 * select it for a detail pane), `filterBy` leaves out the rows a page filter does not admit, `export` offers csv, and
 * `bulk` adds row checkboxes with actions over the selected keys.
 */
export function dataTable(id: string, columns: Component[], rows: string, options: Record<string, unknown> = {}): Component {
  check("DataTable", options, TABLE);
  filterList("DataTable", options.filterBy);
  const m = comp(id, "DataTable");
  m.columns = [...columns];
  m.rows = rows;
  return checked(Object.assign(m, sorted(options)));
}

const STAT = { value: null, unit: null, delta: null, status: null, rows: null, op: ["count", "sum", "mean", "min", "max"], field: null, filterBy: null } as const;

/** A figure with its label: a `value`, or `op` (count, sum, mean, min, max) of `field` over the rows at `rows` after the page's filters. */
export function stat(id: string, label: string, options: Record<string, unknown> = {}): Component {
  check("Stat", options, STAT);
  filterList("Stat", options.filterBy);
  if (options.op !== undefined && options.op !== "count" && !options.field) throw new RangeError(`Stat.op ${String(options.op)} needs the field it reads`);
  if (options.op !== undefined && !options.rows) throw new RangeError("Stat.op reads the rows at Stat.rows");
  const m = comp(id, "Stat");
  m.label = label;
  return checked(Object.assign(m, sorted(options)));
}

function filterList(component: string, value: unknown): void {
  if (value === undefined) return;
  if (!Array.isArray(value) || value.length > 16 || value.some(f => typeof f !== "string" || !FILTER_FIELD.test(f))) {
    throw new RangeError(`${component}.filterBy names at most 16 filter fields`);
  }
}

/** A panel over the surface holding `child`, open while the value at `open` is true; `side` and `width` in `options`. */
export function drawer(id: string, title: string | Binding, child: string, open: string, options: { side?: "right" | "left"; width?: string } = {}): Component {
  check("Drawer", options, { side: ["right", "left"], width: null });
  const m = comp(id, "Drawer");
  if (typeof title !== "string" || title.trim()) m.title = title;
  m.child = componentId(child);
  m.open = open;
  return checked(Object.assign(m, sorted(options)));
}

/** The page's filters as chips, one row per field (`{field, label?, options?}`), with the options read from `rows` when given. */
export function filterBar(id: string, fields: Component[], rows = "", title = ""): Component {
  if (fields.length < 1 || fields.length > 12) throw new RangeError(`a filter bar has 1 to 12 fields: ${fields.length}`);
  for (const f of fields) if (typeof f.field !== "string" || !f.field) throw new RangeError("each filter names its field");
  const m = comp(id, "FilterBar");
  m.fields = [...fields];
  putText(m, "rows", rows);
  putText(m, "title", title);
  return checked(m);
}

/** A short status word and its tone (neutral, info, success, warning, danger; blank for neutral). */
export function badge(id: string, text: string | Binding, tone: (typeof TONES)[number] | "" = ""): Component {
  if (tone && !(TONES as readonly string[]).includes(tone)) throw new RangeError(`Badge.tone takes ${TONES.join(", ")}, not ${tone}`);
  const m = comp(id, "Badge");
  m.text = text;
  putText(m, "tone", tone);
  return checked(m);
}

/** A value (a number, or a binding) toward `max` (0 for 100), with a label. */
export function progressBar(id: string, label: string, value: number | Binding, max = 0): Component {
  const m = comp(id, "ProgressBar");
  putText(m, "label", label);
  m.value = value;
  if (max > 0) m.max = max;
  return checked(m);
}

/** A trail of `{label, page?}`, the last the current page. */
export function breadcrumb(id: string, items: Component[]): Component {
  if (items.length < 1 || items.length > 8) throw new RangeError(`a breadcrumb has 1 to 8 items: ${items.length}`);
  const m = comp(id, "Breadcrumb");
  m.items = [...items];
  return checked(m);
}

/** What an empty view says, and the action to take with its label (none when `action` is null). */
export function emptyState(id: string, title: string, text = "", actionLabel = "", action: Action | null = null): Component {
  const m = comp(id, "EmptyState");
  m.title = title;
  putText(m, "text", text);
  if (action) {
    m.actionLabel = actionLabel && actionLabel.trim() ? actionLabel : title;
    m.action = action;
  }
  return checked(m);
}

/** Two texts (or bindings) compared, as text or json, unified or split. */
export function diffViewer(id: string, before: string | Binding, after: string | Binding, format: "text" | "json" | "" = "", mode: "unified" | "split" | "" = ""): Component {
  if (format && format !== "text" && format !== "json") throw new RangeError(`DiffViewer.format takes text, json, not ${format}`);
  if (mode && mode !== "unified" && mode !== "split") throw new RangeError(`DiffViewer.mode takes unified, split, not ${mode}`);
  const m = comp(id, "DiffViewer");
  m.before = before;
  m.after = after;
  putText(m, "format", format);
  putText(m, "mode", mode);
  return checked(m);
}

// ---- agentspaces-work: the components people work with, each carrying its @catalogId

/** The open catalog of the work components; a page mixes them with agentspaces-viz through each one's `@catalogId`. */
export const WORK_CATALOG_ID = "agentspaces-work";
export const WORK_COMPONENTS = ["Stepper", "Board", "Calendar", "RichEditor"] as const;

const work = (id: string, component: string): Component => ({ id, component, "@catalogId": WORK_CATALOG_ID });

const STEPPER = { title: null, values: null, submitLabel: null, draft: null } as const;
const STEP_KEYS = ["id", "title", "help", "fields", "child", "visibleWhen"];

/**
 * A guided intake: 1 to 12 steps of fields (or a child component each), shown one at a time; the last dispatches
 * `submitAction` with `{values}`. A step may show only when an earlier answer says so (`visibleWhen`).
 */
export function stepper(id: string, steps: Component[], submitAction: string, options: Record<string, unknown> = {}): Component {
  check("Stepper", options, STEPPER);
  if (steps.length < 1 || steps.length > 12) throw new RangeError(`a stepper has 1 to 12 steps: ${steps.length}`);
  for (const s of steps) {
    if (!s.id || !s.title) throw new RangeError("each step has an id and a title");
    for (const k of Object.keys(s)) if (!STEP_KEYS.includes(k)) throw new RangeError(`a step has no key ${k}; it takes ${STEP_KEYS.join(", ")}`);
    if (Array.isArray(s.fields) && s.fields.length > 40) throw new RangeError(`a step has at most 40 fields: ${s.fields.length}`);
  }
  if (!submitAction || !submitAction.trim()) throw new RangeError("a stepper names the action its last step dispatches");
  const m = work(id, "Stepper");
  m.steps = [...steps];
  m.submitAction = submitAction;
  return checked(Object.assign(m, sorted(options)));
}

/** One step of a stepper: its id, title, and fields (field specs), with `help`, `child` or `visibleWhen` in `more`. */
export function step(id: string, title: string, fields: Component[] = [], more: Record<string, unknown> = {}): Component {
  const s: Component = { id, title };
  if (fields.length) s.fields = [...fields];
  for (const [k, v] of Object.entries(more)) if (v !== undefined && v !== null) s[k] = v;
  return s;
}

const BOARD = { idField: null, titleField: null, subtitleField: null, badgeFields: null, assigneeField: null, revField: null, moveAction: null, cardAction: null,
  filterBy: null, title: null } as const;

/**
 * Cards in lanes: the rows at `rows`, laid out by `laneField` over 1 to 12 lanes (`{value, label?, wip?}`). A move by
 * keyboard, menu or drag dispatches `moveAction`; opening a card dispatches `cardAction`.
 */
export function board(id: string, rows: string, laneField: string, lanes: Component[], options: Record<string, unknown> = {}): Component {
  check("Board", options, BOARD);
  filterList("Board", options.filterBy);
  if (lanes.length < 1 || lanes.length > 12) throw new RangeError(`a board has 1 to 12 lanes: ${lanes.length}`);
  for (const l of lanes) {
    if (typeof l.value !== "string" || !l.value) throw new RangeError("each lane names its value");
    if (l.wip !== undefined && (!Number.isInteger(l.wip) || Number(l.wip) < 1)) throw new RangeError(`a lane's wip limit is a whole number of 1 or more: ${String(l.wip)}`);
  }
  if (Array.isArray(options.badgeFields) && options.badgeFields.length > 4) throw new RangeError(`a board's card shows at most 4 badges: ${options.badgeFields.length}`);
  const m = work(id, "Board");
  m.rows = rows;
  m.laneField = laneField;
  m.lanes = [...lanes];
  return checked(Object.assign(m, sorted(options)));
}

/** One lane of a board: the lane field's value, its label, and its work-in-progress limit (0 for none). */
export function lane(value: string, label = "", wip = 0): Component {
  const l: Component = { value };
  putText(l, "label", label);
  if (wip > 0) l.wip = wip;
  return l;
}

const CALENDAR = { endField: null, categoryField: null, idField: null, revField: null, view: ["month", "week", "day", "agenda"], date: null, eventAction: null,
  slotAction: null, moveAction: null, filterBy: null, title: null } as const;

/**
 * Dated work: the rows at `rows` placed by `startField` (and `endField`), titled by `titleField`, in a month, week, day
 * or agenda view. `eventAction`, `slotAction` and `moveAction` run on opening an event, an empty slot, or moving one.
 */
export function calendar(id: string, rows: string, startField: string, titleField: string, options: Record<string, unknown> = {}): Component {
  check("Calendar", options, CALENDAR);
  filterList("Calendar", options.filterBy);
  const m = work(id, "Calendar");
  m.rows = rows;
  m.startField = startField;
  m.titleField = titleField;
  return checked(Object.assign(m, sorted(options)));
}

/** Notes as sanitized CommonMark, never HTML: the value's binding, its label, and `placeholder`, `maxLength` or `rows`. */
export function richEditor(id: string, value: string, label: string, options: Record<string, unknown> = {}): Component {
  check("RichEditor", options, { placeholder: null, maxLength: null, rows: null }, { maxLength: 100000, rows: 40 });
  if (!label || !label.trim()) throw new RangeError("a rich editor has a label");
  const m = work(id, "RichEditor");
  m.value = value;
  m.label = label;
  return checked(Object.assign(m, sorted(options)));
}
