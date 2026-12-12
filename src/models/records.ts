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
 * The model-wire records (srad/model-wire-clients.md MW-01): the fleet model service's and the session log's
 * entries, under the Java schema names (`ai.badmonkey.agentspaces.springai.model.wire.<Record>#v1`), field for
 * field and in the Java records' component order, so a Spring AI, LangChain4j, Groovy or Clojure peer reads what
 * this client writes and the reverse.
 *
 * Eleven records are entries (`@entry` classes); the `Wire*` records nest inside them and are plain objects here.
 * {@link encodeRecord} writes a record as the Java codec does (component order, nulls present, collections Java
 * normalises written empty, a `Double` as a float64, a map's keys in canonical order); {@link decodeRecord} reads
 * leniently, a missing field taking its default, so it also normalises a partial object a caller builds.
 */

import { CborDouble, canonicalMap, loads, setEntry } from "../cbor.js";
import type { CborValue } from "../cbor.js";
import { Space, Taken, Template, entry } from "../space.js";
import type { Condition, EntryType } from "../space.js";
import type { Dict } from "../wire.js";

/** The Java package of the records. */
export const PACKAGE = "ai.badmonkey.agentspaces.springai.model.wire";

const schema = (name: string): string => `${PACKAGE}.${name}#v1`;

// ------------------------------------------------------------------ the nested records

/** A provider's opaque payload on a part, such as a reasoning signature; carried unchanged. */
export interface WirePayload { provider: string | null; kind: string | null; data: string | null }

/** A tool call a model asked for; the caller runs it. */
export interface WireToolCall { id: string | null; type: string | null; name: string | null; arguments: string | null }

/** A tool's result, as the caller hands it back. */
export interface WireToolResponse {
  id: string | null; name: string | null; responseData: string | null; isError: boolean; content: WirePart[];
}

/** A tool a request offers the model. */
export interface WireToolDefinition { name: string | null; description: string | null; inputSchema: string | null }

/** Media on a message: inline bytes or a URL. */
export interface WireMedia { mimeType: string | null; name: string | null; data: Uint8Array | null; url: string | null }

/** One part of a message, in order: text, reasoning (with its payload), a tool call or result, media. */
export interface WirePart {
  kind: string; text: string; summary: string; toolCall: WireToolCall | null; toolResult: WireToolResponse | null;
  media: WireMedia | null; payload: WirePayload | null; attributes: { [key: string]: string }; origin: string;
  originKind: string;
}

/** A chat message: role `user`, `system`, `assistant` or `tool`, its text, and every part. */
export interface WireMessage {
  role: string | null; text: string | null; toolCalls: WireToolCall[]; toolResponses: WireToolResponse[];
  media: WireMedia[]; metadata: { [key: string]: string }; parts: WirePart[];
}

/** The portable chat options; `extra` holds provider extras a server's policy may accept. */
export interface WireOptions {
  model: string | null; temperature: number | null; maxTokens: number | null; topP: number | null;
  topK: number | null; frequencyPenalty: number | null; presencePenalty: number | null;
  stopSequences: string[] | null; extra: { [key: string]: string };
}

/** One generation of a response or a stream delta. */
export interface WireGeneration { output: WireMessage | null; finishReason: string | null }

/** Token counts. */
export interface WireUsage { promptTokens: number | null; completionTokens: number | null; totalTokens: number | null }

/** The part kinds of `WirePart`. */
export const TEXT = "text";
export const REASONING = "reasoning";
export const TOOL_CALL = "tool-call";
export const TOOL_RESULT = "tool-result";
export const MEDIA = "media";
export const UNKNOWN = "unknown";

// ------------------------------------------------------------------------ the entries

/** A call to a named model: the messages, options, tools, and whether to stream. */
@entry(schema("ModelRequest"))
export class ModelRequest {
  constructor(public requestId: string | null = null, public model = "", public messages: WireMessage[] = [],
              public options: WireOptions | null = null, public tools: WireToolDefinition[] = [],
              public stream = false, public requester: string | null = null, public run = "") {}
}

/** A server's whole answer, or `error`; it completes the take of the request. */
@entry(schema("ModelResponse"))
export class ModelResponse {
  constructor(public requestId: string | null = null, public model: string | null = null,
              public generations: WireGeneration[] = [], public usage: WireUsage | null = null,
              public error: string | null = null, public servedBy: string | null = null, public attempt = 0) {}
}

/** A batch of stream deltas: `seq` from 0 within an `attempt`; the last carries usage (and an error, if any). */
@entry(schema("ModelChunk"))
export class ModelChunk {
  constructor(public requestId: string | null = null, public attempt = 0, public seq = 0,
              public deltas: WireGeneration[] = [], public last = false, public usage: WireUsage | null = null,
              public error: string | null = null, public servedBy: string | null = null) {}
}

/** The caller stops a stream. */
@entry(schema("ModelCancel"))
export class ModelCancel {
  constructor(public requestId: string | null = null, public requester: string | null = null) {}
}

/** A server stamps the attempt it serves a request on; a restarted request gets the next number. */
@entry(schema("ModelAttempt"))
export class ModelAttempt {
  constructor(public requestId: string | null = null, public attempt = 0, public servedBy: string | null = null) {}
}

/** One model call's usage, as the fleet's usage ledger keeps it. `run` is the run the call belongs to, `<agent>:<id>`: a served agent's take, or a plan's root run its sub-agents and delegated workers share. */
@entry(schema("ModelUsage"))
export class ModelUsage {
  constructor(public model: string | null = null, public provider: string | null = null, public promptTokens = 0,
              public completionTokens = 0, public totalTokens = 0, public agent: string | null = null,
              public peer: string | null = null, public requestedModel = "", public cacheReadTokens = 0,
              public cacheWriteTokens = 0, public requester = "", public run = "", public durationMillis = 0,
              public responseId = "") {}
}

/** A peer's running usage total for a model. */
@entry(schema("ModelUsageTotal"))
export class ModelUsageTotal {
  constructor(public model: string | null = null, public peer: string | null = null, public promptTokens = 0,
              public completionTokens = 0, public totalTokens = 0, public sinceMillis = 0,
              public cacheReadTokens = 0, public cacheWriteTokens = 0) {}
}

/** The deprecated whole-conversation checkpoint; read as a fallback by the Java stores. */
@entry(schema("ConversationSnapshot"))
export class ConversationSnapshot {
  constructor(public conversationId: string | null = null, public version = 0,
              public messages: WireMessage[] = []) {}
}

/** A session's head: when it was made and when it lapses. Instants are Java's ISO-8601 text. */
@entry(schema("SessionRecord"))
export class SessionRecord {
  constructor(public sessionId: string | null = null, public createdAt: string | null = null,
              public expiresAt: string | null = null, public metadata: { [key: string]: string } = {}) {}
}

/** One event of a session's log: a `MESSAGE`, a `COMPACTION` boundary, or another type a framework writes. */
@entry(schema("SessionEventRecord"))
export class SessionEventRecord {
  constructor(public eventId: string | null = null, public sessionId: string | null = null, public seq = 0,
              public version = 0, public timestamp: string | null = null, public type: string | null = null,
              public messageType = "", public text = "", public message: WireMessage | null = null,
              public payload: { [key: string]: string } = {}, public metadata: { [key: string]: string } = {},
              public synthetic = false) {}
}

/** The session's lock and head: taken to append, completed with the new head. */
@entry(schema("SessionLock"))
export class SessionLock {
  constructor(public sessionId: string | null = null, public seq = 0, public version = 0) {}
}

// ------------------------------------------------------------------------- the codec

/**
 * A field's kind: `s` a nullable string, `s0` a string Java normalises to "", `kind` a part kind (null to
 * `unknown`), `n` a primitive number (0), `i` a nullable integer, `b` a boolean (false), `d` a nullable double
 * (a float64 on the wire), `t` an instant (Java's ISO text), `y` bytes, `m` a string map (empty), `ls` a nullable
 * string list, `@X` a nullable record, `[X` a list of records (empty).
 */
type Kind = "s" | "s0" | "kind" | "n" | "i" | "b" | "d" | "t" | "y" | "m" | "ls" | `@${string}` | `[${string}`;

const FIELDS: { [record: string]: ReadonlyArray<readonly [string, Kind]> } = {
  WirePayload: [["provider", "s"], ["kind", "s"], ["data", "s"]],
  WireToolCall: [["id", "s"], ["type", "s"], ["name", "s"], ["arguments", "s"]],
  WireToolResponse: [["id", "s"], ["name", "s"], ["responseData", "s"], ["isError", "b"], ["content", "[WirePart"]],
  WireToolDefinition: [["name", "s"], ["description", "s"], ["inputSchema", "s"]],
  WireMedia: [["mimeType", "s"], ["name", "s"], ["data", "y"], ["url", "s"]],
  WirePart: [["kind", "kind"], ["text", "s0"], ["summary", "s0"], ["toolCall", "@WireToolCall"],
    ["toolResult", "@WireToolResponse"], ["media", "@WireMedia"], ["payload", "@WirePayload"], ["attributes", "m"],
    ["origin", "s0"], ["originKind", "s0"]],
  WireMessage: [["role", "s"], ["text", "s"], ["toolCalls", "[WireToolCall"], ["toolResponses", "[WireToolResponse"],
    ["media", "[WireMedia"], ["metadata", "m"], ["parts", "[WirePart"]],
  WireOptions: [["model", "s"], ["temperature", "d"], ["maxTokens", "i"], ["topP", "d"], ["topK", "i"],
    ["frequencyPenalty", "d"], ["presencePenalty", "d"], ["stopSequences", "ls"], ["extra", "m"]],
  WireGeneration: [["output", "@WireMessage"], ["finishReason", "s"]],
  WireUsage: [["promptTokens", "i"], ["completionTokens", "i"], ["totalTokens", "i"]],
  ModelRequest: [["requestId", "s"], ["model", "s0"], ["messages", "[WireMessage"], ["options", "@WireOptions"],
    ["tools", "[WireToolDefinition"], ["stream", "b"], ["requester", "s"], ["run", "s0"]],
  ModelResponse: [["requestId", "s"], ["model", "s"], ["generations", "[WireGeneration"], ["usage", "@WireUsage"],
    ["error", "s"], ["servedBy", "s"], ["attempt", "n"]],
  ModelChunk: [["requestId", "s"], ["attempt", "n"], ["seq", "n"], ["deltas", "[WireGeneration"], ["last", "b"],
    ["usage", "@WireUsage"], ["error", "s"], ["servedBy", "s"]],
  ModelCancel: [["requestId", "s"], ["requester", "s"]],
  ModelAttempt: [["requestId", "s"], ["attempt", "n"], ["servedBy", "s"]],
  ModelUsage: [["model", "s"], ["provider", "s"], ["promptTokens", "n"], ["completionTokens", "n"],
    ["totalTokens", "n"], ["agent", "s"], ["peer", "s"], ["requestedModel", "s0"], ["cacheReadTokens", "n"],
    ["cacheWriteTokens", "n"], ["requester", "s0"], ["run", "s0"], ["durationMillis", "n"], ["responseId", "s0"]],
  ModelUsageTotal: [["model", "s"], ["peer", "s"], ["promptTokens", "n"], ["completionTokens", "n"],
    ["totalTokens", "n"], ["sinceMillis", "n"], ["cacheReadTokens", "n"], ["cacheWriteTokens", "n"]],
  ConversationSnapshot: [["conversationId", "s"], ["version", "n"], ["messages", "[WireMessage"]],
  SessionRecord: [["sessionId", "s"], ["createdAt", "t"], ["expiresAt", "t"], ["metadata", "m"]],
  SessionEventRecord: [["eventId", "s"], ["sessionId", "s"], ["seq", "n"], ["version", "n"], ["timestamp", "t"],
    ["type", "s"], ["messageType", "s0"], ["text", "s0"], ["message", "@WireMessage"], ["payload", "m"],
    ["metadata", "m"], ["synthetic", "b"]],
  SessionLock: [["sessionId", "s"], ["seq", "n"], ["version", "n"]],
};

/** The entry classes by record name. */
export const ENTRIES = {
  ModelRequest, ModelResponse, ModelChunk, ModelCancel, ModelAttempt, ModelUsage, ModelUsageTotal,
  ConversationSnapshot, SessionRecord, SessionEventRecord, SessionLock,
} as const;

/** The record names, entries and nested records both. */
export type RecordName = keyof typeof FIELDS & string;
export type EntryName = keyof typeof ENTRIES;

/** The record types by name. */
export interface Records {
  WirePayload: WirePayload; WireToolCall: WireToolCall; WireToolResponse: WireToolResponse;
  WireToolDefinition: WireToolDefinition; WireMedia: WireMedia; WirePart: WirePart; WireMessage: WireMessage;
  WireOptions: WireOptions; WireGeneration: WireGeneration; WireUsage: WireUsage;
  ModelRequest: ModelRequest; ModelResponse: ModelResponse; ModelChunk: ModelChunk; ModelCancel: ModelCancel;
  ModelAttempt: ModelAttempt; ModelUsage: ModelUsage; ModelUsageTotal: ModelUsageTotal;
  ConversationSnapshot: ConversationSnapshot; SessionRecord: SessionRecord; SessionEventRecord: SessionEventRecord;
  SessionLock: SessionLock;
}

/** The record names every field of `FIELDS` is declared for; a misspelt one fails here. */
export const RECORD_NAMES = Object.keys(FIELDS) as Array<keyof Records>;

/** The schema name of an entry record. */
export function schemaName(record: EntryName): string {
  return schema(record);
}

function unwrap(value: unknown): unknown {
  return value instanceof CborDouble ? value.value : value;
}

function asNumber(value: unknown): number {
  const v = unwrap(value);
  if (typeof v === "bigint") {
    return Number(v);
  }
  return typeof v === "number" ? v : v == null ? 0 : Number(v);
}

function asMap(value: unknown): { [key: string]: string } {
  const out: { [key: string]: string } = {};
  if (value instanceof Map) {
    for (const [k, v] of value) {
      setEntry(out as Dict, String(k), v == null ? "" : String(unwrap(v)));
    }
  } else if (value !== null && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      setEntry(out as Dict, k, v == null ? "" : String(unwrap(v)));
    }
  }
  return out;
}

function readField(kind: Kind, value: unknown): unknown {
  switch (kind) {
    case "s":
    case "t":
      return value == null ? null : String(unwrap(value));
    case "s0":
      return value == null ? "" : String(unwrap(value));
    case "kind":
      return value == null ? UNKNOWN : String(value);
    case "n":
      return asNumber(value);
    case "i":
    case "d":
      return value == null ? null : asNumber(value);
    case "b":
      return value === true;
    case "y":
      return value instanceof Uint8Array ? value : null;
    case "m":
      return asMap(value);
    case "ls":
      return Array.isArray(value) ? value.map((v) => String(unwrap(v))) : null;
    default:
      if (kind.startsWith("@")) {
        return value == null || typeof value !== "object" ? null : decodeRecord(kind.slice(1) as RecordName, value);
      }
      return Array.isArray(value) ? value.filter((v) => v != null).map((v) => decodeRecord(kind.slice(1) as RecordName, v)) : [];
  }
}

function writeField(kind: Kind, value: unknown): CborValue {
  switch (kind) {
    case "d":
      return value == null ? null : new CborDouble(asNumber(value));
    case "i":
      return value == null ? null : Math.trunc(asNumber(value));
    case "n":
      return typeof value === "bigint" ? value : Math.trunc(asNumber(value));
    case "m":
      return canonicalMap(asMap(value));
    case "ls":
      return value == null ? null : (value as unknown[]).map((v) => String(v));
    default:
      if (kind.startsWith("@")) {
        return value == null ? null : encodeRecord(kind.slice(1) as RecordName, value);
      }
      if (kind.startsWith("[")) {
        return ((value as unknown[] | null) ?? []).map((v) => encodeRecord(kind.slice(1) as RecordName, v));
      }
      return readField(kind, value) as CborValue;
  }
}

/**
 * A record (or a partial object of its fields) as the Java codec writes it: the components in order, every
 * one present, normalised as the Java record's constructor normalises it.
 */
export function encodeRecord(name: RecordName, value: unknown): Dict {
  const normal = decodeRecord(name, value) as unknown as Dict;
  const out: Dict = {};
  for (const [field, kind] of FIELDS[name]!) {
    setEntry(out, field, writeField(kind, normal[field]));
  }
  return out;
}

/**
 * A record from its wire map (or a caller's partial object), read leniently: a missing field is its default,
 * a collection Java normalises is never null. An entry record comes back as an instance of its class.
 */
export function decodeRecord<N extends keyof Records>(name: N, value: unknown): Records[N];
export function decodeRecord(name: RecordName, value: unknown): unknown;
export function decodeRecord(name: RecordName, value: unknown): unknown {
  const fields = FIELDS[name];
  if (fields === undefined) {
    throw new TypeError(`not a model-wire record: ${name}`);
  }
  const source = (value ?? {}) as Dict;
  const type = (ENTRIES as { [key: string]: { prototype: object } })[name];
  const out = (type !== undefined ? Object.create(type.prototype) : {}) as Dict;
  for (const [field, kind] of fields) {
    setEntry(out, field, readField(kind, source[field]) as CborValue);
  }
  return out;
}

/**
 * The value to hand `Space.write` (or `Taken.complete`) for an entry record: an instance of its class whose
 * fields are already the wire values, so the bytes are the Java codec's.
 */
export function entryOf<N extends EntryName>(name: N, value: Partial<Records[N]>): object {
  const out = Object.create(ENTRIES[name].prototype) as object;
  return Object.assign(out, encodeRecord(name, value));
}

/** Writes an entry record into a space; answers its entry id. */
export function writeRecord<N extends EntryName>(space: Space, name: N, value: Partial<Records[N]>,
                                                 lease: number | string, tags: Dict = {}): string {
  return space.write(entryOf(name, value), lease, tags);
}

/** A template over an entry record whose matches decode as the record, with field conditions. */
export class RecordTemplate<N extends EntryName> extends Template<Records[N]> {
  constructor(readonly record: N, where: { [field: string]: Condition } = {}) {
    super(ENTRIES[record] as unknown as EntryType<Records[N]>, where);
  }

  override decode(payload: Dict): Records[N] {
    return decodeRecord(this.record, payload) as Records[N];
  }
}

/**
 * A take of one matching record, as `Space.take` takes it but with the settle window given (`Space.take` waits
 * 600 ms): a fleet whose spaces settle sooner takes sooner. The lease must exceed the settle window and its
 * follow-up wait (`takeJudgedWithinMillis`). A `timeoutMillis` of 1 looks once and does not wait.
 */
export async function takeRecord<N extends EntryName>(space: Space, template: RecordTemplate<N>,
                                                      leaseMillis: number, timeoutMillis: number,
                                                      settleMillis = 600): Promise<Taken<Records[N]> | null> {
  const peer = space.peer;
  const entryId = await peer.takeEntry(space.name, template.schema, space.agentName, leaseMillis, settleMillis,
    timeoutMillis, space.agent, null, (payload, tags) => template.matches(payload, tags), 0.0);
  if (entryId === null) {
    return null;
  }
  const payload = loads(peer.payloadOf(peer.states.get(entryId)!) ?? new Uint8Array([0xf6])) as Dict;
  return new Taken(space, entryId, template.decode(payload), leaseMillis);
}

/** Takes and completes every matching record, one at a time, without waiting; answers how many it retired. */
export async function retireAll<N extends EntryName>(space: Space, template: RecordTemplate<N>,
                                                     settleMillis = 600): Promise<number> {
  let retired = 0;
  for (;;) {
    const taken = await takeRecord(space, template, Math.max(30_000, settleMillis * 4), 1, settleMillis);
    if (taken === null) {
      return retired;
    }
    try {
      taken.complete();
      retired += 1;
    } catch {
      return retired; // displaced or lapsed: whoever holds it now retires it
    }
  }
}
