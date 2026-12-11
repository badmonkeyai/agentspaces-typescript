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
 * The fleet's session log from TypeScript (srad/model-wire-clients.md MW-06): the `SessionRecord`,
 * `SessionEventRecord` and `SessionLock` records Spring AI's `SpaceSessionRepository` and LangChain4j's
 * `SpaceSessionStore` keep, under the same lock, so a conversation moves between a TypeScript peer and a Spring or
 * LangChain4j worker. Messages are the {@link Message}s of the model client; a {@link Reply} appended keeps its
 * reasoning and provider payloads.
 *
 *     const sessions = new Sessions(peer, { agent: "desk" });
 *     await sessions.append("trip-42", ["Which way to Basel?"]);
 *     const { reply } = await sessions.turn("trip-42", "thinker", ["And after that?"]);  // history + turn, both appended
 *     sessions.messages("trip-42");                                                      // the active view
 *
 * The lock protocol: the first append writes the `SessionRecord` and `SessionLock(id, 0, 0)`; every append takes
 * the lock (waiting up to 10 s), writes `MESSAGE` events with the next `seq` and one new `version`, and completes
 * the take with the new head, each entry leased for the session's time left plus a minute. Reads answer the active
 * view: after the newest `COMPACTION`, with the events it pins, summarises or preserves.
 */

import { randomUuid } from "../bytes.js";
import type { AgentIdentity } from "../identity.js";
import { instantIso, parseInstantMillis } from "../identity.js";
import type { Peer } from "../peer.js";
import { Space, durationMillis } from "../space.js";
import { Models, Reply, toWire } from "./client.js";
import type { ChatOptions, Message } from "./client.js";
import { RecordTemplate, entryOf, retireAll, takeRecord, writeRecord } from "./records.js";
import type { SessionEventRecord, SessionLock, SessionRecord, WireMessage } from "./records.js";

/** The session log's space unless told otherwise, as in the Spring and LangChain4j memory. */
export const SESSION_SPACE = "conversations";

const READ_LIMIT = 100_000;
const GRACE = 60_000;
const LOCK_LEASE = 30_000;
const LOCK_WAIT = 10_000;
/** The compaction payload keys whose JSON arrays of event ids a boundary keeps, in view order. */
const KEPT = ["pinnedEventIds", "summaryEventIds", "preservedEventIds"] as const;

/** How a {@link Sessions} log is set up. */
export type SessionsOptions = {
  /** The session space, `conversations` by default. */
  space?: string;
  /** A new session's time to live, 24 h by default. */
  ttl?: number | string;
  /** The name a new session is labelled with (`agentName` in its metadata). */
  agentName?: string;
  /** The model service `turn` calls; one on the same peer by default. */
  models?: Models;
  /** The writing agent (its own attested records), or the peer-signed agent `writer`. */
  agent?: AgentIdentity | null;
  writer?: string;
  /** The space's settle window for takes, 600 ms by default. */
  settleMillis?: number;
};

/** A turn: the model's reply and the sequence numbers of the events appended (the added messages, then the reply). */
export type Turn = { reply: Reply; seqs: number[] };

/** The message type of a role, as the Java stores write it. */
export function messageType(role: string | null): string {
  switch (role) {
    case "assistant": return "ASSISTANT";
    case "system": return "SYSTEM";
    case "tool": return "TOOL";
    default: return "USER";
  }
}

/** The event ids of a boundary's JSON array of strings; none when it is not one. */
export function eventIds(json: string | undefined): string[] {
  if (json === undefined || json.trim() === "") {
    return [];
  }
  try {
    const ids = JSON.parse(json) as unknown;
    return Array.isArray(ids) ? ids.filter((id): id is string => typeof id === "string") : [];
  } catch {
    return [];
  }
}

/**
 * The active view of a log in `seq` order: after the newest `COMPACTION` boundary, the events it keeps (pinned,
 * summary, preserved, in that order, each once) and then the events after it; `MESSAGE` events with a message
 * only. As the Java stores read it.
 */
export function activeView(log: SessionEventRecord[]): SessionEventRecord[] {
  let boundary = -1;
  for (let i = log.length - 1; i >= 0; i--) {
    if (log[i]!.type === "COMPACTION") {
      boundary = i;
      break;
    }
  }
  let view: SessionEventRecord[];
  if (boundary < 0) {
    view = log;
  } else {
    const byId = new Map<string, SessionEventRecord>();
    for (const event of log) {
      if (event.eventId !== null && !byId.has(event.eventId)) {
        byId.set(event.eventId, event);
      }
    }
    const placed = new Set<string>();
    view = [];
    const payload = log[boundary]!.payload;
    for (const key of KEPT) {
      for (const id of eventIds(payload[key])) {
        const event = byId.get(id);
        if (event !== undefined && !placed.has(id)) {
          placed.add(id);
          view.push(event);
        }
      }
    }
    for (let i = boundary + 1; i < log.length; i++) {
      const id = log[i]!.eventId ?? "";
      if (!placed.has(id)) {
        placed.add(id);
        view.push(log[i]!);
      }
    }
  }
  return view.filter((e) => e.type === "MESSAGE" && e.message !== null);
}

/** An instant's epoch millis; an unreadable one sorts last. */
function instantOf(text: string | null): number {
  try {
    return text === null ? Number.MAX_SAFE_INTEGER : parseInstantMillis(text);
  } catch {
    return Number.MAX_SAFE_INTEGER;
  }
}

/** Text as a JSON string, as the Java stores write metadata values. */
const quoted = (text: string): string => JSON.stringify(text);

/** The fleet's session log on a peer. */
export class Sessions {
  readonly space: Space;
  readonly ttlMillis: number;
  private readonly agentName: string | null;
  private readonly settleMillis: number;
  private modelService: Models | null;
  /** Appends on this peer queue per session, as the Java store's stripes do, so they never race for the lock. */
  private readonly local = new Map<string, Promise<unknown>>();

  constructor(readonly peer: Peer, options: SessionsOptions = {}) {
    this.space = new Space(peer, options.space ?? SESSION_SPACE, options.agent ?? null, options.writer ?? "sessions");
    this.ttlMillis = durationMillis(options.ttl ?? "24h");
    this.agentName = options.agentName ?? null;
    this.settleMillis = options.settleMillis ?? 600;
    this.modelService = options.models ?? null;
  }

  /** The model service `turn` calls. */
  get models(): Models {
    this.modelService ??= new Models(this.peer, { settleMillis: this.settleMillis });
    return this.modelService;
  }

  /**
   * Appends messages in order under the session's lock, creating the session on its first append; answers the
   * sequence numbers written. Rejects when the lock is not free within 10 s.
   */
  append(id: string, messages: Message | Message[]): Promise<number[]> {
    const fresh = (Array.isArray(messages) ? messages : [messages]).map(toWire);
    return this.serially(id, () => this.appendNow(id, fresh));
  }

  /** The session's active view as messages, from this replica. */
  messages(id: string): WireMessage[] {
    return activeView(this.events(id)).map((e) => e.message!);
  }

  /** Every event of the session, in log order, from this replica. */
  events(id: string): SessionEventRecord[] {
    return this.space.readAll(new RecordTemplate("SessionEventRecord", { sessionId: id }), READ_LIMIT)
      .sort((a, b) => a.seq - b.seq);
  }

  /** Whether the session has been written (as this replica knows it). */
  exists(id: string): boolean {
    return this.record(id) !== null;
  }

  /** Removes the session and its log. */
  delete(id: string): Promise<void> {
    return this.serially(id, async () => {
      if (this.record(id) === null && !(await this.awaitRecord(id))) {
        return;
      }
      const lock = await takeRecord(this.space, new RecordTemplate("SessionLock", { sessionId: id }), LOCK_LEASE,
        LOCK_WAIT, this.settleMillis);
      await retireAll(this.space, new RecordTemplate("SessionEventRecord", { sessionId: id }), this.settleMillis);
      await retireAll(this.space, new RecordTemplate("SessionRecord", { sessionId: id }), this.settleMillis);
      lock?.complete();
    });
  }

  /**
   * Sends the session's active view and then `added` to `model` (the service's default when null), and appends
   * `added` and the reply as one turn. Answers the reply and the sequence numbers appended.
   */
  async turn(id: string, model: string | null, added: Message | Message[], options: ChatOptions = {}): Promise<Turn> {
    const turn = (Array.isArray(added) ? added : [added]).map(toWire);
    if (!this.exists(id)) {
      await this.awaitRecord(id);
    }
    const reply = await this.models.chat([...this.messages(id), ...turn],
      model === null ? options : { ...options, model });
    const seqs = await this.append(id, [...turn, reply]);
    return { reply, seqs };
  }

  // ------------------------------------------------------------------------ internals

  private async appendNow(id: string, fresh: WireMessage[]): Promise<number[]> {
    if (fresh.length === 0) {
      return [];
    }
    if (this.record(id) === null && !(await this.awaitRecord(id))) {
      this.create(id);
    }
    const lock = await takeRecord(this.space, new RecordTemplate("SessionLock", { sessionId: id }), LOCK_LEASE,
      LOCK_WAIT, this.settleMillis);
    if (lock === null) {
      throw new Error(`session ${id} is busy: its lock was not free within ${LOCK_WAIT} ms`);
    }
    const head = lock.value;
    const lease = this.lease(id);
    const version = head.version + 1;
    let seq = head.seq;
    const seqs: number[] = [];
    let next: Partial<SessionLock> = head;
    try {
      for (const message of fresh) {
        seq += 1;
        writeRecord(this.space, "SessionEventRecord", {
          eventId: randomUuid(), sessionId: id, seq, version, timestamp: instantIso(this.peer.now()),
          type: "MESSAGE", messageType: messageType(message.role), text: message.text ?? "", message,
          payload: {}, metadata: {}, synthetic: false,
        }, lease);
        seqs.push(seq);
      }
      next = { sessionId: id, seq, version };
    } finally {
      lock.complete(entryOf("SessionLock", next), lease);
    }
    return seqs;
  }

  /** The session's record: the earliest made, as the Java stores read it. */
  private record(id: string): SessionRecord | null {
    const records = this.space.readAll(new RecordTemplate("SessionRecord", { sessionId: id }), READ_LIMIT);
    records.sort((a, b) => instantOf(a.createdAt) - instantOf(b.createdAt));
    return records[0] ?? null;
  }

  /**
   * Pulls the space and waits a settle window for a record this replica has not seen yet, so a session another
   * peer made is joined, not made twice.
   */
  private async awaitRecord(id: string): Promise<boolean> {
    const deadline = this.peer.monotonic() + Math.max(this.settleMillis, 300);
    this.peer.pullSpace(this.space.name);
    while (this.record(id) === null) {
      const left = deadline - this.peer.monotonic();
      if (left <= 0) {
        return false;
      }
      await this.peer.awaitFold(left);
    }
    return true;
  }

  private create(id: string): void {
    const now = this.peer.now();
    const lease = this.ttlMillis + GRACE;
    writeRecord(this.space, "SessionRecord", { sessionId: id, createdAt: instantIso(now),
      expiresAt: instantIso(now + this.ttlMillis), metadata: this.agentName === null ? {}
        : { agentName: quoted(this.agentName) } }, lease);
    writeRecord(this.space, "SessionLock", { sessionId: id, seq: 0, version: 0 }, lease);
  }

  /** The session's time left plus a minute; the TTL when it has no record. */
  private lease(id: string): number {
    const expires = this.record(id)?.expiresAt;
    if (expires == null) {
      return this.ttlMillis;
    }
    const at = instantOf(expires);
    return at === Number.MAX_SAFE_INTEGER ? this.ttlMillis : Math.max(0, at - this.peer.now()) + GRACE;
  }

  private serially<R>(id: string, body: () => Promise<R>): Promise<R> {
    const previous = this.local.get(id) ?? Promise.resolve();
    const run = previous.then(body, body);
    const settled = run.catch(() => undefined);
    this.local.set(id, settled);
    void settled.then(() => {
      if (this.local.get(id) === settled) {
        this.local.delete(id);
      }
    });
    return run;
  }
}
