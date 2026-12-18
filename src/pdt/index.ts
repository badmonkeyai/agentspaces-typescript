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
 * Persistent data structures with structural sharing (srad/agentspaces-pdt.md, PD-C-05): maps, sets,
 * vectors, and blobs as content-addressed trees whose unchanged parts every version shares, refs that
 * name a value in a space, and the tree exchange that moves only a version's delta. The facade:
 *
 *     const pdt = new Pdt(peer, { content });     // attaches as peer.pdt, opens and pulls the space `refs`
 *     const facts = pdt.ref<PMap<string, CborValue>>("research", "facts", "map");
 *     await facts.swap((m) => m.assoc("k", "v"));
 *     (await facts.deref()).get("k");
 *
 * Every value is immutable; an operation returns a new value that shares every untouched node. The
 * node store keeps nodes by CID (memory here; a file backend from `@agentspaces/client/node`, an OPFS
 * pack from `@agentspaces/browser`).
 */

import type { CborValue } from "../cbor.js";
import type { Content } from "../capabilities/content.js";
import type { Peer } from "../peer.js";
import { Space } from "../space.js";
import type { Dict } from "../wire.js";
import * as blake3 from "./blake3.js";
import * as blob from "./blob.js";
import * as cids from "./cids.js";
import * as dcz from "./dcz.js";
import * as fastcdc from "./fastcdc.js";
import * as kinds from "./kinds.js";
import * as nodes from "./nodes.js";
import * as push from "./push.js";
import * as storeRecords from "./store-records.js";
import * as stores from "./stores.js";
import * as sync from "./sync.js";
import * as window from "./window.js";
import { DEFAULT_CONFIG, MergeFunction, Ref, Refs, RefsConfig } from "./refs.js";
import type { RefKindName, RefOptions } from "./refs.js";
import type { PushConfig } from "./push.js";
import { NodeStore, NodeUnavailableError } from "./store.js";
import { Ctx, readPayload } from "./values.js";
import { DueLoop } from "../time.js";
import type { Watchdog } from "../time.js";
import * as tree from "./tree.js";
import { ContentKeys, TreeExchange } from "./tree.js";

export { blake3, blob, cids, dcz, fastcdc, kinds, nodes, push, storeRecords, stores, sync, tree, window };
export { NodeStore, MemoryBackend, NodeUnavailableError } from "./store.js";
export type { NodeBackend } from "./store.js";
export { Link, Embedded, NodeFormatError, MAX_NODE_BYTES, MAX_LINKS, MAX_DEPTH } from "./nodes.js";
export type { Node } from "./nodes.js";
export { PMap, PSet, Editor, RawMap } from "./champ.js";
export type { Diff, Resolver } from "./champ.js";
export { PVector, VectorEditor } from "./vector.js";
export { PBlob, BlobTree } from "./blob.js";
export type { Entry as BlobEntry } from "./blob.js";
export { cborCodec, XNode, BlobNode, TextNode, Flusher, Ctx, writePayload, readPayload, VALUE_LIMIT, TREE_LIMIT } from "./values.js";
export { PText, TextCodec } from "./text.js";
export type { Codec } from "./values.js";
export { ContentKeys, TreeExchange, TreeFetch, TreeServer } from "./tree.js";
export type { ChallengeResult, TreeExchangeOptions, TreeProgress } from "./tree.js";
export { DbReader, compareValues } from "./db.js";
export type { Entity, Properties } from "./db.js";
export { Ref, Refs, PREF_TYPE, INLINE_DELTA_BYTES, MAX_SEQ, VERSION_2, KIND_DB, pref, prefTags, prefViolation, decodePRef, headsAmong, supersededBy,
  mergeOrder, collectDelta, acceptInline, kindNamed, ANCESTRY_ATTR, ancestryCid, readAncestry } from "./refs.js";
export type { Head, PConflict, MergeFunction, RefKind, RefKindName, RefOptions, RefsConfig, PRefFields } from "./refs.js";
export type { PushConfig } from "./push.js";
export type { CborValue };

export interface PdtOptions {
  /** The ref space the facade opens and pulls when it is built: `refs` (DEFAULT_REF_SPACE) unless named. */
  space?: string | Space;
  /** The node store; memory by default. */
  store?: NodeStore;
  /** The content swarm the deltas travel over; without one, heads travel inline only. */
  content?: Content | null;
  /** The group's content keys for `group-key` sealing of the tree exchange. */
  keys?: ContentKeys | null;
  /** Nodes a swap created travel inline on the head up to this many bytes (32 KiB). */
  inlineDelta?: number;
  /** A head's lease; renewed at half-life (10 minutes). */
  headLeaseMillis?: number;
  /** How long a superseded own head stays before it is cancelled (2 s, never less). */
  cancelGraceMillis?: number;
  /** How long `deref` waits for a head's nodes (10 s). */
  loadTimeoutMillis?: number;
  /** `full` fetches a head's delta when the head arrives; `lazy` only on access. */
  follow?: "full" | "lazy";
  /** What heads say about their nodes: `none` or `group-key`. */
  sealing?: string;
  retainVersions?: number;
  retainAgeMillis?: number;
  /** The lease, timeout, and retries of a linear ref's take. */
  take?: { leaseMillis?: number; timeoutMillis?: number; retries?: number };
  /** Per-ref modes: `multi` (the default) or `linear`. */
  modes?: { [name: string]: "multi" | "linear" };
  mayServe?: ((peer: string, cid: string) => boolean) | null;
  advertises?: ((peer: string) => boolean) | null;
  /** The PDT feature level this member stands at (P2-F-05): 2 by default, or 1 to read and send no level-2 form. */
  level?: number;
  /**
   * Eager push on the follower's side (PDT 2 phase 7, P2-P-02): off by default, as in Java; `true` takes the default
   * budgets, or name them. A follower that follows a ref fully then stores the nodes a writer pushes.
   */
  push?: boolean | Partial<PushConfig>;
}

/** The rounds of node fetches a verified window takes at most: the depth of a blob tree and of its outboard, and the chunks. */
const MAX_WINDOW_ROUNDS = 32;

/** The ref space a facade opens when built, unless `space` names another: the Micronaut host's default. */
export const DEFAULT_REF_SPACE = "refs";

/** The name of a facade's task on its peer's loop; a second facade on the same peer takes `pdt-2`, and so on. */
export const PDT_TASK = "pdt";

/** A run that leaves work due now runs again no sooner than this (Java's NodeLoop.MIN_RERUN_NANOS, a spin guard). */
const MIN_RERUN_MILLIS = 1;

/** What the facade's task on the loop did (srad/agentspaces-pdt.md §10.3c); for tests and operators. */
export interface PdtLoopStats {
  /** Runs of the task on the loop: each wake, deadline, and backstop sweep. */
  runs: number;
  /** Wakes asked for by a change (an event of the ref space, a fetch's end, a push bundle, an own head, new work). */
  wakes: number;
  /** Runs in which at least one ref was due and ticked (Java's `Pdt.dueTicks`). */
  dueRuns: number;
  /** Runs in which the tree exchange was due and ticked. */
  exchangeRuns: number;
  /**
   * Runs that neither a wake nor the held deadline brought (the loop's backstop sweep, a wall step, a re-arm), on which
   * the facade looked for work no wake announced ({@link Refs.sweep}). What it found is counted by the loop, under this
   * facade's task in `peer.loop.health().backstopFound`.
   */
  looks: number;
  /** Direct runs through {@link Pdt.tick}. */
  directRuns: number;
}

/**
 * The facade: one per peer, attached as `peer.pdt`.
 *
 * **Scheduling (event-driven, srad/agentspaces-pdt.md §10.3c; Java's `Pdt.joinLoop` and `Pdt.runDue`).** The facade
 * joins its peer's loop ({@link Peer.loop}, the {@link DueLoop} the peer's own due work runs on) as one task when it is
 * built; nothing calls it on an interval and there is no `run()`. Each run of the task does only the work that is due:
 * the tree exchange's tick when {@link TreeExchange.nextDue} has come, and the tick of each ref {@link Refs.nextDue}
 * says is due; it then returns the next deadline, the earlier of the two, and the loop sleeps until then. A change to
 * the ref space (every event of a ref's space watch), a fetch that ends, a push bundle, this writer's own head, a read
 * that moved a ref's heads, and new exchange work (a fetch, a reconciliation, a challenge, a holding) wake the task at
 * once. A writer's superseded own version is cancelled by the run its grace deadline brings, with no call from outside.
 *
 * The loop's backstop sweep ({@link DueLoop}, as Java's NodeLoop) runs the task once a backstop period whatever its
 * deadline. A run that neither a wake nor the held deadline brought looks for work no wake announced ({@link
 * Refs.sweep}: live entries that changed, fetches that ended), and the facade reports every piece of due work it does
 * through {@link DueLoop.foundOverdue}, as Java's `runDue` does; the loop counts a find only on a run the sweep alone
 * brought, in `peer.loop.health().backstopFound[task]`, so a missed wake is visible, not silent. The task's deadline is
 * not capped: the sweep reaches it anyway. The loop itself is watched by the peer's {@link Watchdog}.
 *
 * {@link tick} is no longer a "call me periodically" API: it is the direct run, every step at once, due or not, for
 * tests on virtual time and hand-driven fleets, as Java keeps `tick()` for `runtime.directRun()`.
 */
export class Pdt {
  readonly store: NodeStore;
  readonly exchange: TreeExchange | null;
  readonly refs: Refs;
  readonly config: RefsConfig;
  private readonly spaces = new Map<string, Space>();
  /** This facade's task name on the peer's loop. */
  readonly task: string;
  private readonly loopStats: PdtLoopStats = { runs: 0, wakes: 0, dueRuns: 0, exchangeRuns: 0, looks: 0, directRuns: 0 };
  /** Whether a wake asked for the next run (the first run counts as asked). */
  private woken = true;
  /** Whether the task is running: a change inside the run is read by the deadline the run returns, so it wakes nothing. */
  private running = false;
  /** The deadline the last run returned, on the wall clock; null for none. */
  private heldDue: number | null = null;
  private stopped = false;
  private readonly unlisten: () => void;

  constructor(readonly peer: Peer, options: PdtOptions = {}) {
    this.store = options.store ?? NodeStore.inMemory();
    const content = options.content ?? null;
    this.exchange = content === null ? null : new TreeExchange(content, this.store,
      { keys: options.keys ?? null, mayServe: options.mayServe ?? null, advertises: options.advertises ?? null,
        level: options.level });
    this.config = { ...DEFAULT_CONFIG,
      inlineDelta: options.inlineDelta ?? DEFAULT_CONFIG.inlineDelta,
      headLeaseMillis: options.headLeaseMillis ?? DEFAULT_CONFIG.headLeaseMillis,
      cancelGraceMillis: Math.max(DEFAULT_CONFIG.cancelGraceMillis, options.cancelGraceMillis ?? DEFAULT_CONFIG.cancelGraceMillis),
      loadTimeoutMillis: options.loadTimeoutMillis ?? DEFAULT_CONFIG.loadTimeoutMillis,
      follow: options.follow ?? "full",
      sealing: options.sealing ?? (options.keys ? "group-key" : "none"),
      retainVersions: options.retainVersions ?? DEFAULT_CONFIG.retainVersions,
      retainAgeMillis: options.retainAgeMillis ?? DEFAULT_CONFIG.retainAgeMillis,
      takeLeaseMillis: options.take?.leaseMillis ?? DEFAULT_CONFIG.takeLeaseMillis,
      takeTimeoutMillis: options.take?.timeoutMillis ?? DEFAULT_CONFIG.takeTimeoutMillis,
      takeRetries: options.take?.retries ?? DEFAULT_CONFIG.takeRetries,
      modes: { ...(options.modes ?? {}) },
      level: options.level ?? DEFAULT_CONFIG.level,
      push: options.push === undefined || options.push === false ? null
        : { ...push.DEFAULT_PUSH, ...(options.push === true ? {} : options.push) } };
    this.refs = new Refs(peer, this.store, this.exchange, this.config);
    this.unlisten = this.refs.onChange(() => this.wake());
    if (this.exchange !== null) {
      this.exchange.onWork = () => this.wake();
    }
    peer.pdt = this;
    this.space(options.space ?? DEFAULT_REF_SPACE);
    // Joins the peer's loop as one task, first run at once (Java's joinLoop): from here on the task runs on its
    // deadlines and on wakes, never on an interval.
    const loop = peer.loop;
    let task = PDT_TASK;
    for (let n = 2; loop.has(task); n++) {
      task = `${PDT_TASK}-${n}`;
    }
    this.task = task;
    loop.add(task, (nowMono) => this.runDue(nowMono), loop.now());
  }

  /**
   * The space the heads of `space` live in (one `Space` per name). HLC round six, 2026-11-08 (R11):
   * a Java facade holds its ref space from the start, so the facade opens its ref space when it is
   * built and the space of a ref when ref() first names it, and pulls each once as it opens it. The
   * peer folds that space's rumors from then on, and anti-entropy carries the heads written before,
   * so a ref opened after its head arrived reads it (SPEC annex H: "a ref is the set of live PRef
   * entries with one name in one space").
   */
  space(name: string | Space): Space {
    const key = name instanceof Space ? name.name : name;
    let space = this.spaces.get(key);
    if (space === undefined) {
      space = name instanceof Space ? name : new Space(this.peer, name);
      this.spaces.set(key, space);
      this.peer.pullSpace(key);
    }
    return name instanceof Space ? name : space;
  }

  /**
   * A ref by space, name, and kind (`map`, `set`, `vector`, `blob`, `tree`, or `db`, which this client reads through
   * `DbReader`); `options.values` names the codec of its values, `PText.codec(replica)` for a ref of texts.
   */
  ref<T = unknown>(space: string | Space, name: string, kind: RefKindName, options: RefOptions = {}): Ref<T> {
    return this.refs.ref<T>(this.space(space), name, kind, options);
  }

  /** Registers the merge for a name's vector or blob (or any kind) on this reader. */
  mergeFor<T>(name: string, fn: MergeFunction<T>): this {
    this.refs.mergeFor(name, fn);
    return this;
  }

  /** Re-publishes this peer's content-swarm advertisement (`trees = "1"`). */
  advertise(): void {
    this.exchange?.advertise();
  }

  /**
   * Asks the task to run at once (on the loop's next turn): what every change that makes a ref or the exchange due
   * calls. A change while the task runs wakes nothing, since the run reads it when it computes its next deadline.
   */
  wake(): void {
    if (this.stopped || this.running) {
      return;
    }
    this.woken = true;
    this.loopStats.wakes += 1;
    this.peer.loop.wake(this.task);
  }

  /**
   * The direct run (Java's `tick()` under `runtime.directRun()`): the tree exchange's and every ref's full tick, now,
   * due or not. Nothing needs to call it, since the facade schedules itself on the peer's loop; it stays for tests on
   * virtual time and hand-driven fleets. The loop's deadline is brought forward if the run left earlier work.
   */
  tick(): void {
    if (this.stopped) {
      return;
    }
    this.loopStats.directRuns += 1;
    this.exchange?.tick();
    this.refs.tick();
    if (!this.running) {
      const loop = this.peer.loop;
      const at = this.schedule(loop.now());
      const current = loop.dueOf(this.task);
      if (at !== null && (current === null || at < current)) {
        loop.reschedule(this.task, at); // only earlier: a later move would lose a wake already queued
      }
    }
  }

  /** The earliest wall time the exchange or a ref has work (TreeExchange.nextDue, Refs.nextDue), or null for none. */
  nextDue(): number | null {
    const exchange = this.exchange?.nextDue() ?? null;
    const refs = this.refs.nextDue();
    return exchange === null ? refs : refs === null ? exchange : Math.min(exchange, refs);
  }

  /** What the facade's task on the loop did so far. */
  loopStatsNow(): PdtLoopStats {
    return { ...this.loopStats };
  }

  /**
   * One run of the task on the loop (Java's `Pdt.runDue`): on a run neither a wake nor the held deadline brought, the
   * look for work no wake announced ({@link Refs.sweep}); then the exchange's tick when it is due and the tick of each
   * due ref, each reported to the loop as work due at its deadline ({@link DueLoop.foundOverdue}: counted only when the
   * loop's sweep alone brought the run and held a later deadline); and the next deadline.
   */
  private runDue(nowMono: number): number | null {
    if (this.stopped) {
      return null;
    }
    const woken = this.woken;
    this.woken = false;
    this.running = true;
    try {
      this.loopStats.runs += 1;
      const wall = this.peer.now();
      const mono = (at: number): number => nowMono + (at - wall); // a wall deadline on the loop's monotonic base
      if (!woken && (this.heldDue === null || this.heldDue > wall)) {
        // Neither asked nor due: the loop's sweep (or a wall step). The engine looks for changes no wake carried (a
        // live entry no event announced, a fetch whose end woke nobody) and marks those refs due for the ticks below.
        this.loopStats.looks += 1;
        this.refs.sweep();
      }
      const exchangeDue = this.exchange?.nextDue() ?? null;
      if (exchangeDue !== null && exchangeDue <= wall) {
        DueLoop.foundOverdue(mono(exchangeDue));
        this.exchange!.tick();
        this.loopStats.exchangeRuns += 1;
      }
      const refsDue = this.refs.nextDue();
      if (refsDue !== null && refsDue <= wall) {
        DueLoop.foundOverdue(mono(refsDue)); // as Java's runDue: the loop judges whether a wake was missed
        if (this.refs.tickDue() > 0) {
          this.loopStats.dueRuns += 1;
        }
      }
    } finally {
      this.running = false;
    }
    return this.schedule(nowMono);
  }

  /**
   * The next deadline on the loop's monotonic clock: the earliest wall deadline of the exchange and the refs, moved to
   * the monotonic base, no sooner than {@link MIN_RERUN_MILLIS}; null when neither has one (a wake or the loop's sweep
   * runs the task then). No cap at the backstop: the loop's sweep runs every task each backstop period by itself.
   */
  private schedule(nowMono: number): number | null {
    const next = this.nextDue();
    this.heldDue = next;
    return next === null ? null : nowMono + Math.max(MIN_RERUN_MILLIS, next - this.peer.now());
  }

  /** Escalated space payloads reassembled here (PD-E-03). */
  payloadsRead = 0;

  /**
   * The bytes of an escalated space payload (srad/agentspaces-pdt.md §3.7, PD-E-01, PD-E-03):
   * reassembled when the store holds the tree whole, else null after starting one tree fetch for
   * the root, as `Content.local` and `Content.ensure` do for a flat artifact; reads never block on
   * the network. Without a tree exchange a root the store lacks stays null.
   */
  payload(root: string): Uint8Array | null {
    cids.parse(root);
    if (this.store.complete(root)) {
      const bytes = readPayload(root, new Ctx(this.store));
      this.payloadsRead += 1;
      return bytes;
    }
    this.exchange?.fetchTree(root);
    return null;
  }

  /**
   * The verified bytes `[offset, offset + length)` of the blob under `root` (PDT 2 phase 7, P2-B-03): the identity and
   * the outboard root come from its head's `pdt.blake3` and `pdt.bao`. The reader fetches only what the window needs,
   * the path of `b` nodes, the window's chunks, and the `bo` nodes on its groups' paths, from the preferred members and
   * the root's holders, and delivers no byte of a group before that group verifies. It rejects when a round's nodes do
   * not arrive within the load timeout; the fetch it started goes on, so the next call finds them (swarm retries).
   */
  async openVerified(root: string, identity: string, bao: string, offset: number, length: number, prefer: string[] = []): Promise<Uint8Array> {
    for (let round = 0; round < MAX_WINDOW_ROUNDS; round++) {
      const missing = window.missingFor(this.store, root, bao, offset, length);
      if (missing.length === 0) {
        return window.readVerified(this.store, root, identity, bao, offset, length);
      }
      if (this.exchange === null) {
        throw new NodeUnavailableError(missing[0]!, "and this facade has no content swarm to fetch it from");
      }
      const holders = this.exchange.holders(root);
      const fetch = this.exchange.fetchNodes(missing.slice(0, 256), [...new Set([...prefer, ...holders])]);
      if (!(await fetch.await(this.config.loadTimeoutMillis))) {
        throw new NodeUnavailableError(missing[0]!, `not fetched within ${this.config.loadTimeoutMillis} ms`);
      }
    }
    throw new Error(`the window of ${root} needed more than ${MAX_WINDOW_ROUNDS} rounds of nodes`);
  }

  /** Mark-and-sweep over the pinned roots and every live ref root (PD-S-04). */
  collect(visits = 10_000): number {
    const removed = this.store.collect(this.refs.liveRoots(), visits);
    if (removed > 0) {
      this.refs.forgetHeld();
    }
    return removed;
  }

  /** Leaves the peer's loop for good and flushes the store. */
  stop(): void {
    if (!this.stopped) {
      this.stopped = true;
      this.peer.loop.remove(this.task);
      this.unlisten();
      if (this.exchange !== null) {
        this.exchange.onWork = null;
      }
    }
    this.store.flush();
  }

  close(): void {
    this.stop();
    this.refs.close();
  }

  stats(): Dict {
    return { refs: this.refs.refCount(), heads: this.refs.headCount(), deltasInline: this.refs.deltasInline,
      deltasFetched: this.refs.deltasFetched, conflicts: this.refs.conflicts, bytesReceived: this.refs.bytesReceived,
      headsIgnored: this.refs.headsIgnored, headsLate: this.refs.headsLate.timeout + this.refs.headsLate.failedFetch,
      headsLateBy: { ...this.refs.headsLate }, nodesDropped: this.refs.nodesDropped, headsRewritten: this.refs.headsRewritten,
      basesFetched: this.refs.basesFetched, chainFetched: this.refs.chainFetched, nodesHeld: this.store.nodesHeld,
      bytesHeld: this.store.bytesHeld, ...(this.refs.receiver === null ? {} : { push: this.refs.receiver.stats() }),
      ...(this.exchange === null ? {} : { tree: this.exchange.stats() }), loop: { ...this.loopStats } };
  }
}
