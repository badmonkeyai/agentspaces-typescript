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

// A reader whose newer versions are still loading (example 33, 2026-12-11; the Python and Ruby readers first). The
// writer superseded and, after the cancel grace, cancelled the version this reader held, and the one live head left is
// still loading, so heads() was empty and deref the empty map. A read now answers the last heads it found loaded (or
// the latest version it holds) until a newer one loads. A slow fetch here is one that stays under way until the test
// lands it, on a pinned clock; nothing sleeps.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as pdt from "../src/pdt/index.js";
import { CANCEL_GRACE_MILLIS } from "../src/pdt/refs.js";
import { closeAll, fleet, run, type Node, type V } from "./pdt-fleet.js";

const EMPTY_MAP_ROOT = pdt.PMap.empty<string, V>(pdt.NodeStore.inMemory()).root();

interface SlowFetch {
  readonly root: string;
  done: boolean;
  failure: string | null;
  bytesReceived: number;
  readonly complete: boolean;
  await(timeoutMillis: number): Promise<boolean>;
  cancel(): void;
}

/** Replaces the node's tree fetches with ones that stay under way until the test lands them; the list of those started. */
function slowFetches(node: Node): SlowFetch[] {
  const started: SlowFetch[] = [];
  const exchange = node.pdt.exchange! as unknown as { fetchTree: (root: string) => SlowFetch };
  exchange.fetchTree = (root: string) => {
    const open = started.find((f) => f.root === root && !f.done);
    if (open !== undefined) {
      return open;
    }
    const f: SlowFetch = {
      root, done: false, failure: null, bytesReceived: 0,
      get complete() { return this.done && this.failure === null; },
      await: () => Promise.resolve(f.complete), // never blocks: the fetch is still under way
      cancel() { if (!f.done) { f.failure = "cancelled"; f.done = true; } },
    };
    started.push(f);
    return f;
  };
  return started;
}

function land(fetch: SlowFetch, from: Node, to: Node): void {
  for (const cid of from.pdt.store.reachable(fetch.root)) {
    to.pdt.store.putVerified(cid, from.pdt.store.get(cid)!);
  }
  fetch.done = true;
}

/** Two members on one pinned clock. */
function pinned(): { nodes: Node[]; clock: { millis: number } } {
  const nodes = fleet(2, { loadTimeoutMillis: 200 });
  const clock = { millis: Date.now() };
  for (const n of nodes) {
    (n.peer as unknown as { now: () => number }).now = () => clock.millis;
  }
  return { nodes, clock };
}

/** The writer's tick after the cancel grace: it cancels its own superseded heads (PD-R-03), and the reader hears it. */
async function cancelSuperseded(nodes: Node[], clock: { millis: number }): Promise<void> {
  clock.millis += CANCEL_GRACE_MILLIS + 1;
  await run(nodes, 2);
}

function liveRoots(node: Node): string[] {
  const refs = node.pdt.refs as unknown as { states: Map<string, unknown>; liveEntries(state: unknown): pdt.Head[] };
  return refs.liveEntries(refs.states.get("refs/facts")).map((h) => h.root);
}

const big = (m: pdt.PMap<string, V>, prefix: string): pdt.PMap<string, V> => {
  let out = m;
  for (let i = 0; i < 300; i++) {
    out = out.assoc(`${prefix}${i}`, "v".repeat(200)); // far over the inline bound: the delta travels by request
  }
  return out;
};

test("a read answers the last loaded version while every live head is still loading", async () => {
  const { nodes, clock } = pinned();
  const [w, r] = nodes as [Node, Node];
  try {
    const rw = w.pdt.ref<pdt.PMap<string, V>>("refs", "facts", "map");
    const rr = r.pdt.ref<pdt.PMap<string, V>>("refs", "facts", "map");
    const v1 = (await rw.swap((m) => m.assoc("alpha", 1))).root(); // small: the delta rides inline
    await run(nodes, 2);
    assert.equal((await rr.deref()).root(), v1);
    const slow = slowFetches(r);
    const v2 = (await rw.swap((m) => big(m, "k"))).root();
    await run(nodes, 2);
    await cancelSuperseded(nodes, clock);
    assert.deepEqual(liveRoots(r), [v2], "the writer cancelled v1: the one live head is still loading");
    // the defect: heads() was [] and deref the empty map
    assert.deepEqual(rr.heads().map((h) => h.root), [v1]);
    const read = await rr.deref();
    assert.equal(read.root(), v1);
    assert.notEqual(read.root(), EMPTY_MAP_ROOT);
    assert.equal(read.get("alpha"), 1);
    assert.deepEqual(slow.map((f) => f.root), [v2]);
    assert.equal(slow[0]!.done, false);
    // the fetch lands: the newer version is the read's at once
    land(slow[0]!, w, r);
    assert.deepEqual(rr.heads().map((h) => h.root), [v2]);
    assert.equal((await rr.deref()).root(), v2);
  } finally {
    closeAll(nodes);
  }
});

test("a reader that never loaded a version still reads the empty value", async () => {
  const { nodes } = pinned();
  const [w, r] = nodes as [Node, Node];
  try {
    const slow = slowFetches(r);
    const rw = w.pdt.ref<pdt.PMap<string, V>>("refs", "facts", "map");
    const rr = r.pdt.ref<pdt.PMap<string, V>>("refs", "facts", "map");
    await rw.swap((m) => big(m, "k"));
    await run(nodes, 2);
    assert.deepEqual(rr.heads(), []);
    assert.equal((await rr.deref()).root(), EMPTY_MAP_ROOT);
    assert.equal(slow.length, 1);
  } finally {
    closeAll(nodes);
  }
});

test("a swap while the newer version loads continues from the last loaded version, not the empty value", async () => {
  const { nodes, clock } = pinned();
  const [w, r] = nodes as [Node, Node];
  try {
    const rw = w.pdt.ref<pdt.PMap<string, V>>("refs", "facts", "map");
    const rr = r.pdt.ref<pdt.PMap<string, V>>("refs", "facts", "map");
    const v1 = (await rw.swap((m) => m.assoc("alpha", 1))).root();
    await run(nodes, 2);
    assert.equal((await rr.deref()).root(), v1);
    const slow = slowFetches(r);
    const v2 = (await rw.swap((m) => big(m, "k"))).root();
    await run(nodes, 2);
    await cancelSuperseded(nodes, clock);
    assert.deepEqual(liveRoots(r), [v2]);
    const mine = await rr.swap((m) => m.assoc("beta", 2));
    assert.equal(mine.get("alpha"), 1, "the swap read v1, not the empty map");
    assert.equal(mine.get("beta"), 2);
    const refs = r.pdt.refs as unknown as { states: Map<string, unknown>; liveEntries(state: unknown): pdt.Head[] };
    const head = refs.liveEntries(refs.states.get("refs/facts")).find((h) => h.root === mine.root())!;
    assert.deepEqual(head.base, [v1]);
    assert.equal(head.seq, 2);
    // once v2 lands the reader merges the fork against v1 and keeps every key of both
    land(slow[0]!, w, r);
    const merged = await rr.deref();
    assert.equal(merged.get("alpha"), 1);
    assert.equal(merged.get("beta"), 2);
    assert.equal(merged.get("k7"), "v".repeat(200));
    assert.deepEqual(new Set(rr.heads().map((h) => h.root)), new Set([v2, mine.root()]));
  } finally {
    closeAll(nodes);
  }
});
