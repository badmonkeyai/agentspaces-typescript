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

// Event-driven PDT in the TypeScript client (srad/agentspaces-pdt.md §10.3c; Java's Pdt.joinLoop and Pdt.runDue): the
// facade is one task on its peer's loop that runs only the work that is due, sleeps until its next deadline, and wakes
// at once on a change to the ref space; the backstop's sweep counts work no wake announced. Every test runs the fleet
// on virtual time and never calls tick(): advancing the time is all that drives the members. Nothing sleeps.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as pdt from "../src/pdt/index.js";
import { CANCEL_GRACE_MILLIS, DEFAULT_HEAD_LEASE_MILLIS } from "../src/pdt/refs.js";
import { VirtualTime } from "../src/time.js";
import { closeAll, fleet, fleetOf, type Node, type V } from "./pdt-fleet.js";

type Internals = { states: Map<string, { subscription: { close(): void } | null }>; liveEntries(state: unknown): pdt.Head[] };

/** The live entries of `space/name` as `node` reads them. */
function live(node: Node, space: string, name: string): pdt.Head[] {
  const refs = node.pdt.refs as unknown as Internals;
  return refs.liveEntries(refs.states.get(`${space}/${name}`));
}

/** The loop's backstop finds under a member's pdt task (DueLoop.foundOverdue, the Java NodeLoop rule). */
function found(node: Node): number {
  return node.peer.loop.health().backstopFound[node.pdt.task] ?? 0;
}

/** Advances the shared virtual time, letting each swap's and fold's promise continuations run on the way. */
async function advance(time: VirtualTime, millis: number): Promise<void> {
  await time.advanceAsync(millis, 1_000);
}

test("a writer's superseded own version is cancelled after the grace by the loop alone, with no tick()", async () => {
  // Proves the model's core: the cancel grace is a deadline the facade's task holds on the peer's loop. Nothing calls
  // tick() or any run(); advancing the time to the grace's end is what cancels the version, and not a moment before.
  const time = new VirtualTime(Date.now());
  const [w] = fleet(1, {}, time) as [Node];
  try {
    const ref = w.pdt.ref<pdt.PMap<string, V>>("refs", "facts", "map");
    const v1 = (await ref.swap((m) => m.assoc("k", 1))).root();
    const v2 = (await ref.swap((m) => m.assoc("k", 2))).root();
    await advance(time, 0);
    assert.deepEqual(live(w, "refs", "facts").map((h) => h.root).sort(), [v1, v2].sort(), "v1 waits out its grace");
    await advance(time, CANCEL_GRACE_MILLIS - 10);
    assert.equal(live(w, "refs", "facts").length, 2, "not cancelled before the grace ends");
    await advance(time, 20);
    assert.deepEqual(live(w, "refs", "facts").map((h) => h.root), [v2], "the deadline's run cancelled v1");
    const stats = w.pdt.loopStatsNow();
    assert.equal(stats.directRuns, 0, "no tick() was called");
    assert.equal(found(w), 0, "no missed wake");
  } finally {
    closeAll([w]);
  }
});

test("an idle ref does no work between its deadlines, and the next deadline's run does it", async () => {
  // Proves that the facade sleeps until the next deadline instead of polling: over the five minutes between a write and
  // its renewal at half the lease, no ref ticks and the exchange does nothing; the task runs only for the backstop's
  // sweep (one a minute at most, which finds nothing). At half the lease one due run renews the head.
  const time = new VirtualTime(Date.now());
  const [w] = fleet(1, {}, time) as [Node];
  try {
    const ref = w.pdt.ref<pdt.PMap<string, V>>("refs", "facts", "map");
    await ref.swap((m) => m.assoc("k", 1));
    await advance(time, 100); // the write's own wake has run
    const lease = live(w, "refs", "facts")[0]!.expiresAtMillis;
    const before = w.pdt.loopStatsNow();
    const ticksBefore = w.pdt.refs.dueTicks;
    const halfLife = DEFAULT_HEAD_LEASE_MILLIS / 2;
    await advance(time, halfLife - 1_000);
    const idle = w.pdt.loopStatsNow();
    assert.equal(w.pdt.refs.dueTicks, ticksBefore, "no ref ticked between deadlines");
    assert.equal(idle.exchangeRuns, before.exchangeRuns, "the exchange had nothing due");
    const sweeps = Math.ceil((halfLife - 1_000) / w.peer.loop.backstopMillis);
    assert.ok(idle.runs - before.runs <= sweeps, `only backstop sweeps ran: ${idle.runs - before.runs} runs, at most ${sweeps}`);
    assert.equal(idle.runs - before.runs, idle.looks - before.looks, "each run in the gap was the loop's sweep");
    assert.equal(found(w), 0, "and the sweeps found nothing");
    assert.equal(live(w, "refs", "facts")[0]!.expiresAtMillis, lease, "not renewed early");
    await advance(time, 2_000);
    assert.equal(w.pdt.refs.dueTicks, ticksBefore + 1, "one due run at the renewal deadline");
    assert.ok(live(w, "refs", "facts")[0]!.expiresAtMillis > lease, "the head was renewed at half its lease");
    assert.equal(w.pdt.loopStatsNow().directRuns, 0);
  } finally {
    closeAll([w]);
  }
});

test("a change to the ref space wakes the facade at once, before its next deadline", async () => {
  // Proves the wake: a's next deadline is minutes away (its own head's renewal), yet when b's version superseding a's
  // arrives, a's task runs at that same instant and marks a's version superseded, so a cancels it one grace after the
  // change. A facade that waited for its deadline would cancel it only minutes later.
  const time = new VirtualTime(Date.now());
  const [a, b] = fleet(2, {}, time) as [Node, Node];
  try {
    const ra = a.pdt.ref<pdt.PMap<string, V>>("refs", "facts", "map");
    const rb = b.pdt.ref<pdt.PMap<string, V>>("refs", "facts", "map");
    const v1 = (await ra.swap((m) => m.assoc("a", 1))).root();
    await advance(time, 1_000);
    assert.equal((await rb.deref()).get("a"), 1, "b holds v1 from its inline delta");
    const due = a.pdt.nextDue()!;
    assert.ok(due - a.peer.now() > 60_000, `a's next deadline is minutes away (${due - a.peer.now()} ms)`);
    const before = a.pdt.loopStatsNow();
    const ticksBefore = a.pdt.refs.dueTicks;
    const v2 = (await rb.swap((m) => m.assoc("b", 2))).root(); // supersedes v1
    await advance(time, 0); // the same instant: only a wake can run a's task now
    const woken = a.pdt.loopStatsNow();
    assert.ok(woken.wakes > before.wakes, "the ref-space event woke a's task");
    assert.ok(a.pdt.refs.dueTicks > ticksBefore, "and the woken run ticked the ref");
    await advance(time, CANCEL_GRACE_MILLIS + 10);
    assert.deepEqual(live(a, "refs", "facts").map((h) => h.root), [v2], "a cancelled v1 one grace after the change");
    assert.ok(!live(b, "refs", "facts").some((h) => h.root === v1));
    assert.equal(found(a), 0, "the wake left the backstop nothing to find");
    assert.equal(a.pdt.loopStatsNow().directRuns, 0);
  } finally {
    closeAll([a, b]);
  }
});

test("a cancel in the ref space, an event that carries no nodes, wakes the facade at the instant it folds", async () => {
  // Proves the wake on the ref-space watch itself, with no other signal: a's version X is superseded by b's Z but must
  // wait until b cancels the version Y that X superseded (PD-R-06), and X's waiting adds no deadline. b cancels Y only
  // after its longer grace; that cancel reaches a as an EXPIRED event alone (no head, no nodes), and a cancels X in the
  // same step of time. A facade without the wake would keep X until its backstop's sweep, which would count it.
  const time = new VirtualTime(Date.now());
  const [a, b] = fleetOf([{}, { cancelGraceMillis: 10_000 }], time) as [Node, Node];
  try {
    const ra = a.pdt.ref<pdt.PMap<string, V>>("refs", "facts", "map");
    const rb = b.pdt.ref<pdt.PMap<string, V>>("refs", "facts", "map");
    const y = (await rb.swap((m) => m.assoc("y", 1))).root();
    await advance(time, 100);
    const x = (await ra.swap((m) => m.assoc("x", 1))).root(); // reads Y: X supersedes Y
    await advance(time, 100);
    const z = (await rb.swap((m) => m.assoc("z", 1))).root(); // reads X: Z supersedes X
    await advance(time, CANCEL_GRACE_MILLIS + 100);
    assert.deepEqual(live(a, "refs", "facts").map((h) => h.root).sort(), [x, y, z].sort(),
      "a's grace for X has passed, yet X waits while Y, which X supersedes, is live");
    let steps = 0;
    while (live(b, "refs", "facts").some((h) => h.root === y)) {
      assert.ok(live(a, "refs", "facts").some((h) => h.root === x), "X stays while Y is live");
      await advance(time, 100);
      assert.ok(++steps < 200, "b cancels Y after its grace");
    }
    assert.ok(!live(a, "refs", "facts").some((h) => h.root === x), "Y's cancel woke a, which cancelled X in the same step");
    assert.equal(found(a), 0, "a wake, not the backstop");
    assert.equal(a.pdt.loopStatsNow().directRuns, 0);
  } finally {
    closeAll([a, b]);
  }
});

test("a missed wake is caught by the backstop's sweep and counted", async () => {
  // Proves the backstop: when a ref-space change reaches the replica but its wake is lost (here the reader's space
  // watch is closed behind the engine's back, so no event and no wake), the reader's task still runs by the loop's
  // backstop, its sweep finds the new live entry, does the work, and the loop counts it under the pdt task (backstopFound), so the missed
  // wake is visible rather than silent.
  const time = new VirtualTime(Date.now());
  const [w, r] = fleet(2, {}, time) as [Node, Node];
  try {
    const rw = w.pdt.ref<pdt.PMap<string, V>>("refs", "facts", "map");
    const rr = r.pdt.ref<pdt.PMap<string, V>>("refs", "facts", "map");
    const seen: string[] = [];
    rr.watch((_value, head) => seen.push(head.root));
    const v1 = (await rw.swap((m) => m.assoc("k", 1))).root();
    await advance(time, 1_000);
    assert.deepEqual(seen, [v1], "the watch delivers v1 while wakes work");
    (r.pdt.refs as unknown as Internals).states.get("refs/facts")!.subscription!.close(); // the lost wake
    const v2 = (await rw.swap((m) => m.assoc("k", 2))).root();
    await advance(time, 1_000);
    assert.deepEqual(seen, [v1], "no wake: the reader has not looked at v2 yet");
    assert.equal(found(r), 0);
    await advance(time, r.peer.loop.backstopMillis);
    assert.deepEqual(seen, [v1, v2], "the backstop's run took v2 in");
    assert.equal(found(r), 1, "and the loop counted the missed wake under the pdt task");
    assert.equal(r.pdt.loopStatsNow().directRuns, 0);
  } finally {
    closeAll([w, r]);
  }
});
