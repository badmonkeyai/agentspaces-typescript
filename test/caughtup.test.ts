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
 * The caught-up signal of SPEC §7.3 (srad/replica-caught-up.md §2.5, §3, §5) in this client: the pure rule replays
 * every trace of `caughtup.json` (copied from `tools/conformance/caughtup/` by its `sync.sh`), the space's API keeps
 * the listener and wait rules on a hand-moved clock, and the peer feeds the evidence its wire shows: a matching
 * opening (E1), a member naming the space (E2), a pull answered with nothing left (E3), a settled audit (E4), and a
 * probe's equal hash (E5). No test sleeps: the rule runs on hand times, the API on {@link VirtualTime}, and the fleets
 * on the in-memory network, settled turn by turn.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { CAUGHT_UP_DEFAULTS, CatchUpRule, NEVER, ReplicaCatchUp, catchingValue, fallbackValue, lists, standing,
  standingOf, trusted } from
  "../src/catchup.js";
import type { CaughtUpSettings, Transition } from "../src/catchup.js";
import * as cbor from "../src/cbor.js";
import { Identity } from "../src/identity.js";
import { CATCH_UP_TASK, Peer, STANDING_TASK } from "../src/peer.js";
import { Space } from "../src/space.js";
import { VirtualTime } from "../src/time.js";
import { MemoryNetwork, settle } from "../src/transport/mem.js";
import * as wire from "../src/wire.js";
import type { Dict } from "../src/wire.js";
import "../src/node/index.js";

// ---------------------------------------------------------------- the vectors

interface TraceEvent {
  at: number; op: string; peer?: string; keeper?: boolean; how?: string; expect?: number | null; standing?: boolean;
  catching?: string; fallback?: string;
}
interface Expected {
  at: number; state: string; reason: string; took: number; covers: string[]; holders: string[]; by?: string;
  how?: string; empty?: number; fallback?: boolean;
}
interface Trace {
  name: string; about: string; local: boolean; space?: string; events: TraceEvent[]; expect: Expected[];
  settings: { peers: number; aloneMs: number; ceilingMs: number; rearmMs: number; preferKeeper: boolean };
}

const VECTORS = JSON.parse(readFileSync(new URL("../../test/caughtup.json", import.meta.url), "utf8")) as
  { version: number; traces: Trace[] };

/** The transition as the vectors write it: `by` and `how` only for COVERED, `empty` only for a re-arm. */
function asVector(t: Transition): Expected {
  const out: Expected = { at: t.at, state: t.state, reason: t.reason, took: t.took, covers: [...t.covers],
    holders: [...t.holders] };
  if (t.reason === "COVERED") {
    out.by = t.by!;
    out.how = t.how!;
  }
  if (t.state === "CATCHING_UP") {
    out.empty = t.empty;
  }
  if (t.fallback) {
    out.fallback = true;
  }
  return out;
}

/** Replays one trace through the rule: its transitions, and a failure for each `deadline` event that differs. */
function replay(trace: Trace): Expected[] {
  const settings: CaughtUpSettings = trace.settings;
  let rule: CatchUpRule | null = null;
  const made: Expected[] = [];
  const note = (t: Transition | null): void => {
    if (t !== null) {
      made.push(asVector(t));
    }
  };
  for (const e of trace.events) {
    if (e.op === "open") {
      rule = trace.local ? CatchUpRule.local() : CatchUpRule.replicated(settings, e.at);
      continue;
    }
    assert.ok(rule !== null, `${trace.name}: an event before the opening`);
    switch (e.op) {
      case "admit": note(rule.admit(e.peer!, e.keeper === true, e.at)); break;
      case "leave": note(rule.leave(e.peer!, e.at)); break;
      case "keeper": note(rule.keeper(e.peer!, e.keeper === true, e.at)); break;
      case "held": note(rule.holds(e.peer!, e.at)); break;
      case "covered": note(rule.covered(e.peer!, e.how!, e.at)); break;
      case "tick": note(rule.tick(e.at)); break;
      case "standing": {
        // step 2: the member's two hints, read through the codec for the trace's space
        // a member caught up only by the fallback is not trusted, as a catching one (§22.1)
        const held = standing(e.standing === true ? "1" : undefined, e.catching, trace.space!, e.fallback);
        note(rule.standing(e.peer!, held !== "UNKNOWN", !trusted(held), e.at));
        break;
      }
      case "deadline": {
        const next = rule.nextDeadline();
        assert.equal(next === NEVER ? null : next, e.expect ?? null, `${trace.name}: the deadline at ${e.at}`);
        break;
      }
      default: assert.fail(`${trace.name}: unknown op ${e.op}`);
    }
  }
  return made;
}

test("the rule replays every trace of caughtup.json with exactly its transitions and deadlines", () => {
  assert.equal(VECTORS.version, 1);
  assert.equal(VECTORS.traces.length, 42, "the vectors hold 42 traces");
  let replayed = 0;
  for (const trace of VECTORS.traces) {
    assert.deepEqual(replay(trace), trace.expect, `${trace.name}: ${trace.about}`);
    replayed += 1;
  }
  assert.equal(replayed, 42);
});

test("the defaults are SPEC §7.3's: one cover, 30 s alone, 5 min ceiling, 2 min re-arm, keeper preferred", () => {
  assert.deepEqual({ ...CAUGHT_UP_DEFAULTS },
    { peers: 1, aloneMs: 30_000, ceilingMs: 300_000, rearmMs: 120_000, preferKeeper: true });
  assert.throws(() => CatchUpRule.replicated({ ...CAUGHT_UP_DEFAULTS, peers: 0 }, 0), RangeError);
});

// ---------------------------------------------------------------- the API's rules on a hand clock

/** A catch-up on a hand clock, its waits on a VirtualTime. */
function handCatchUp(settings: CaughtUpSettings = CAUGHT_UP_DEFAULTS) {
  const vt = new VirtualTime();
  const lines: string[] = [];
  const cu = new ReplicaCatchUp("tasks", CatchUpRule.replicated(settings, vt.now()), (m) => m, (l) => lines.push(l));
  const timer = (fn: () => void, millis: number): (() => void) => {
    const handle = vt.setTimeout(fn, millis);
    return () => vt.clearTimeout(handle);
  };
  return { vt, cu, lines, timer };
}

test("onCaughtUp runs once at the turn, at once when already caught up, never after removal", () => {
  const { vt, cu } = handCatchUp();
  const ran: string[] = [];
  cu.onCaughtUp(() => ran.push("first"));
  const removed = cu.onCaughtUp(() => ran.push("removed"));
  removed();
  cu.onCaughtUp(() => {
    throw new Error("a faulty listener");
  });
  cu.onCaughtUp(() => ran.push("after the faulty one"));
  cu.admit("P", false, vt.now());
  cu.held("P", vt.now() + 10);
  assert.deepEqual(ran, []);
  cu.covered("P", "PULLED", vt.now() + 20);
  assert.equal(cu.state(), "CAUGHT_UP");
  assert.deepEqual(ran, ["first", "after the faulty one"], "one run each; a throwing one is dropped, not fatal");
  cu.covered("P", "PULLED", vt.now() + 30);
  assert.deepEqual(ran, ["first", "after the faulty one"], "one-shot: a later event runs nothing");
  let inline = false;
  cu.onCaughtUp(() => {
    inline = true;
  });
  assert.ok(inline, "already caught up: the listener ran before onCaughtUp returned");
  const status = cu.status();
  assert.equal(status.reason, "COVERED");
  assert.deepEqual(status.covers, ["P"]);
  assert.match(status.detail, /covered by P by pull/);
});

test("onReplicaState sees every transition, re-arms included", () => {
  const { cu } = handCatchUp();
  const seen: string[] = [];
  cu.onReplicaState((s) => seen.push(s));
  cu.admit("P", false, 0);
  cu.covered("P", "MATCHED", 1_000);
  cu.leave("P", 2_000);
  cu.admit("P", false, 2_000 + 120_000);
  cu.covered("P", "MATCHED", 2_000 + 121_000);
  assert.deepEqual(seen, ["CAUGHT_UP", "CATCHING_UP", "CAUGHT_UP"]);
});

test("awaitCaughtUp resolves false at its timeout on the hand clock and true at the turn", async () => {
  const { vt, cu, timer } = handCatchUp();
  cu.admit("P", false, vt.now());
  cu.held("P", vt.now());
  const early = cu.awaitCaughtUp(5_000, timer);
  let settled: boolean | null = null;
  void early.then((v) => {
    settled = v;
  });
  vt.advance(4_999);
  await Promise.resolve();
  assert.equal(settled, null, "not before its timeout");
  vt.advance(1);
  assert.equal(await early, false, "a timeout resolves false, never rejects");
  const late = cu.awaitCaughtUp(60_000, timer);
  cu.covered("P", "PROBED", vt.now());
  assert.equal(await late, true);
  assert.equal(vt.pending(), 0, "the turn cleared the wait's timer");
  assert.equal(await cu.awaitCaughtUp(0, timer), true, "caught up: true at once");
});

test("a local rule is caught up for good and reports LOCAL", () => {
  const cu = new ReplicaCatchUp("x", CatchUpRule.local());
  cu.admit("P", false, 0);
  cu.tick(1_000_000);
  assert.equal(cu.state(), "CAUGHT_UP");
  assert.equal(cu.status().reason, "LOCAL");
});

// ---------------------------------------------------------------- the peer feeds the evidence

const GROUP = "zTsCaughtUp";
const TASK = "com.acme.CatchUpTask#v1";

/** A peer that records what it sent and may drop frames at its own send. */
class TestPeer extends Peer {
  drop: ((kind: string, to: string | null) => boolean) | null = null;
  readonly sent: { kind: string; body: Uint8Array; to: string | null }[] = [];

  protected override send(kind: string, body: Uint8Array, to: string | null = null, scope: "all" | "dial" = "all"): void {
    if (this.drop?.(kind, to)) {
      return;
    }
    this.sent.push({ kind, body, to });
    super.send(kind, body, to, scope);
  }

  /** A probe (SPEC §5.2) to a member carrying per-stream hashes, as a Java member's stretched or catching-up PING. */
  probe(to: string, hashes: Dict): void {
    this.send("PING", wire.probeBody("PING", 7, null, hashes), to);
  }

  /** A raw frame to a member. */
  frame(kind: string, body: Uint8Array, to: string): void {
    this.send(kind, body, to);
  }
}

/** A hub that holds `tasks`, and members joined to it on the in-memory network, each on the hub's VirtualTime. */
async function fleet(n: number, configure: (member: TestPeer, i: number) => void = () => undefined) {
  const vt = new VirtualTime();
  const net = new MemoryNetwork();
  const hub = new TestPeer(Identity.generate(), GROUP, vt.wall);
  hub.timers = vt;
  hub.caughtUpStanding = false; // the hub reads as a step-1 node unless a test gives it standing hints
  hub.endpoints.push({ transport: "mem", address: "hub:1", priority: 0 });
  const closeListener = await net.listen("hub:1", (channel) => hub.acceptChannel(channel));
  hub.pullSpace("tasks");
  const members: TestPeer[] = [];
  const join = async (member: TestPeer): Promise<void> => {
    member.registerDialer(net.dialer());
    await member.connectAny([{ host: "hub", port: 1, scheme: "mem" }]);
    await settle();
    hub.introduce();
    await settle();
  };
  for (let i = 0; i < n; i++) {
    const member = new TestPeer(Identity.generate(), GROUP, vt.wall);
    member.timers = vt;
    configure(member, i);
    await join(member);
    members.push(member);
  }
  await settle();
  return { vt, hub, members, join, stop: () => {
    closeListener();
    hub.close();
    members.forEach((m) => m.close());
  } };
}

test("E3: a restarted member turns COVERED by pull when the answer leaves nothing out", async () => {
  const { hub, join, vt, stop } = await fleet(0);
  const late = new TestPeer(Identity.generate(), GROUP, vt.wall);
  late.timers = vt;
  late.audit = false; // the text form: a budget-free pull answered whole, no trie
  try {
    for (let i = 0; i < 40; i++) {
      hub.writeEntry("tasks", TASK, { n: i }, "hub");
    }
    await join(late);
    const space = new Space(late, "tasks");
    assert.equal(space.replicaState(), "CATCHING_UP", "a replicated space opens catching up");
    late.pullSpace("tasks");
    await settle(8);
    assert.equal(late.states.size, 40);
    assert.equal(space.replicaState(), "CAUGHT_UP");
    const status = space.replicaStatus();
    assert.equal(status.reason, "COVERED");
    assert.deepEqual(status.covers, [hub.identity.peerId]);
    assert.match(status.detail, /by pull/);
  } finally {
    late.close();
    stop();
  }
});

test("E3: an answer that leaves states out (a remainder) does not cover; the continuation that ends it does", async () => {
  const { hub, join, vt, stop } = await fleet(0);
  const late = new TestPeer(Identity.generate(), GROUP, vt.wall);
  late.timers = vt;
  try {
    const padding = "x".repeat(2000);
    for (let i = 0; i < 60; i++) {
      hub.writeEntry("tasks", TASK, { n: i, padding }, "hub");
    }
    late.auditBudget = 16 * 1024;
    await join(late);
    const space = new Space(late, "tasks");
    const turns: number[] = [];
    space.onCaughtUp(() => turns.push(late.states.size));
    // The first budgeted answer alone: the rest is held back so the replica sees a remainder.
    let answers = 0;
    hub.drop = (kind, to) => kind === "PULL_RESP" && to === late.identity.peerId && ++answers > 1;
    late.pullSpace("tasks");
    await settle(8);
    assert.ok(late.states.size > 0 && late.states.size < 60, `${late.states.size} after one answer`);
    assert.equal(space.replicaState(), "CATCHING_UP", "a remainder is no cover");
    hub.drop = null;
    // The next rounds carry on: the fetches whose answers were lost time out and go again, and the audit settles what
    // the pull left out.
    for (let round = 0; round < 20 && space.replicaState() === "CATCHING_UP"; round++) {
      vt.advance(5_000);
      late.antiEntropyRound();
      for (let i = 0; i < 20 && space.replicaState() === "CATCHING_UP"; i++) {
        await settle();
      }
    }
    assert.equal(space.replicaState(), "CAUGHT_UP");
    assert.deepEqual(turns, [60], "it turned once, holding every entry the holder held");
  } finally {
    late.close();
    stop();
  }
});

test("E4: a restarted member on wire.ae=2 turns COVERED by audit once its fetches arrived", async () => {
  const { hub, members: [b], vt, stop } = await fleet(1);
  try {
    for (let i = 0; i < 300; i++) {
      hub.writeEntry("tasks", TASK, { n: i }, "hub");
    }
    await settle(8);
    const space = new Space(b, "tasks");
    assert.equal(space.replicaState(), "CATCHING_UP");
    const turns: number[] = [];
    space.onCaughtUp(() => turns.push(b.states.size));
    hub.drop = (kind, to) => kind === "PULL_RESP" && to === b.identity.peerId; // b follows the space; its pull is lost
    b.pullSpace("tasks");
    await settle(8);
    hub.drop = null;
    assert.equal(b.states.size, 0, "b holds nothing of tasks yet");
    b.antiEntropyRound();
    for (let i = 0; i < 200 && space.replicaState() === "CATCHING_UP"; i++) {
      await settle();
    }
    assert.equal(space.replicaState(), "CAUGHT_UP");
    assert.deepEqual(turns, [300], "it turned holding every entry");
    assert.match(space.replicaStatus().detail, /by audit/);
    assert.ok(b.trieAudit.signals().idsFetched >= 300, "the ids came by the audit's fetch");
    void vt;
  } finally {
    stop();
  }
});

test("E1: a member whose opening's hash equals ours covers the replica", async () => {
  const { hub, members: [b], stop } = await fleet(1);
  try {
    for (let i = 0; i < 20; i++) {
      hub.writeEntry("tasks", TASK, { n: i }, "hub");
    }
    b.pullSpace("tasks");
    await settle(8);
    assert.equal(b.states.size, 20);
    const space = new Space(b, "tasks"); // opened on a replica already equal: no pull of its own will answer
    assert.equal(space.replicaState(), "CATCHING_UP");
    hub.antiEntropyWith(b.identity.peerId); // the hub opens a round toward b with equal hashes
    await settle(8);
    assert.equal(space.replicaState(), "CAUGHT_UP");
    assert.match(space.replicaStatus().detail, /by a matching opening/);
  } finally {
    stop();
  }
});

test("E5: a probe whose hash for the space equals ours covers the replica", async () => {
  const { hub, members: [b], stop } = await fleet(1);
  try {
    for (let i = 0; i < 20; i++) {
      hub.writeEntry("tasks", TASK, { n: i }, "hub");
    }
    b.pullSpace("tasks");
    await settle(8);
    const space = new Space(b, "tasks");
    assert.equal(space.replicaState(), "CATCHING_UP");
    const hash = hub.spaceTrie("tasks").streamHash();
    hub.probe(b.identity.peerId, { "space:tasks": hash });
    await settle(8);
    assert.equal(space.replicaState(), "CAUGHT_UP");
    assert.match(space.replicaStatus().detail, /by probe/);
  } finally {
    stop();
  }
});

test("E5 differing and E2: a probe or an opening that names the space with another hash makes a holder, no cover", async () => {
  const { hub, members: [b], vt, stop } = await fleet(1);
  try {
    hub.writeEntry("tasks", TASK, { n: 1 }, "hub");
    await settle(8);
    hub.drop = (kind) => kind === "RUMOR";
    const space = new Space(b, "tasks");
    hub.probe(b.identity.peerId, { "space:tasks": new Uint8Array(32).fill(7) });
    await settle(8);
    assert.equal(space.replicaState(), "CATCHING_UP");
    assert.deepEqual(space.replicaStatus().holders, [hub.identity.peerId]);
    vt.advance(30_000);
    await settle();
    assert.equal(space.replicaState(), "CATCHING_UP", "a holder in view holds the lone bound back");
    vt.advance(270_000);
    await settle();
    assert.equal(space.replicaStatus().reason, "CEILING", "a holder that never covers ends at the ceiling");
  } finally {
    stop();
  }
});

test("ALONE: a lone peer's space turns after exactly the lone bound on its own loop", async () => {
  const vt = new VirtualTime();
  const peer = new Peer(Identity.generate(), GROUP, vt.wall);
  peer.timers = vt;
  try {
    const space = new Space(peer, "tasks");
    const turned: number[] = [];
    space.onCaughtUp(() => turned.push(vt.now()));
    const opened = vt.now();
    vt.advance(29_999);
    assert.equal(space.replicaState(), "CATCHING_UP");
    vt.advance(1);
    assert.equal(space.replicaStatus().reason, "ALONE");
    assert.deepEqual(turned, [opened + 30_000]);
    assert.equal(await space.awaitCaughtUp(1), true);
    assert.equal(peer.loop.has(CATCH_UP_TASK), false, "caught up: the task left the loop, so its sweeps skip it");
  } finally {
    peer.close();
  }
});

test("a member's keeper hint is read from its card: a keeper holder in view must cover", async () => {
  const { hub, members: [b], stop } = await fleet(1);
  try {
    hub.writeEntry("tasks", TASK, { n: 1 }, "hub");
    b.pullSpace("tasks");
    await settle(8);
    const space = new Space(b, "tasks");
    const keeper = Identity.generate().peerId;
    const card = (hints: Dict): Dict => ({ issuer: keeper, resourceHints: hints });
    b.members.set(keeper, card({ "space.keeper": "1" }));
    b.noteCatchUpEvidence(keeper, "space:tasks", null); // the keeper names the space
    hub.antiEntropyWith(b.identity.peerId);
    await settle(8);
    assert.equal(space.replicaState(), "CATCHING_UP", "the hub's cover is not enough while a keeper holder is in view");
    b.members.set(keeper, card({}));
    assert.equal(space.replicaState(), "CAUGHT_UP", "the card dropped its keeper hint: the hub's cover counts");
  } finally {
    stop();
  }
});

test("a space whose view was empty for two minutes re-arms when a member enters, and turns again", async () => {
  const { hub, members: [b], vt, stop } = await fleet(1);
  try {
    hub.writeEntry("tasks", TASK, { n: 1 }, "hub");
    b.pullSpace("tasks");
    await settle(8);
    const space = new Space(b, "tasks");
    hub.antiEntropyWith(b.identity.peerId);
    await settle(8);
    assert.equal(space.replicaState(), "CAUGHT_UP");
    const seen: string[] = [];
    space.onReplicaState((s) => seen.push(s));
    const hubCard = b.members.get(hub.identity.peerId)!;
    b.members.delete(hub.identity.peerId);
    vt.advance(120_000);
    b.members.set(hub.identity.peerId, hubCard);
    assert.deepEqual(seen, ["CATCHING_UP"]);
    hub.antiEntropyWith(b.identity.peerId);
    await settle(8);
    assert.deepEqual(seen, ["CATCHING_UP", "CAUGHT_UP"]);
  } finally {
    stop();
  }
});

test("a caught-up node pays nothing: later evidence moves no status", async () => {
  const { hub, members: [b], stop } = await fleet(1);
  try {
    assert.equal(b.catchingUp(), false, "no space opened: nothing catches up");
    const space = new Space(b, "tasks");
    assert.equal(b.catchingUp(), true);
    hub.writeEntry("tasks", TASK, { n: 1 }, "hub");
    b.pullSpace("tasks");
    await settle(8);
    assert.equal(space.replicaState(), "CAUGHT_UP");
    assert.equal(b.catchingUp(), false);
    const before = space.replicaStatus();
    hub.probe(b.identity.peerId, { "space:tasks": new Uint8Array(32).fill(9) });
    hub.antiEntropyWith(b.identity.peerId);
    await settle(8);
    assert.deepEqual(space.replicaStatus(), before, "sticky: evidence after the turn is ignored");
  } finally {
    stop();
  }
});

test("E2 by a root: a member whose audit answers the space's root is a holder, though no answer covers yet", async () => {
  const { hub, members: [b], vt, stop } = await fleet(1);
  try {
    for (let i = 0; i < 50; i++) {
      hub.writeEntry("tasks", TASK, { n: i }, "hub");
    }
    await settle(8);
    const space = new Space(b, "tasks");
    hub.drop = (kind, to) => kind === "PULL_RESP" && to === b.identity.peerId; // no pull and no fetch is answered
    b.pullSpace("tasks");
    await settle(8);
    b.antiEntropyRound();
    await settle(16);
    assert.ok(b.trieAudit.signals().answersReceived >= 1, "the hub answered the opening with its root");
    assert.equal(space.replicaState(), "CATCHING_UP");
    assert.deepEqual(space.replicaStatus().holders, [hub.identity.peerId]);
    vt.advance(30_000);
    assert.equal(space.replicaState(), "CATCHING_UP", "a holder in view holds the lone bound back");
  } finally {
    stop();
  }
});

test("E2 by a want: a member that asks the space's text in a hashed round is a holder", async () => {
  const { hub, members: [b], stop } = await fleet(1);
  try {
    hub.writeEntry("tasks", TASK, { n: 1 }, "hub");
    await settle(8);
    const space = new Space(b, "tasks");
    // Each reads the other's card as wire.hashes=1 alone: the hub compares by text hash and names the space in want.
    (b as unknown as { aePeers: Set<string> }).aePeers.delete(hub.identity.peerId);
    (hub as unknown as { aePeers: Set<string> }).aePeers.delete(b.identity.peerId);
    hub.drop = (kind, to) => kind === "PULL_RESP" && to === b.identity.peerId;
    b.pullSpace("tasks");
    await settle(8);
    assert.equal(b.formToward(hub.identity.peerId), "hashes");
    const wants = b.pacing.wantsReceived;
    b.antiEntropyRound();
    await settle(8);
    assert.equal(b.pacing.wantsReceived, wants + 1, "the hub answered with a want");
    assert.equal(space.replicaState(), "CATCHING_UP");
    assert.deepEqual(space.replicaStatus().holders, [hub.identity.peerId]);
  } finally {
    stop();
  }
});

test("E3 by omission: an answer that leaves out a space this peer asked by its text digest covers it, this round only", async () => {
  const { hub, members: [b], stop } = await fleet(1);
  try {
    const space = new Space(b, "tasks");
    const hubId = hub.identity.peerId;
    const asked = b as unknown as { noteCatchUpAsked(from: string, named: string[], asked: string[]): void };
    asked.noteCatchUpAsked(hubId, [], ["space:tasks"]);
    b.antiEntropyRound(); // a new round: the asked streams of the last one no longer stand
    await settle(8);
    hub.frame("PULL_RESP", wire.pullRespBody({}, null), b.identity.peerId);
    await settle(8);
    assert.equal(space.replicaState(), "CATCHING_UP", "an answer to another round's ask covers nothing");
    asked.noteCatchUpAsked(hubId, [], ["space:tasks"]);
    hub.frame("PULL_RESP", wire.pullRespBody({}, { "space:tasks": 3 }), b.identity.peerId);
    await settle(8);
    assert.equal(space.replicaState(), "CATCHING_UP", "a remainder names the space: no cover");
    asked.noteCatchUpAsked(hubId, [], ["space:tasks"]);
    hub.frame("PULL_RESP", wire.pullRespBody({}, null), b.identity.peerId);
    await settle(8);
    assert.equal(space.replicaState(), "CAUGHT_UP", "the answer left the asked space out: nothing it lacked");
    assert.match(space.replicaStatus().detail, /by pull/);
  } finally {
    stop();
  }
});

// The live mixed case (srad/replica-caught-up.md §21) found a TypeScript peer that turned COVERED holding 0 of 2,000:
// a Java seed's whole-space answer did not decode here, was dropped whole, and still counted as a cover.
test("E3: an answer whose space delta does not decode is no evidence, neither a cover nor a holder", async () => {
  const { hub, members: [b], stop } = await fleet(1);
  try {
    const space = new Space(b, "tasks");
    const dropped = b.deltasUndecodable;
    hub.frame("PULL_RESP", wire.pullRespBody({ "space:tasks": Uint8Array.of(0xff) }, null), b.identity.peerId);
    await settle(8);
    assert.equal(b.deltasUndecodable, dropped + 1, "the delta was dropped whole");
    assert.equal(space.replicaState(), "CATCHING_UP", "a dropped answer covers nothing");
    assert.deepEqual(space.replicaStatus().holders, [], "nor does it make a holder");
  } finally {
    stop();
  }
});

// ---------------------------------------------------------------- step 2: the standing hints (srad §3.5, §16)

test("the standing codec mirrors Java's StandingHints", () => {
  assert.equal(catchingValue([], []), "*", "none open counts as every space catching up");
  assert.equal(catchingValue(["a", "b"], []), null, "none catching: the hint is absent");
  assert.equal(catchingValue(["a", "b"], ["b", "a"]), "*", "every open space catching");
  assert.equal(catchingValue(["c", "a", "b"], ["c", "a"]), "a,c", "sorted, comma-separated");
  assert.equal(catchingValue(["a", "b,c"], ["b,c"]), "*", "a name with a comma cannot be listed");
  assert.equal(catchingValue(["a", "*"], ["*"]), "*");
  assert.equal(catchingValue(["a", ""], [""]), "*");
  const long = Array.from({ length: 60 }, (_, i) => `space-${String(i).padStart(3, "0")}`);
  assert.equal(catchingValue([...long, "z"], long), "*", "a list past 512 bytes names every space");
  assert.equal(catchingValue([...long, "z"], long.slice(0, 46)), long.slice(0, 46).join(","));
  assert.equal(catchingValue(["\uff61", "\u{1F600}", "x"], ["\uff61", "\u{1F600}"]), "\u{1F600},\uff61",
    "Java's order: UTF-16 code units, so a surrogate pair sorts before U+FF61");
  assert.equal(lists("notes,task,tasks2", "tasks"), false);
  assert.equal(lists("notes,tasks", "tasks"), true);
  assert.equal(lists("*", "tasks"), true);
  assert.equal(lists(null, "tasks"), false);
  assert.equal(lists("", "tasks"), false);
  assert.equal(standing(undefined, "tasks", "tasks"), "UNKNOWN", "a catching list without space.standing=1 is not read");
  assert.equal(standing("1", undefined, "tasks"), "CAUGHT_UP");
  assert.equal(standing("1", "*", "tasks"), "CATCHING");
});

/** The resource hints of `member`'s card as `peer` holds it. */
function cardOf(peer: Peer, member: Peer): Dict {
  return (peer.members.get(member.identity.peerId)?.["resourceHints"] ?? {}) as Dict;
}

test("a peer advertises its standing and the spaces still catching up, at most one change a second", async () => {
  const { hub, members: [b], vt, stop } = await fleet(1);
  try {
    assert.equal(cardOf(hub, b)["space.standing"], "1");
    assert.equal(cardOf(hub, b)["space.catching"], "*", "nothing open: every space counts as catching up");
    hub.writeEntry("tasks", TASK, { n: 1 }, "hub");
    hub.writeEntry("notes", TASK, { n: 2 }, "hub");
    await settle(8);
    const tasks = new Space(b, "tasks");
    const notes = new Space(b, "notes");
    new Space(b, "zeta");
    vt.advance(0);
    await settle(8);
    assert.equal(b.standingChanges, 0, "every open space catches up: '*' stays");
    b.pullSpace("tasks");
    await settle(8);
    assert.equal(tasks.replicaState(), "CAUGHT_UP");
    vt.advance(0);
    await settle(8);
    assert.equal(cardOf(hub, b)["space.catching"], "notes,zeta", "the turn introduced the peer again");
    vt.advance(250);
    b.pullSpace("notes");
    await settle(8);
    assert.equal(notes.replicaState(), "CAUGHT_UP");
    vt.advance(0);
    await settle(8);
    assert.equal(cardOf(hub, b)["space.catching"], "notes,zeta", "a second change within the second waits");
    assert.equal(b.loop.dueOf(STANDING_TASK), b.monotonic() + 750, "the loop runs the judgement when it may go");
    vt.advance(750);
    await settle(8);
    assert.equal(cardOf(hub, b)["space.catching"], "zeta");
    assert.equal(b.standingChanges, 2);
    vt.advance(30_000); // zeta turns ALONE, a quiet second after the last change: at once
    await settle(8);
    assert.equal(cardOf(hub, b)["space.catching"], undefined);
    assert.equal(cardOf(hub, b)["space.standing"], "1");
    assert.equal(b.standingChanges, 3);
    assert.equal(b.loop.has(STANDING_TASK), false, "nothing waits: the judgement left the loop");
    b.pullSpace("followed"); // joined with no Space: no state of its own, so it counts as catching up
    vt.advance(0);
    await settle(8);
    assert.equal(cardOf(hub, b)["space.catching"], "followed");
    assert.equal(b.standingChanges, 4);
  } finally {
    stop();
  }
});

test("with standing off a peer advertises neither hint, set directly or through the replication settings", async () => {
  const { hub, members: [b], vt, stop } = await fleet(1, (member) => member.configureReplication({ caughtUpStanding: false }));
  try {
    assert.equal(b.caughtUpStanding, false);
    assert.equal(cardOf(hub, b)["space.standing"], undefined);
    assert.equal(cardOf(hub, b)["space.catching"], undefined);
    new Space(b, "tasks");
    assert.equal(b.loop.has(STANDING_TASK), false, "off: nothing to judge on the loop");
    vt.advance(30_000);
    await settle(8);
    assert.equal(b.standingChanges, 0);
    assert.throws(() => b.configureReplication({ caughtUpStanding: "no" as unknown as boolean }), TypeError);
  } finally {
    stop();
  }
});

test("a catching holder's cover does not count until its card says caught up and it covers again", async () => {
  const { hub, members: [b], stop } = await fleet(1);
  try {
    hub.writeEntry("tasks", TASK, { n: 1 }, "hub");
    b.pullSpace("tasks"); // b holds what the hub holds: the hub's matching opening (E1) covers it
    await settle(8);
    const hubId = hub.identity.peerId;
    const hubCard = b.members.get(hubId)!;
    const withHints = (hints: Dict): Dict => ({ ...hubCard,
      resourceHints: { ...(hubCard["resourceHints"] as Dict), ...hints } });
    const space = new Space(b, "tasks");
    const catchUp = b.replicaCatchUp("tasks");
    const opened = b.monotonic();
    b.noteCatchUpEvidence(hubId, "space:tasks", null); // the hub names the space: a holder
    assert.equal(catchUp.nextDeadline(), opened + 300_000, "a holder in view: the ceiling only");
    b.members.set(hubId, withHints({ "space.standing": "1", "space.catching": "notes,tasks" }));
    assert.equal(catchUp.nextDeadline(), opened + 30_000,
      "the card was read at once: no holder free of catching up, so the fallback's bound is due");
    hub.antiEntropyWith(b.identity.peerId);
    await settle(8);
    assert.equal(space.replicaState(), "CATCHING_UP", "a catching hub's cover does not count");
    assert.deepEqual([space.replicaStatus().holders, space.replicaStatus().covers], [[hubId], []]);
    b.members.set(hubId, withHints({ "space.standing": "1" }));
    assert.equal(space.replicaState(), "CATCHING_UP", "a cover given while catching stays void");
    hub.antiEntropyWith(b.identity.peerId);
    await settle(8);
    assert.equal(space.replicaState(), "CAUGHT_UP");
    assert.equal(space.replicaStatus().reason, "COVERED");
    assert.doesNotMatch(space.replicaStatus().detail, /group restart/);
  } finally {
    stop();
  }
});

test("a member's card is read before the admission when the space opens", async () => {
  const { hub, members: [b], stop } = await fleet(1);
  try {
    const hubId = hub.identity.peerId;
    const hubCard = b.members.get(hubId)!;
    b.members.set(hubId, { ...hubCard, resourceHints: { ...(hubCard["resourceHints"] as Dict),
      "space.standing": "1", "space.catching": "*" } });
    const catchUp = b.replicaCatchUp("tasks");
    const opened = b.monotonic();
    b.noteCatchUpEvidence(hubId, "space:tasks", null);
    assert.equal(catchUp.nextDeadline(), opened + 30_000, "the hub was catching from the opening on");
  } finally {
    stop();
  }
});

test("a group restart: a holder still catching up covers by the fallback after the lone bound", async () => {
  const { hub, members: [b], vt, stop } = await fleet(1);
  try {
    hub.writeEntry("tasks", TASK, { n: 1 }, "hub");
    b.pullSpace("tasks"); // b holds what the hub holds: the hub's matching opening (E1) covers it
    await settle(8);
    const hubId = hub.identity.peerId;
    const hubCard = b.members.get(hubId)!;
    b.members.set(hubId, { ...hubCard, resourceHints: { ...(hubCard["resourceHints"] as Dict),
      "space.standing": "1", "space.catching": "*" } });
    const lines: string[] = [];
    b.onReplicationLog = (line) => lines.push(line);
    const space = new Space(b, "tasks");
    hub.antiEntropyWith(b.identity.peerId);
    await settle(8);
    assert.equal(space.replicaState(), "CATCHING_UP");
    vt.advance(29_999);
    assert.equal(space.replicaState(), "CATCHING_UP");
    vt.advance(1);
    assert.equal(space.replicaState(), "CATCHING_UP",
      "the fallback began, but the hub's cover came before it, so it does not count (§22.1)");
    assert.deepEqual(space.replicaStatus().covers, []);
    hub.antiEntropyWith(b.identity.peerId); // the next round's evidence
    await settle(8);
    assert.equal(space.replicaState(), "CAUGHT_UP");
    assert.equal(space.replicaStatus().reason, "COVERED");
    assert.match(space.replicaStatus().detail, /^covered by .* \(group restart\)$/);
    assert.ok(lines.some((line) => line.includes("the group counts as restarted")), lines.join("\n"));
  } finally {
    stop();
  }
});

test("a re-arm clears the trusted covers", () => {
  const rule = CatchUpRule.replicated({ ...CAUGHT_UP_DEFAULTS, peers: 2, ceilingMs: 0, preferKeeper: false }, 0);
  rule.admit("P", false, 0);
  rule.admit("Q", false, 0);
  rule.covered("P", "PULLED", 100);
  assert.equal(rule.covered("Q", "PULLED", 200)?.reason, "COVERED");
  rule.leave("P", 300);
  rule.leave("Q", 300);
  assert.equal(rule.admit("P", false, 200_000)?.state, "CATCHING_UP");
  rule.admit("Q", false, 200_000);
  rule.holds("P", 200_100);
  assert.equal(rule.covered("Q", "PULLED", 200_200), null, "P's cover from before the re-arm no longer counts");
  assert.deepEqual(rule.covers(), ["Q"]);
});

// ---- fallback hardening and the equal pull (srad/replica-caught-up.md §22, §23)

test("the fallback codec mirrors Java's StandingHints", () => {
  assert.equal(fallbackValue(["a", "b"], []), null, "none caught up by the fallback: the hint is absent");
  assert.equal(fallbackValue(["a", "b"], ["b", "a"]), "*", "every open space turned so");
  assert.equal(fallbackValue(["c", "a", "b"], ["c", "a"]), "a,c", "sorted, comma-separated");
  assert.equal(fallbackValue(["a", "b,c"], ["b,c"]), "*");
  assert.equal(fallbackValue(["a", "*"], ["*"]), "*");
  const long = Array.from({ length: 60 }, (_, i) => `space-${String(i).padStart(3, "0")}`);
  assert.equal(fallbackValue([...long, "z"], long), "*", "a list past 512 bytes names every space");
  assert.equal(fallbackValue(["｡", "\u{1F600}", "x"], ["｡", "\u{1F600}"]), "\u{1F600},｡", "Java's order");
  assert.equal(standing("1", "tasks", "tasks", "tasks"), "FALLBACK");
  assert.equal(standing("1", "*", "tasks", "*"), "FALLBACK");
  assert.equal(standing("1", "notes", "tasks", "tasks"), "CAUGHT_UP", "space.fallback alone is not read");
  assert.equal(standing(undefined, "tasks", "tasks", "tasks"), "UNKNOWN");
  assert.equal(standing("1", "tasks", "tasks", "notes"), "CATCHING");
  assert.equal(standingOf({ "space.standing": "1", "space.catching": "tasks", "space.fallback": "tasks" }, "tasks"),
    "FALLBACK", "a card's three hints");
  assert.deepEqual((["UNKNOWN", "CAUGHT_UP", "CATCHING", "FALLBACK"] as const).map((s) => trusted(s)),
    [true, true, false, false]);
});

test("a holder caught up only by the fallback gives no cover before the bound", async () => {
  const { hub, members: [b], stop } = await fleet(1);
  try {
    hub.writeEntry("tasks", TASK, { n: 1 }, "hub");
    b.pullSpace("tasks");
    await settle(8);
    const hubId = hub.identity.peerId;
    const hubCard = b.members.get(hubId)!;
    b.members.set(hubId, { ...hubCard, resourceHints: { ...(hubCard["resourceHints"] as Dict),
      "space.standing": "1", "space.catching": "tasks", "space.fallback": "tasks" } });
    const space = new Space(b, "tasks");
    hub.antiEntropyWith(b.identity.peerId);
    await settle(8);
    assert.equal(space.replicaState(), "CATCHING_UP", "a fallback hub's cover is not trusted");
    assert.deepEqual([space.replicaStatus().holders, space.replicaStatus().covers], [[hubId], []]);
  } finally {
    stop();
  }
});

test("a space caught up by the fallback stays listed and is named in space.fallback, within the bound, until a re-arm",
  async () => {
    const { hub, members: [b], vt, stop } = await fleet(1);
    try {
      hub.writeEntry("tasks", TASK, { n: 1 }, "hub");
      b.pullSpace("tasks");
      await settle(8);
      const hubId = hub.identity.peerId;
      const hubCard = b.members.get(hubId)!;
      b.members.set(hubId, { ...hubCard, resourceHints: { ...(hubCard["resourceHints"] as Dict),
        "space.standing": "1", "space.catching": "*" } });
      const tasks = new Space(b, "tasks");
      b.caughtUp = { ...CAUGHT_UP_DEFAULTS, aloneMs: 29_500 };
      b.replicaCatchUp("notes"); // no holder: ALONE at 29.5 s
      b.caughtUp = CAUGHT_UP_DEFAULTS;
      hub.antiEntropyWith(b.identity.peerId);
      await settle(8);
      vt.advance(29_500);
      await settle(8);
      assert.equal(cardOf(hub, b)["space.catching"], "tasks");
      assert.equal(cardOf(hub, b)["space.fallback"], undefined);
      const changes = b.standingChanges;
      vt.advance(500);
      hub.antiEntropyWith(b.identity.peerId); // a cover from the fallback's start on
      await settle(8);
      assert.equal(tasks.replicaState(), "CAUGHT_UP");
      assert.equal(b.replicaCatchUp("tasks").caughtUpByFallback, true);
      assert.equal(b.replicaCatchUp("notes").caughtUpByFallback, false);
      assert.equal(b.standingChanges, changes, "a second change within the second waits");
      assert.equal(cardOf(hub, b)["space.fallback"], undefined);
      vt.advance(500);
      await settle(8);
      assert.equal(cardOf(hub, b)["space.catching"], "tasks", "a space caught up by the fallback stays listed");
      assert.equal(cardOf(hub, b)["space.fallback"], "tasks");
      assert.equal(b.standingChanges, changes + 1);
      // the hub leaves b's view for longer than the re-arm wait, then comes back: both spaces re-arm
      const card = b.members.get(hubId)!;
      b.members.delete(hubId);
      vt.advance(120_000);
      b.members.set(hubId, card);
      assert.equal(tasks.replicaState(), "CATCHING_UP");
      assert.equal(b.replicaCatchUp("tasks").caughtUpByFallback, false, "a re-arm clears it");
      vt.advance(1_000);
      await settle(8);
      assert.equal(cardOf(hub, b)["space.catching"], "*", "both spaces catch up again");
      assert.equal(cardOf(hub, b)["space.fallback"], undefined, "a re-arm clears the fallback name");
    } finally {
      stop();
    }
  });

test("an equal budgeted text pull is answered with no delta and a remainder of 0, which covers the asker", async () => {
  const { hub, members: [b], stop } = await fleet(1);
  try {
    hub.writeEntry("tasks", TASK, { n: 1 }, "hub");
    b.pullSpace("tasks");
    await settle(8);
    assert.deepEqual(b.spaceDigest("tasks"), hub.spaceDigest("tasks"), "b holds what the hub holds");
    const space = new Space(b, "tasks");
    const hubId = hub.identity.peerId;
    const answers = (): Dict[] => hub.sent.filter((f) => f.kind === "PULL_RESP" && f.to === b.identity.peerId)
      .map((f) => cbor.loads(f.body) as Dict);
    const before = answers().length;
    b.frame("DIGEST", wire.digestBody({ "space:tasks": b.spaceDigest("tasks") }), hubId); // unbudgeted
    await settle(8);
    assert.equal(answers().length, before, "an unbudgeted equal pull draws nothing");
    b.frame("DIGEST", wire.digestRecord({ digests: { "space:other": new Uint8Array() }, budget: 1 << 20 }), hubId);
    await settle(8);
    assert.equal(answers().length, before, "a budgeted pull of a space not held there draws nothing");
    assert.equal(space.replicaState(), "CATCHING_UP");
    const pacing = { ...hub.pacing };
    const pulls = hub.pullsAnswered;
    b.frame("DIGEST", wire.digestRecord({ digests: { "space:tasks": b.spaceDigest("tasks") }, budget: 1 << 20 }), hubId);
    await settle(8);
    const sent = answers();
    assert.equal(sent.length, before + 1, "an equal budgeted pull is answered");
    const last = sent[sent.length - 1];
    assert.equal(Object.keys((last["deltas"] ?? {}) as Dict).length, 0);
    assert.deepEqual({ ...(last["remainder"] as Dict) }, { "space:tasks": 0 });
    assert.equal(hub.equalPullAnswers, 1);
    assert.equal(hub.pullsAnswered, pulls, "it carries no state, so it is not counted with the answers that do");
    assert.equal(hub.pacing.budgetedAnswers, pacing.budgetedAnswers);
    assert.equal(space.replicaState(), "CAUGHT_UP", "the asker reads it as E3");
    assert.equal(space.replicaStatus().reason, "COVERED");
    assert.match(space.replicaStatus().detail, /by pull/);
  } finally {
    stop();
  }
});
