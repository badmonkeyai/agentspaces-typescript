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
 * The Raft timing in time (SPEC v0.1.37 §8 and §9.5; owner decision of 2026-12-18): on a started peer, a log driven by a
 * service host included, the election timeout is 1.25 to 2.25 s and the heartbeat 250 ms whatever the driver's tick, and
 * the lease guard judges on the same time base. Every test runs on virtual time: the logs read its monotonic clock, the
 * driver's 50 ms ticks are calls at virtual instants, and nothing sleeps.
 */

import assert from "node:assert/strict";
import test from "node:test";

import { Identity, Peer, VirtualTime, Watchdog, flushMicrotasks } from "@agentspaces/client";
import type { Residency } from "@agentspaces/client";
import { OrderedLogHost } from "../src/host.js";
import { MemoryLogStore, RaftLog, RaftPipes } from "../src/index.js";

const TICK = 50; // the README 3 shape: a service host's duty tick far shorter than the Raft heartbeat
const SERVICE: Residency = "service";

/** A bus that hands each frame on at once (as a microtask), with members that can be cut off. */
class Bus {
  readonly handlers = new Map<string, (from: string, payload: Uint8Array) => void>();
  readonly down = new Set<string>();

  pipes(peerId: string): RaftPipes {
    return {
      peerId,
      send: (to, payload) => {
        if (!this.down.has(peerId) && !this.down.has(to)) {
          queueMicrotask(() => this.handlers.get(to)?.(peerId, payload));
        }
      },
      onFrame: (handler) => { this.handlers.set(peerId, handler); },
    };
  }
}

/** Logs on time (no hand period) reading the virtual clocks, with a seeded draw. */
async function logs(time: VirtualTime, ids: string[], seed = 11): Promise<{ bus: Bus; logs: Map<string, RaftLog> }> {
  const bus = new Bus();
  let next = seed;
  const random = () => { next = (next * 1103515245 + 12345) % 2147483648; return next / 2147483648; };
  const out = new Map<string, RaftLog>();
  for (const id of ids) {
    const log = new RaftLog(bus.pipes(id), ids, () => undefined, { store: new MemoryLogStore(), random,
      clock: time.wall, monotonic: () => time.now() });
    await log.ready();
    out.set(id, log);
  }
  return { bus, logs: out };
}

/** Advances `millis` of virtual time in driver ticks of TICK ms, ticking the logs not in `stalled`. */
async function drive(time: VirtualTime, all: Map<string, RaftLog>, millis: number, stalled = new Set<string>()): Promise<void> {
  for (let t = 0; t < millis; t += TICK) {
    time.advance(TICK);
    for (const [id, log] of all) {
      if (!stalled.has(id)) {
        await log.tick();
      }
    }
    await flushMicrotasks();
  }
}

test("at a 50 ms tick a follower calls no election before 1250 ms without heartbeats, and calls one by 2250 ms", async () => {
  // Proves the election timeout is time, not ticks: driven every 50 ms, a tick-counted timeout of five to nine ticks
  // ran out after 250 to 450 ms. On time, a follower that hears nothing waits at least five 250 ms heartbeats and at
  // most nine.
  for (const seed of [1, 7, 11, 23, 42]) {
    const time = new VirtualTime();
    const { bus, logs: all } = await logs(time, ["zA", "zB", "zC"], seed);
    bus.down.add("zB").add("zC"); // no heartbeat reaches zA, and no vote answers it
    const a = all.get("zA")!;
    const solo = new Map([["zA", a]]);
    await drive(time, solo, 1200);
    assert.equal(a.currentTerm(), 0, `seed ${seed}: no election in the first 1200 ms`);
    assert.equal(a.currentRole(), "FOLLOWER");
    await drive(time, solo, 1100); // 2300 ms in all
    assert.equal(a.currentTerm(), 1, `seed ${seed}: one election by 2250 ms`);
    assert.equal(a.currentRole(), "CANDIDATE");
  }
});

test("a leader's lease guard stands down on the same time base: after five heartbeats of silence, not before", async () => {
  // Proves the guard reads time, not the driver's period: a leader whose runtime stalls longer than the minimum
  // election timeout (1250 ms) stands down before it acts; one that stalls 1200 ms keeps its role.
  const time = new VirtualTime();
  const { logs: all } = await logs(time, ["zA", "zB", "zC"]);
  await drive(time, all, 3_000);
  const leader = [...all.values()].find((l) => l.isLeader());
  assert.ok(leader !== undefined, "a leader within three seconds");
  time.advance(1_200); // the leader's runtime stalls: no tick, no heartbeat
  assert.equal(await leader.submit(new TextEncoder().encode("on time")), true, "1200 ms of silence: still leading");
  assert.equal(leader.leaseStepDowns, 0);
  await drive(time, all, 500);
  time.advance(1_300);
  assert.equal(await leader.submit(new TextEncoder().encode("late")), false, "1300 ms of silence: it stood down");
  assert.equal(leader.isLeader(), false);
  assert.equal(leader.leaseStepDowns, 1);
});

test("stalls under a second keep one leader of a two-voter log, with no re-election (the README 3 shape)", async () => {
  // Proves a voter that keeps its role through sub-second stalls (JS-R-06's one-second floor) is not elected around:
  // the leader's runtime stalls 900 ms at a time while the follower keeps ticking every 50 ms. A tick-counted timeout
  // (250 to 450 ms at this tick) had the follower stand for election in every stall.
  const time = new VirtualTime();
  const { logs: all } = await logs(time, ["zA", "zB"]);
  await drive(time, all, 3_000);
  const leaderId = [...all].find(([, l]) => l.isLeader())?.[0];
  assert.ok(leaderId !== undefined, "a leader within three seconds");
  const term = all.get(leaderId)!.currentTerm();
  for (let i = 0; i < 5; i++) {
    await drive(time, all, 900, new Set([leaderId])); // the leader stalls; the follower keeps its 50 ms tick
    await drive(time, all, 300); // the leader runs again: its heartbeat goes out
  }
  for (const log of all.values()) {
    assert.equal(log.currentTerm(), term, "no new term");
  }
  assert.ok(all.get(leaderId)!.isLeader(), "the same leader");
  assert.equal(all.get(leaderId)!.leaseStepDowns, 0);
});

test("a log on time runs itself on the peer's loop: no driver tick, yet it elects and heartbeats every 250 ms", async () => {
  // Proves the heartbeat is "on a deadline of its own" (SPEC §8): an OrderedLogHost with no hand period arms a task on
  // its peer's loop at the log's next deadline, so a one-member log elects itself within its timeout and then sends
  // its heartbeat on time, with nobody calling tick().
  const time = new VirtualTime();
  const peer = new Peer(Identity.generate(), "zRaftOnTime", time.wall);
  peer.timers = time;
  peer.watchdog = new Watchdog(time);
  const host = new OrderedLogHost(peer, "jobs", [peer.identity.peerId], { residency: SERVICE });
  try {
    await host.ready();
    await time.advanceAsync(1_200, 50);
    assert.equal(host.raft.isLeader(), false, "not before five heartbeat periods");
    await time.advanceAsync(1_100, 50);
    assert.ok(host.raft.isLeader(), "elected by 2250 ms with no driver");
    const next = host.raft.nextDue()!;
    assert.ok(next - time.now() <= 250, `the next heartbeat is due within 250 ms (${next - time.now()} ms)`);
    assert.equal(peer.loop.dueOf(host.task), next, "the loop holds the log's deadline");
  } finally {
    host.close();
    peer.close();
  }
});
