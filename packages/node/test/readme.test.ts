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
 * The client's "How to use AI with AgentSpaces" document (docs/how-to-use-ai.md), verbatim:
 * every documentation snippet is cut from checked-in code that runs under
 * the gate (FEATURES.md section 15, item 18). The lines between each pair of
 * `// readme:` markers are the snippet the README shows, with the imports
 * elided; `until` and `seedOf` are the two helpers. Every peer runs in this
 * process over real loopback sockets on free ports, through the
 * `agentspaces-node` service host, with no network and no model key.
 *
 *     npm run build && node --test build/test/readme.test.js    (from packages/node)
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { Binder, Identity, Peer, Seed, Space, Template, VirtualTime, Watchdog, agent, capabilities, entry, orderedTake,
  parseSeed, spaceTake } from "@agentspaces/client";
import { OrderedLogHost } from "@agentspaces/ordered";
import { ServiceHost } from "../src/host.js";

const { OrderedLog, Pipes } = capabilities;
const GROUP = "zReadmeGroup";

async function until(condition: () => boolean, millis = 10_000): Promise<void> {
  const deadline = Date.now() + millis;
  while (!condition()) {
    if (Date.now() > deadline) {
      throw new Error("condition not met in time");
    }
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
}

/** The tcp seed a started host listens on. */
const seedOf = (host: ServiceHost): Seed => parseSeed(host.addresses.get("tcp")!, 7500, null);

/**
 * Everything a test body starts (a service host, a dialled peer, a bound agent), recorded as it starts, so the test's
 * `finally` closes it whether the body passed or failed. Before, `finally` closed only what the passing path listed,
 * so a failed wait left sockets and timers open and the file never exited: a failure became a hang
 * (event-loop-parity/PARITY-typescript.md open item 12). The README snippets stay verbatim.
 */
function tracking(): { closeAll(): Promise<void>; failed(error: unknown): never } {
  const opened: Array<() => unknown> = [];
  const hosts: ServiceHost[] = [];
  const peers: Peer[] = [];
  const duties: Array<{ host: ServiceHost; duty: object }> = [];
  const restore: Array<() => void> = [];
  type Methods = { [name: string]: (...args: unknown[]) => unknown };
  const wrap = (proto: object, name: string, closer: (self: never, result: never) => () => unknown): void => {
    const methods = proto as Methods;
    const original = methods[name]!;
    methods[name] = function (this: unknown, ...args: unknown[]): unknown {
      const result = original.apply(this, args);
      opened.push(closer(this as never, result as never));
      return result;
    };
    restore.push(() => { methods[name] = original; });
  };
  wrap(ServiceHost.prototype, "start", (host: ServiceHost) => { hosts.push(host); return () => host.stop(); });
  wrap(Peer.prototype, "connectAny", (peer: Peer) => { peers.push(peer); return () => peer.close(); });
  const addDuty = ServiceHost.prototype.addDuty;
  ServiceHost.prototype.addDuty = function (this: ServiceHost, duty) {
    duties.push({ host: this, duty });
    return addDuty.call(this, duty);
  };
  restore.push(() => { ServiceHost.prototype.addDuty = addDuty; });
  // A bound agent's close waits for its handlers; README 2's doomed handler never returns, so it is asked, not awaited.
  wrap(Binder.prototype, "bind", (_binder: Binder, bound: { close(): Promise<unknown> }) => () => {
    void bound.close().catch(() => undefined);
  });
  /** What every host, log and peer holds now: what a failed wait was waiting on (PARITY-typescript.md item 12). */
  const describe = (): string => {
    const short = (id: unknown): string => (typeof id === "string" ? id.slice(0, 8) : "-");
    const lines: string[] = [];
    for (const host of hosts) {
      const p = host.peer;
      lines.push(`host ${short(p.identity.peerId)}: members ${p.members.size}, linked ${p.linkedMembers().length}, `
        + `states ${p.states.size}, claims ${p.claims.size}, residency ${host.residency}, drifts ${host.drifts}`);
    }
    for (const { host, duty } of duties) {
      const d = duty as { raft?: { [k: string]: any }; claimsInstalled?: number; commandsDropped?: number };
      const r = d.raft;
      if (r !== undefined) {
        lines.push(`log on ${short(host.peer.identity.peerId)}: ${r.currentRole()} term ${r.currentTerm()}, committed `
          + `${r.committed()} of ${r.logLength()}, leader ${short(r.leader())}, submits ${r.clientSubmits} (refused `
          + `${r.clientSubmitsRefused}), lease step-downs ${r.leaseStepDowns}, claims installed ${d.claimsInstalled}, `
          + `commands dropped ${d.commandsDropped}`);
      }
    }
    for (const p of peers) {
      lines.push(`peer ${short(p.identity.peerId)}: connected ${p.connected()}, reachable `
        + `[${[...p.reachable].map(short).join(",")}], members ${p.members.size}, ads ${p.ads.size}, states `
        + `${p.states.size}, claims ${[...p.claims.values()].map((c) => `${short((c["claim"] as { holder?: string }).holder)}`
        + `@${(c["claim"] as { epoch?: number }).epoch}`).join(",")}`);
    }
    return lines.join("\n");
  };
  return {
    failed(error: unknown): never {
      if (error instanceof Error) {
        error.message += `\n${describe()}`;
      }
      throw error;
    },
    async closeAll(): Promise<void> {
      restore.forEach((r) => r());
      for (const close of opened.reverse()) {
        try {
          await close();
        } catch {
          // closing what a failed body left half-open; the failure itself is what the test reports
        }
      }
    },
  };
}

// readme: begin types
@entry("com.acme.Task#v1")
class Task { constructor(public topic = "", public priority = 0) {} }

@entry("com.acme.Finding#v1")
class Finding { constructor(public topic = "", public summary = "") {} }
// readme: end types

test("README 1: an agent on one peer takes what another peer writes, through a Node service host", async () => {
  const opened = tracking();
  try {
    // readme: begin agent
    @agent("summarizer", { description: "Summarizes tasks" })
    class Summarizer {
      @spaceTake(Task, "tasks", { lease: "30s", pollTimeout: "1s", produces: Finding })
      summarize(task: Task): Finding { return new Finding(task.topic, `summary of ${task.topic}`); }
    }

    const hub = new ServiceHost(Identity.generate(), GROUP, {         // the agentspaces-node service host
      tickMillis: 50, listeners: [{ scheme: "tcp", bind: "127.0.0.1:0" }], spaces: ["tasks"], log: null });
    await hub.start();

    const worker = new Peer(Identity.generate(), GROUP);              // peer one: the agent
    await worker.connectAny([seedOf(hub)]);
    const bound = new Binder(worker, { agentName: "summarizer" }).bind(new Summarizer());

    const writer = new Peer(Identity.generate(), GROUP);              // peer two: writes, then reads the result
    await writer.connectAny([seedOf(hub)]);
    const tasks = new Space(writer, "tasks");
    tasks.write(new Task("tuple spaces", 1), "10m");
    const finding = await tasks.read(new Template(Finding), "30s");  // the agent's return value is the next entry
    assert.equal(finding?.summary, "summary of tuple spaces");
    // readme: end agent
  } catch (error) {
    opened.failed(error);
  } finally {
    await opened.closeAll();
  }
});

test("README 2: a crashed worker's take reappears and a second worker finishes it", async () => {
  const opened = tracking();
  try {
    // readme: begin crash
    @agent("doomed")
    class Doomed {
      @spaceTake(Task, "tasks", { lease: "2s", pollTimeout: "1s" })
      hang(_task: Task): Promise<Finding> { return new Promise(() => undefined); }   // never returns
    }
    @agent("rescuer")
    class Rescuer {
      @spaceTake(Task, "tasks", { lease: "30s", pollTimeout: "1s", produces: Finding })
      finish(task: Task): Finding { return new Finding(task.topic, "finished by the rescuer"); }
    }

    const hub = new ServiceHost(Identity.generate(), GROUP, {
      tickMillis: 50, listeners: [{ scheme: "tcp", bind: "127.0.0.1:0" }], spaces: ["tasks"], log: null });
    await hub.start();
    const doomed = new Peer(Identity.generate(), GROUP);
    await doomed.connectAny([seedOf(hub)]);
    new Binder(doomed, { agentName: "doomed" }).bind(new Doomed());

    const writer = new Peer(Identity.generate(), GROUP);
    await writer.connectAny([seedOf(hub)]);
    const tasks = new Space(writer, "tasks");
    const events: string[] = [];
    tasks.watch(new Template(Task), (e) => events.push(e.kind));
    tasks.write(new Task("resilient", 1), "10m");
    await until(() => events.includes("TAKEN"));                      // the doomed worker holds the task
    doomed.close();                                                    // and dies mid-take
    await until(() => events.includes("REAPPEARED"));                 // its 2 s lease lapsed: the task is back

    const rescuer = new Peer(Identity.generate(), GROUP);
    await rescuer.connectAny([seedOf(hub)]);
    rescuer.pullSpace("tasks");
    const bound = new Binder(rescuer, { agentName: "rescuer" }).bind(new Rescuer());
    const finding = await tasks.read(new Template(Finding), "30s");
    assert.equal(finding?.summary, "finished by the rescuer");
    // readme: end crash
  } catch (error) {
    opened.failed(error);
  } finally {
    await opened.closeAll();
  }
});

test("README 3: two clerks confirm every order exactly once through an ordered log of two Node voters", async () => {
  const opened = tracking();
  try {
    // readme: begin ordered
    @agent("clerk")
    class Clerk {
      readonly confirmed: string[] = [];
      constructor(readonly name: string) {}

      @orderedTake(Task, "orders", { lease: "30s", pollTimeout: "1s", resultSpace: "receipts", produces: Finding })
      confirm(order: Task): Finding {
        this.confirmed.push(order.topic);
        return new Finding(order.topic, `confirmed by ${this.name}`);
      }
    }

    const identities = [Identity.generate(), Identity.generate()];  // two Node voters: a log needs a majority
    const members = identities.map((i) => i.peerId);
    const voters: ServiceHost[] = [];
    for (const [i, identity] of identities.entries()) {
      // a voter ticks at 250 ms, the Raft heartbeat
      const host = new ServiceHost(identity, GROUP, { tickMillis: 250, spaces: ["orders", "receipts"], log: null,
        listeners: [{ scheme: "tcp", bind: "127.0.0.1:0" }], seeds: i === 0 ? [] : [seedOf(voters[0])] });
      const log = new OrderedLogHost(host.peer, "orders", members, { residency: "service" });
      await log.ready();
      host.addDuty(log);                                               // the voter ticks with its host
      await host.start();
      voters.push(host);
    }

    const clerks = [new Clerk("one"), new Clerk("two")];
    const peers: Peer[] = [];
    const bounds = [];
    for (const clerk of clerks) {                                      // two workers racing for the same orders
      const peer = new Peer(Identity.generate(), GROUP);
      await peer.connectAny([seedOf(voters[0])]);
      bounds.push(new Binder(peer, { ordered: new OrderedLog(new Pipes(peer)), agentName: "clerk" }).bind(clerk));
      peers.push(peer);
    }
    const writer = new Peer(Identity.generate(), GROUP);
    await writer.connectAny([seedOf(voters[0])]);
    const orders = new Space(writer, "orders");
    for (const id of ["o-1", "o-2", "o-3"]) {
      orders.write(new Task(id, 1), "10m");
    }
    const receipts = new Space(writer, "receipts");
    await until(() => receipts.readAll(new Template(Finding), 10).length === 3, 30_000);
    const confirmed = [...clerks[0].confirmed, ...clerks[1].confirmed].sort();
    assert.deepEqual(confirmed, ["o-1", "o-2", "o-3"]);               // each order once, fleet-wide
    // readme: end ordered
  } catch (error) {
    opened.failed(error);
  } finally {
    await opened.closeAll();
  }
});

/** The `tickMillis` values of a snippet between `// readme: begin <name>` and `// readme: end <name>` in `text`. */
function snippetTicks(text: string, name: string): number[] {
  const begin = text.indexOf(`// readme: begin ${name}`);
  const end = text.indexOf(`// readme: end ${name}`, begin);
  const snippet = begin >= 0 && end > begin ? text.slice(begin, end) : text;
  return [...snippet.matchAll(/tickMillis: (\d+)/g)].map((m) => Number(m[1]));
}

test("README 3's voters keep their duty through the scheduling stalls of a loaded machine (JS-R-06)", async () => {
  // Proves the cause of README 3's flake is gone: its two voters are a two-of-two Raft log, so a voter that drops to
  // visitor duties (JS-R-06: three ticks running more than twice the period apart) stops the log for the 60 s
  // recovery, past the test's 30 s wait. At the 50 ms cadence the README used, the stalls recorded on a loaded run
  // (ticks 61, 85, 199, 202 and 113 ms late; gaps of 111 to 252 ms) dropped both voters. At the reference 250 ms
  // cadence (SPEC §8's heartbeat) the same stalls are inside twice the period; since JS-R-06 took its one-second floor
  // (2026-12-16) they no longer count at either cadence, and this test guards both. The cadence is read from the README 3
  // snippet in this file and in docs/how-to-use-ai.md, so the test follows what the README tells a reader to run.
  // Virtual time: no socket, no sleep.
  const source = readFileSync(new URL("../../test/readme.test.ts", import.meta.url), "utf8");
  const doc = readFileSync(new URL("../../../../docs/how-to-use-ai.md", import.meta.url), "utf8");
  const ticks = snippetTicks(source, "ordered");
  assert.equal(ticks.length, 1, "the host's cadence (the log runs on time: SPEC §8, 2026-12-18)");
  const docOrdered = doc.slice(doc.indexOf("// two Node voters: a log needs a majority"));
  assert.deepEqual(snippetTicks(docOrdered.slice(0, docOrdered.indexOf("const clerks")), "ordered"), ticks,
    "the document shows the cadence the test runs");
  const tickMillis = ticks[0]!;
  const time = new VirtualTime();
  const host = new ServiceHost(Identity.generate(), GROUP, { tickMillis, log: null, clock: time.wall });
  host.peer.timers = time;
  host.peer.watchdog = new Watchdog(time);
  const peer = host.peer as unknown as { antiEntropyRound(): string | null; introduce(): void };
  peer.antiEntropyRound = () => null;
  peer.introduce = () => undefined;
  const suspended: number[] = [];
  host.addDuty({ tick: () => undefined, suspend: () => suspended.push(time.now()), resume: () => undefined });
  await host.start();
  await time.advanceAsync(2_000, 10); // on time: no drift
  for (const late of [61, 85, 199, 202, 113]) {
    await time.advanceAsync(tickMillis - 1, 10); // to just before the next tick
    time.freeze(late + 1); // the runtime stalls: the tick runs `late` ms past its deadline
    await time.advanceAsync(0, 10);
  }
  await time.advanceAsync(2_000, 10);
  assert.equal(host.residency, "service", `drifts ${host.drifts} at a ${tickMillis} ms cadence`);
  assert.deepEqual(suspended, [], "the voter kept its duty");
  await host.stop();
});
