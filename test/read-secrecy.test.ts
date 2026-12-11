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
 * Read secrecy for `closed` spaces in the TypeScript peer (SPEC §7.5a *Read secrecy*, §5.3 *Gated streams*;
 * srad/authorization.md D29, D29a to D29j, AZ-E-04, T15), the scenarios of Java's `ReadSecrecyTest` on the in-memory
 * network: `f` founds the group and is the hub every member dials, `r` holds `reporter` (`read ledger`), `n` is a plain
 * member, and `w` holds `orders` (`write ledger/Order#v1 own`, no read), a drop box. `ledger` and `vault` are closed,
 * `jobs` guarded and `lobby` open. Rounds are opened by hand, one call per member, as Java's test ticks its nodes; frames
 * land a microtask later, so nothing sleeps.
 */

import assert from "node:assert/strict";
import test from "node:test";

import { Identity, spaceIdLocal } from "../src/identity.js";
import { Peer, SpaceAdmissionError } from "../src/peer.js";
import { Space, Template } from "../src/space.js";
import type { FrameChannel } from "../src/transport.js";
import { MemoryNetwork, settle } from "../src/transport/mem.js";
import * as w from "../src/warrants.js";
import * as wire from "../src/wire.js";
import "../src/node/index.js";

const GROUP = "zTsReadSecrecy";
const TASK = "com.acme.TaskEntry#v1";
const ORDER = "com.acme.Order#v1";
const SPACES = ["ledger", "jobs", "lobby"];
const HOUR = 3_600_000;

/** A peer that can drop the rumors it sends, and taps every frame that reaches it. */
class Node extends Peer {
  dropRumors = false;
  readonly heard: Uint8Array[] = [];

  protected override send(kind: string, body: Uint8Array, to: string | null = null, scope: "all" | "dial" = "all"): void {
    if (this.dropRumors && kind === "RUMOR") {
      return;
    }
    super.send(kind, body, to, scope);
  }

  get id(): string {
    return this.identity.peerId;
  }

  /** How many frames that reached this peer carry the bytes of `needle`. */
  framesNaming(needle: string, from = 0): number {
    const bytes = new TextEncoder().encode(needle);
    return this.heard.slice(from).filter((frame) => contains(frame, bytes)).length;
  }
}

function contains(haystack: Uint8Array, needle: Uint8Array): boolean {
  outer:
  for (let i = 0; i + needle.length <= haystack.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) {
        continue outer;
      }
    }
    return true;
  }
  return false;
}

/** The entries a replica holds in a space, whether or not its agents may read them (D29h judges reads per agent). */
function count(node: Peer, space: string): number {
  const spaceId = spaceIdLocal(`${GROUP}/${space}`);
  let n = 0;
  for (const dto of node.states.values()) {
    if ((dto["record"] as wire.Dict | undefined)?.["spaceId"] === spaceId) {
      n += 1;
    }
  }
  return n;
}

/** Settles until `done` holds or the generous ceiling passes. */
async function until(done: () => boolean, what: string, ceilingMillis = 10_000): Promise<void> {
  const start = Date.now();
  while (!done()) {
    if (Date.now() - start > ceilingMillis) {
      throw new Error(`${what}: not within ${ceilingMillis} ms`);
    }
    await settle();
  }
}

type Fleet = { f: Node; r: Node; n: Node; w: Node; all: Node[]; stop: () => void };

/** One anti-entropy round each way between the hub and every member, as Java's test ticks every node. */
async function tick(fleet: Fleet, rounds = 1): Promise<void> {
  for (let i = 0; i < rounds; i++) {
    for (const member of [fleet.r, fleet.n, fleet.w]) {
      fleet.f.antiEntropyWith(member.id);
      member.antiEntropyWith(fleet.f.id);
    }
    await settle(8);
  }
}

/** The book: the standard roles and spaces of Java's WarrantsFixtures, `vault` closed, `vault-writer` and `taker`. */
function writeBook(f: Node): w.RoleBook {
  return f.warrants!.writeBook({
    defaultPosture: "guarded",
    roles: {
      reporter: { say: "Reads the private ledger", grants: ["read ledger"] },
      orders: { say: "Writes orders into the ledger", grants: ["write ledger/Order#v1 own"] },
      "vault-writer": { say: "Drops into the vault", grants: ["write vault own"] },
      taker: { say: "Takes from the ledger", grants: ["take ledger any"] },
    },
    spaces: { jobs: { posture: "guarded" }, ledger: { posture: "closed" }, lobby: { posture: "open" },
      vault: { posture: "closed" } },
  });
}

/** The founder, a reader, a plain member and a drop box, with the book and the grants everywhere. */
async function fleet(): Promise<Fleet> {
  const net = new MemoryNetwork();
  const f = new Node(Identity.generate(), GROUP);
  f.enableWarrants({ founder: f.id });
  f.endpoints.push({ transport: "mem", address: "f:1", priority: 0 });
  const closeListener = await net.listen("f:1", (channel) => f.acceptChannel(tapped(f, channel)));
  for (const space of [w.SPACE, ...SPACES]) {
    f.pullSpace(space);
  }
  const members: Node[] = [];
  for (let i = 0; i < 3; i++) {
    const member = new Node(Identity.generate(), GROUP);
    member.enableWarrants({ founder: f.id });
    const dialer = net.dialer();
    member.registerDialer({ scheme: "mem", dial: async (seed, context) => tapped(member, await dialer.dial(seed, context)) });
    for (const space of [w.SPACE, ...SPACES]) {
      member.pullSpace(space); // before the book every space is closed (D27): the attach proceeds, served nothing
    }
    await member.connectAny([{ host: "f", port: 1, scheme: "mem" }]);
    members.push(member);
  }
  await settle(8);
  f.introduce();
  await settle(8);
  const [r, n, d] = members as [Node, Node, Node];
  writeBook(f);
  f.warrants!.grant(w.peerSubject(r.id), ["reporter"]);
  f.warrants!.grant(w.peerSubject(d.id), ["orders"]);
  const all = [f, r, n, d];
  await until(() => all.every((x) => x.warrants!.book() !== null
    && x.warrants!.index.grant(w.peerSubject(r.id), Date.now()) !== null
    && x.warrants!.index.grant(w.peerSubject(d.id), Date.now()) !== null), "the book and both grants reach every member");
  await tick({ f, r, n, w: d, all, stop: () => undefined }, 2);
  return { f, r, n, w: d, all, stop: () => { closeListener(); all.forEach((x) => x.close()); } };
}

/** A channel whose inbound frames the peer also records, as Java's SimNetwork taps a link. */
function tapped(node: Node, channel: FrameChannel): FrameChannel {
  const onFrame = channel.onFrame.bind(channel);
  channel.onFrame = (receiver) => onFrame((frame) => {
    node.heard.push(frame);
    receiver(frame);
  });
  return channel;
}

test("a reader gets a closed space and a non-reader gets nothing of it by any path (D29, AZ-E-04)", async () => {
  const fl = await fleet();
  const { f, r, n } = fl;
  try {
    const intoN = n.heard.length;
    const intoR = r.heard.length;
    for (let i = 0; i < 5; i++) {
      f.writeEntry("ledger", TASK, { topic: `secret-${i}`, n: i }, "app", HOUR);
    }
    f.writeEntry("jobs", TASK, { topic: "job", n: 1 }, "app", HOUR);
    f.writeEntry("lobby", TASK, { topic: "hello", n: 1 }, "app", HOUR);
    await until(() => count(r, "ledger") === 5, "the reader gets every entry");
    await until(() => count(n, "jobs") === 1 && count(n, "lobby") === 1, "guarded and open spaces reach the plain member");
    await tick(fl, 10); // ten rounds of anti-entropy each way
    assert.equal(count(n, "ledger"), 0, "PREVENTED: the plain member holds none of the closed space");
    assert.ok(r.framesNaming("space:ledger", intoR) > 0, "the tap sees the stream on the reader's link");
    assert.equal(n.framesNaming("space:ledger", intoN), 0, "no frame into the plain member names the closed stream");
    assert.equal(n.framesNaming("secret-", intoN), 0, "nor carries a closed entry");
    assert.equal(f.servingTo("space:ledger", n.id), "NONE");
    assert.equal(n.servingTo("space:ledger", f.id), "NONE", "left out both ways");
    assert.equal(f.servingTo("space:ledger", r.id), "FULL");
    assert.equal(f.servingTo("space:jobs", n.id), "FULL", "a guarded space is served to everyone");
    assert.ok(f.pushesSkipped > 0, "the holder left the member out of every push");
    assert.equal(Object.values(f.withheld()).reduce((a, b) => a + b, 0), 0,
      "an honest member never asks for what it may not read");
    assert.deepEqual(Object.keys(f.withheld()), [...w.WITHHELD_KINDS], "every kind is counted, named as in Java");
  } finally {
    fl.stop();
  }
});

test("a reader that loses read stops receiving at once and keeps what it held (T15)", async () => {
  const fl = await fleet();
  const { f, r } = fl;
  try {
    for (let i = 0; i < 3; i++) {
      f.writeEntry("ledger", TASK, { topic: `before-${i}`, n: i }, "app", HOUR);
    }
    await until(() => count(r, "ledger") === 3, "the reader holds three");
    f.warrants!.revoke(w.peerSubject(r.id));
    await until(() => !f.warrants!.index.peerReads(r.id, "ledger", Date.now())
      && !r.warrants!.index.peerReads(r.id, "ledger", Date.now()), "the revocation counts at both");
    for (let i = 0; i < 3; i++) {
      f.writeEntry("ledger", TASK, { topic: `after-${i}`, n: i }, "app", HOUR);
    }
    await tick(fl, 10);
    assert.equal(count(r, "ledger"), 3, "T15: what it read stays; nothing written after the revocation arrives");
    assert.throws(() => new Space(r, "ledger", null, "app").readAll(new Template(TASK)), (e: unknown) =>
      e instanceof SpaceAdmissionError && /is not admitted to read on space 'ledger'/.test(e.message),
    "D29h: its agent, without read now, reads none of it");
    assert.equal(f.servingTo("space:ledger", r.id), "NONE");
  } finally {
    fl.stop();
  }
});

test("a grant that arrives starts the flow within one round, by the targeted round of each side", async () => {
  const fl = await fleet();
  const { f, n } = fl;
  try {
    for (let i = 0; i < 4; i++) {
      f.writeEntry("ledger", TASK, { topic: `held-${i}`, n: i }, "app", HOUR);
    }
    await tick(fl, 3);
    assert.equal(count(n, "ledger"), 0);
    f.warrants!.grant(w.peerSubject(n.id), ["reporter"]);
    await until(() => n.warrants!.index.peerReads(n.id, "ledger", Date.now())
      && f.warrants!.index.peerReads(n.id, "ledger", Date.now()), "both count the grant");
    // No round is opened by hand from here: the targeted round each replica runs with a member newly served carries it.
    await until(() => count(n, "ledger") === 4, "the grant starts the flow within one round");
    assert.equal(f.servingTo("space:ledger", n.id), "FULL");
  } finally {
    fl.stop();
  }
});

test("a drop box's entries land at the readers and it gets nothing back but acknowledgements (D29b)", async () => {
  const fl = await fleet();
  const { f, r } = fl;
  const d = fl.w;
  try {
    f.writeEntry("ledger", TASK, { topic: "secret", n: 1 }, "app", HOUR);
    await until(() => count(r, "ledger") === 1, "the reader holds the secret");
    const intoD = d.heard.length;
    assert.equal(d.dropBox("ledger"), true);
    assert.equal(f.servingTo("space:ledger", d.id), "COLLECT");
    assert.equal(d.servingTo("space:ledger", f.id), "DELIVER");
    assert.equal(f.dropBox("ledger"), false);

    // The first order rides the push; the second's push is lost, so only the readers' pulls bring it.
    d.writeEntry("ledger", ORDER, { id: "o-1" }, "app", HOUR);
    d.dropRumors = true;
    const lost = d.writeEntry("ledger", ORDER, { id: "o-2" }, "app", HOUR);
    d.dropRumors = false;
    await settle(8);
    assert.equal(f.states.has(lost), false, "the second order's push was lost");
    const readers = [f, r];
    const orders = (x: Node): number => new Space(x, "ledger", null, "app").readAll(new Template(ORDER), 10).length;
    for (let i = 0; i < 10 && !readers.every((x) => orders(x) === 2); i++) {
      await tick(fl);
    }
    assert.ok(readers.every((x) => orders(x) === 2), "both orders land at both readers");
    assert.ok(d.dropBoxAnswers > 0, "the lost order came by a reader's pull");
    await tick(fl, 5);
    assert.equal(count(d, "ledger"), 2, "PREVENTED: the drop box holds its own two orders and no reader's entry");
    assert.equal(d.framesNaming("secret", intoD), 0, "no frame into the drop box carries another's entry");
    assert.equal(new TextDecoder().decode(d.spaceDigest("ledger")), "", "acknowledged: the drop box offers nothing");

    // Acknowledged, the drop box offers nothing more: quiet rounds move no delta either way.
    const answers = d.dropBoxAnswers;
    await tick(fl, 10);
    assert.equal(d.dropBoxAnswers, answers, "nobody re-offers the stream every round");
  } finally {
    fl.stop();
  }
});

test("a drop box learns only that its entry arrived, not what became of it (D29i)", async () => {
  const fl = await fleet();
  const { f } = fl;
  const d = fl.w;
  try {
    const order = d.writeEntry("ledger", ORDER, { id: "o-1" }, "app", HOUR);
    await until(() => f.states.has(order), "the reader holds the order");
    await tick(fl, 4); // acknowledged
    const before = new TextDecoder().decode(f.acknowledgementsFor("ledger", d.id));
    assert.match(before, new RegExp(`^e:${order}=`));
    const answers = d.dropBoxAnswers;
    const taken = await f.takeEntry("ledger", ORDER, "app", 60_000, 0, 5_000, null, order);
    assert.equal(taken, order);
    f.completeEntry("ledger", order);
    await tick(fl, 6);
    assert.equal(new Space(f, "ledger", null, "app").readAll(new Template(ORDER), 10).length, 0, "the reader completed it");
    assert.equal(new TextDecoder().decode(f.acknowledgementsFor("ledger", d.id)), before,
      "D29i: the acknowledgement names the state the writer wrote, before and after the take");
    assert.equal(d.dropBoxAnswers, answers, "the writer sends nothing again: quiet");
    assert.equal(count(d, "ledger"), 1, "the writer's own copy is untouched");
    assert.equal(Boolean(d.states.get(order)!["completed"]), false, "and never learns of the completion");
    assert.deepEqual(new Space(d, "ledger", null, "app").readAll(new Template(ORDER), 10), [{ id: "o-1" }],
      "D44: the writer reads its own entry as it wrote it, though the reader took and completed it");
  } finally {
    fl.stop();
  }
});

test("a write-only agent reads back exactly its own entries (D44)", async () => {
  const fl = await fleet();
  const { f, n } = fl;
  const subscriptions: { close(): void }[] = [];
  try {
    f.warrants!.grant(w.agentSubject(n.identity.agent("analyst")), ["reporter"]);
    f.warrants!.grant(w.agentSubject(n.identity.agent("clerk")), ["orders"]);
    await until(() => n.warrants!.index.peerReads(n.id, "ledger", Date.now())
      && f.warrants!.index.peerReads(n.id, "ledger", Date.now())
      && n.warrants!.index.grant(w.agentSubject(n.identity.agent("clerk")), Date.now()) !== null,
    "both grants count at the member");
    const reader = new Space(n, "ledger", null, "analyst");
    const writer = new Space(n, "ledger", null, "clerk");
    assert.throws(() => writer.readAll(new Template(ORDER), 10), SpaceAdmissionError,
      "D29h: no read and nothing of its own: refused");
    const heard: unknown[] = [];
    subscriptions.push(writer.notify(new Template(ORDER), (event) => heard.push(event)));
    f.writeEntry("ledger", ORDER, { id: "the-founders" }, "app", HOUR);
    const mine = n.writeEntry("ledger", ORDER, { id: "the-clerks" }, "clerk", HOUR);
    await until(() => count(n, "ledger") === 2 && count(f, "ledger") === 2, "both orders reach both peers");
    assert.equal(reader.readAll(new Template(ORDER), 10).length, 2, "the reader reads both");
    assert.deepEqual(writer.readAll(new Template(ORDER), 10), [{ id: "the-clerks" }],
      "D44: the writer reads exactly its own entry");
    assert.equal(heard.length, 1, "it hears its own entry only");
    const taken = await f.takeEntry("ledger", ORDER, "app", 60_000, 0, 5_000, null, mine);
    assert.equal(taken, mine);
    await until(() => reader.entries(new Template(ORDER), 10, false).length === 1, "the take reaches the peer");
    assert.deepEqual(writer.entries(new Template(ORDER), 10).map((e) => [e.value, e.taken]),
      [[{ id: "the-clerks" }, true]],
      "D44: the writer sees its entry as its replica holds it, taken here, and nothing of another's");
  } finally {
    subscriptions.forEach((s) => s.close());
    fl.stop();
  }
});

test("a peer without read or write cannot attach a closed space, and a writer attaches a drop box (AZ-E-04)", async () => {
  const fl = await fleet();
  const { f, n } = fl;
  try {
    assert.throws(() => n.pullSpace("vault"), (e: unknown) => e instanceof SpaceAdmissionError
      && /cannot attach the closed space 'vault'/.test(e.message) && /AZ-E-04/.test(e.message));
    assert.throws(() => new Space(n, "vault"), SpaceAdmissionError);
    assert.ok(n.warrants!.index.refusals.count("vault", "read", "no-read") > 0, "the refusal is counted no-read");
    f.warrants!.grant(w.peerSubject(n.id), ["vault-writer"]);
    await until(() => n.warrants!.index.peerWrites(n.id, "vault", Date.now()), "the writer's grant counts");
    n.pullSpace("vault");
    assert.equal(n.dropBox("vault"), true, "a writer without read attaches a drop box");
    // guarded and open spaces attach for everyone, as before
    assert.equal(n.warrants!.refusesAttach(n.id, "jobs"), null);
    assert.equal(n.warrants!.refusesAttach(n.id, "lobby"), null);
  } finally {
    fl.stop();
  }
});

test("a block a closed space references is served only to its readers (D29d)", async () => {
  const fl = await fleet();
  const { f, r, n } = fl;
  try {
    const big = "x".repeat(wire.INLINE_PAYLOAD_LIMIT + 1024);
    const id = f.writeEntry("ledger", TASK, { topic: big, n: 1 }, "app", HOUR);
    const cid = String((f.states.get(id)!["record"] as wire.Dict)["payloadRef"]);
    assert.ok(cid.length > 0, "the payload went to a block");
    await until(() => count(r, "ledger") === 1, "the reader holds the entry");
    await until(() => new Space(r, "ledger", null, "app").readAll(new Template(TASK), 10).length === 1,
      "and fetches its block");
    assert.ok(r.blocks.has(cid));
    n.wantBlock(cid);
    await settle(8);
    assert.equal(n.blocks.has(cid), false, "PREVENTED");
    assert.ok(f.withheld()["payload"]! > 0, "the want is withheld and counted");
    assert.equal(f.servesPayload(r.id, cid), true);
  } finally {
    fl.stop();
  }
});

test("a take-only peer is served and takes, while a write-only peer stays a drop box (D29g)", async () => {
  const fl = await fleet();
  const { f, n } = fl;
  const d = fl.w;
  try {
    f.warrants!.grant(w.peerSubject(n.id), ["taker"]);
    await until(() => f.warrants!.index.peerReads(n.id, "ledger", Date.now())
      && n.warrants!.index.peerReads(n.id, "ledger", Date.now()), "take implies serving at both");
    for (let i = 0; i < 3; i++) {
      f.writeEntry("ledger", TASK, { topic: `job-${i}`, n: i }, "app", HOUR);
    }
    await until(() => count(n, "ledger") === 3, "D29g: take implies serving");
    assert.equal(f.servingTo("space:ledger", n.id), "FULL");
    assert.equal(new Space(n, "ledger", null, "worker").readAll(new Template(TASK), 10).length, 3,
      "D29g per agent: the taker sees what it may take");
    assert.ok(await n.takeEntry("ledger", TASK, "worker", 60_000, 0, 5_000) !== null, "and takes it");
    assert.equal(d.dropBox("ledger"), true, "a write-only peer is still a drop box");
    assert.equal(f.servingTo("space:ledger", d.id), "COLLECT");
  } finally {
    fl.stop();
  }
});

test("on one peer an agent with read reads, and one without is refused and hears nothing (D29h)", async () => {
  const fl = await fleet();
  const { f, n } = fl;
  const subscriptions: { close(): void }[] = [];
  try {
    f.warrants!.grant(w.agentSubject(n.identity.agent("analyst")), ["reporter"]);
    await until(() => n.warrants!.index.peerReads(n.id, "ledger", Date.now())
      && f.warrants!.index.peerReads(n.id, "ledger", Date.now()), "D29a: an agent's read makes its peer a reader");
    const a = new Space(n, "ledger", null, "analyst");
    const b = new Space(n, "ledger", null, "helper");
    const heardByA: unknown[] = [];
    const heardByB: unknown[] = [];
    subscriptions.push(a.notify(new Template(TASK), (event) => heardByA.push(event)));
    subscriptions.push(b.notify(new Template(TASK), (event) => heardByB.push(event)));
    f.writeEntry("ledger", TASK, { topic: "for-the-analyst", n: 1 }, "app", HOUR);
    await until(() => count(n, "ledger") === 1, "the peer holds the entry");
    assert.deepEqual(a.readAll(new Template(TASK), 10).map((v) => (v as { topic: string }).topic), ["for-the-analyst"]);
    const refusedBefore = n.warrants!.index.refusals.count("ledger", "read", "no-grant");
    assert.throws(() => b.readAll(new Template(TASK), 10), (e: unknown) => e instanceof SpaceAdmissionError
      && /is not admitted to read on space 'ledger'/.test(e.message) && /read ledger any needs/.test(e.message));
    await assert.rejects(b.read(new Template(TASK)), SpaceAdmissionError);
    assert.equal(n.warrants!.index.refusals.count("ledger", "read", "no-grant"), refusedBefore + 2,
      "each refusal is counted, as a write's is");
    assert.equal(heardByA.length, 1, "notifications reach the reader");
    assert.equal(heardByB.length, 0, "and only the reader");
    // guarded and open spaces read as before for every agent
    f.writeEntry("jobs", TASK, { topic: "job", n: 1 }, "app", HOUR);
    await until(() => new Space(n, "jobs", null, "helper").readAll(new Template(TASK), 10).length === 1,
      "a guarded space reads for every agent");
  } finally {
    subscriptions.forEach((s) => s.close());
    fl.stop();
  }
});

test("a frame of a closed stream never crosses a non-reader relay, and a reader with no reader link is counted (D29c)", async () => {
  // The hub `h` reads nothing of the ledger; the founder and a reader dial it, so it is the only path between them.
  const net = new MemoryNetwork();
  const founder = Identity.generate();
  const h = new Node(Identity.generate(), GROUP);
  h.enableWarrants({ founder: founder.peerId });
  h.endpoints.push({ transport: "mem", address: "h:1", priority: 0 });
  const closeListener = await net.listen("h:1", (channel) => h.acceptChannel(tapped(h, channel)));
  h.pullSpace(w.SPACE);
  const f = new Node(founder, GROUP);
  const r = new Node(Identity.generate(), GROUP);
  const all = [h, f, r];
  try {
    for (const x of [f, r]) {
      x.enableWarrants({ founder: founder.peerId });
      x.registerDialer(net.dialer());
      x.pullSpace(w.SPACE);
      x.pullSpace("ledger");
      await x.connectAny([{ host: "h", port: 1, scheme: "mem" }]);
    }
    await settle(8);
    h.introduce();
    await settle(8);
    writeBook(f);
    f.warrants!.grant(w.peerSubject(r.id), ["reporter"]);
    await until(() => all.every((x) => x.warrants!.index.grant(w.peerSubject(r.id), Date.now()) !== null),
      "the book and the grant reach every member through the hub");
    const unroutable: string[] = [];
    r.onUnroutable((stream, target) => unroutable.push(`${stream}>${target}`));
    const intoH = h.heard.length;
    const skipped = f.pushesSkipped;
    f.writeEntry("ledger", TASK, { topic: "secret-relay", n: 1 }, "app", HOUR);
    await settle(8);
    assert.ok(f.pushesSkipped > skipped, "the founder's push of the closed stream does not go to the non-reader hub");
    r.antiEntropyWith(f.id); // the reader's round toward the founder would cross the hub
    await settle(8);
    assert.ok((r.unroutableByStream()["space:ledger"] ?? 0) > 0, "the reader with no reader link is counted unroutable");
    assert.ok(unroutable.includes(`space:ledger>${f.id}`), "and told, for the platform's finding");
    assert.ok(r.withheld()["relay"]! > 0, "counted as relay");
    assert.equal(h.framesNaming("space:ledger", intoH), 0, "no frame of the closed stream reached the hub");
    assert.equal(h.framesNaming("secret-relay", intoH), 0);
    assert.equal(count(r, "ledger"), 0, "PREVENTED: nothing crossed the non-reader");
    assert.equal(h.servingTo("space:ledger", r.id), "FULL", "the hub's gate would pass the stream to a reader");
    assert.equal(h.servingTo("space:ledger", Identity.generate().peerId), "NONE", "and to nobody else");
  } finally {
    closeListener();
    all.forEach((x) => x.close());
  }
});

test("a legacy group is gated nowhere: every path as before", () => {
  const a = new Peer(Identity.generate(), "zTsLegacySecrecy");
  a.pullSpace("ledger");
  const id = a.writeEntry("ledger", TASK, { topic: "open", n: 1 }, "app", HOUR);
  const other = Identity.generate().peerId;
  assert.equal(a.gated(), false, "no warrants: no gated stream");
  assert.equal(a.servingTo("space:ledger", other), "FULL");
  assert.equal(a.dropBox("ledger"), false);
  assert.equal(a.servesPayload(other, "zAnything"), true);
  assert.equal(new Space(a, "ledger").readAll(new Template(TASK), 10).length, 1, "every agent reads");
  assert.deepEqual(Object.values(a.withheld()).filter((x) => x > 0), []);
  assert.ok(a.states.has(id));
  a.close();
});
