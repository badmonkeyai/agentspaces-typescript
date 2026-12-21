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
 * The warrants in the TypeScript peer (SPEC §7.5a; srad/authorization.md phase 2, AZ-G-07, AZ-J-08), on TypeScript
 * peers alone, with frames handed from one peer to the next on one settable clock (no sockets, no sleeps). A founder
 * and a member form a warranted group; a third peer that does not judge (a patched or legacy client, the spoiler)
 * writes what the book forbids, and the replicas refuse it per entry. Covered: the capability hint, closed until the
 * book arrives (D27) and the judgement again when it does, postures and the local refusal, attested tags, takes of
 * another's entry, the roles hint, the delegation proof under `aspace:join` with its expiry, and the D25 signer keys.
 */

import assert from "node:assert/strict";
import test from "node:test";

import { toHex } from "../src/bytes.js";
import { dumps, loads } from "../src/cbor.js";
import { Identity } from "../src/identity.js";
import { Peer, SpaceAdmissionError } from "../src/peer.js";
import type { Repeating, TimerPort } from "../src/platform.js";
import * as social from "../src/social.js";
import * as w from "../src/warrants.js";
import * as wire from "../src/wire.js";
import type { Dict } from "../src/wire.js";
import "../src/node/index.js";

const GROUP = "zTsWarrants";
const NOW = 1_800_000_000_000;
const JOB = "com.acme.Job#v1";
const LINE = "com.acme.ChatLine#v1";
const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;

class ManualTimers implements TimerPort {
  setTimeout(): unknown {
    return null;
  }

  clearTimeout(): void {
    // nothing is scheduled
  }

  every(): Repeating {
    return { lastDriftMillis: 0, lateRuns: 0, stop: () => {} };
  }
}

/** A peer on a shared clock: what it sends lands in `rumors`, and `hear` hands it another's. */
class Member extends Peer {
  readonly rumors: Uint8Array[] = [];
  private frameCounter = 0;
  private readonly heard = new Map<Member, number>();

  constructor(readonly clock: { millis: number }, identity: Identity = Identity.generate()) {
    super(identity, GROUP, () => clock.millis);
    this.timers = new ManualTimers();
    for (const space of ["jobs", "ledger", "chat"]) {
      this.joinSpace(space);
    }
  }

  protected override send(kind: string, body: Uint8Array): void {
    if (kind === "RUMOR") {
      this.rumors.push(body);
    }
  }

  override connected(): boolean {
    return true; // a hint change re-advertises at once, as on a live link
  }

  deliver(sender: Member, body: Uint8Array): void {
    const stamp = `${this.clock.millis}:${this.frameCounter++}:${sender.identity.peerId}`;
    (this as unknown as { onFrame(frame: Uint8Array): void }).onFrame(wire.encodeFrame(
      wire.envelope(GROUP, "RUMOR", sender.identity.peerId, stamp, body, this.identity.peerId), sender.identity));
  }

  /** Hands this member every rumor `sender` sent since it last heard it. */
  hear(...senders: Member[]): void {
    for (const sender of senders) {
      const from = this.heard.get(sender) ?? 0;
      for (const body of sender.rumors.slice(from)) {
        this.deliver(sender, body);
      }
      this.heard.set(sender, sender.rumors.length);
    }
  }

  /** Hands this member the rumors `sender` sent from `from` on, again: anti-entropy offering them once more. */
  reoffer(sender: Member, from: number): void {
    for (const body of sender.rumors.slice(from)) {
      this.deliver(sender, body);
    }
  }

  hintsOf(other: Member): Dict {
    return (this.members.get(other.identity.peerId)?.["resourceHints"] ?? {}) as Dict;
  }

  holds(entryId: string): boolean {
    return this.states.has(entryId);
  }

  digestText(space: string): string {
    return new TextDecoder().decode(this.spaceDigest(space));
  }

  spaceIdOf(entryId: string): string {
    return String(((this.states.get(entryId) ?? {})["record"] as Dict)["spaceId"]);
  }

  /** Signs a claim on `entryId` as its agent `worker` and sends it, bypassing any local check (a spoiler's take). */
  claim(entryId: string, spaceId: string, space: string, worker = "worker"): void {
    const holder = this.identity.agent(worker);
    const claim = wire.takeClaim(entryId, spaceId, 1, `${this.clock.millis}:0:${holder}`, holder, 0.0,
      this.clock.millis + 10 * MINUTE);
    this.rumors.push(wire.rumorBody(`space:${space}`, `c:${entryId}:${this.clock.millis}`, 6,
      wire.claimDelta(entryId, wire.signedClaim(claim, this.identity, null))));
  }

  /** A claim on `entryId` signed as this peer's agent `worker`, stamped at `stampMillis`; nothing is sent. */
  signClaim(entryId: string, worker: string, stampMillis: number): Dict {
    const holder = this.identity.agent(worker);
    return wire.signedClaim(wire.takeClaim(entryId, this.spaceIdOf(entryId), 1, `${stampMillis}:0:${holder}`, holder,
      0.0, this.clock.millis + 10 * MINUTE), this.identity, null);
  }

  /** Holds a signed claim as a snapshot restores it, folded as a delta would fold it. */
  holdClaim(entryId: string, signed: Dict): void {
    this.restoreSnapshot({ group: GROUP, states: [], claims: { [entryId]: signed } });
  }
}

/** The founder's book: jobs guarded, ledger closed, chat guarded attesting `subject`; workers take any job. */
function writeBook(founder: Member, delegationKeys: string[] | null = null): w.RoleBook {
  return founder.warrants!.writeBook({
    defaultPosture: "guarded",
    roles: {
      worker: { say: "Takes jobs", grants: ["take jobs any"] },
      door: { say: "Writes chat lines for a person", grants: ["write chat own stamp subject"] },
    },
    spaces: { jobs: { posture: "guarded" }, ledger: { posture: "closed" }, chat: { posture: "guarded", attested: ["subject"] } },
    delegationKeys,
  });
}

function group(): { clock: { millis: number }; f: Member; m: Member; x: Member } {
  const clock = { millis: NOW };
  const f = new Member(clock);
  const m = new Member(clock);
  const x = new Member(clock); // judges nothing: the patched peer whose writes bypass every local check
  f.enableWarrants({ founder: f.identity.peerId });
  m.enableWarrants({ founder: f.identity.peerId });
  return { clock, f, m, x };
}

test("a warranted peer advertises wire.authz=1 and a legacy peer does not (AZ-J-08, AZ-G-01)", () => {
  const { f, m, x } = group();
  for (const p of [f, m, x]) {
    p.introduce();
  }
  m.hear(f, x);
  f.hear(m);
  assert.equal(m.hintsOf(f)[w.AUTHZ_HINT], "1");
  assert.equal(m.hintsOf(x)[w.AUTHZ_HINT], undefined, "a legacy peer claims no capability it does not use");
  assert.deepEqual(Object.keys(m.hintsOf(x)).filter((k) => k.startsWith("wire.authz") || k.startsWith("aspace:roles")), []);
  assert.equal(f.hintsOf(m)[w.AUTHZ_HINT], "1");
  assert.equal(f.hintsOf(m)[w.ROLES_HINT], undefined, "a member with no grant carries no roles hint");
});

test("two TypeScript peers form a warranted group and a member's forbidden write is refused locally and at the replica", () => {
  const { f, m, x } = group();
  // D27: before the book, every space but warrants is closed, and only the founder acts.
  assert.equal(m.warrants!.posture("jobs"), "closed");
  assert.throws(() => m.writeEntry("jobs", JOB, { n: 1 }, "w"), (e: unknown) =>
    e instanceof SpaceAdmissionError && /no counted role book yet.*\(D27\)/.test(e.message));
  writeBook(f);
  m.hear(f);
  assert.equal(m.warrants!.book()?.version, 1n, "the member counts the founder's book");
  assert.equal(m.warrants!.posture("ledger"), "closed");
  assert.equal(m.warrants!.posture("anything"), "guarded", "the book's default");

  // A guarded space: a member writes its own entries; the founder's replica merges them.
  const own = m.writeEntry("jobs", JOB, { n: 1 }, "w");
  f.hear(m);
  assert.ok(f.holds(own));

  // A closed space: refused here, before anything is sent, naming what it needs.
  const sent = m.rumors.length;
  assert.throws(() => m.writeEntry("ledger", JOB, { n: 2 }, "w"), (e: unknown) =>
    e instanceof SpaceAdmissionError && /write ledger\/Job#v1 own needs role officer; posture closed/.test(e.message));
  assert.equal(m.rumors.length, sent, "nothing went out");

  // The spoiler's bypassing write into the closed space: every warranted replica refuses it per entry, uncounted as
  // a strike, and acknowledges it in its digest so partners stop offering it.
  const forbidden = x.writeEntry("ledger", JOB, { n: 3 }, "w");
  const allowed = x.writeEntry("jobs", JOB, { n: 4 }, "w");
  f.hear(x);
  m.hear(x);
  for (const replica of [f, m]) {
    assert.equal(replica.holds(forbidden), false, "the forbidden entry is held by no warranted replica");
    assert.ok(replica.holds(allowed), "its own write into a guarded space lands");
    assert.ok(replica.warrants!.index.refusals.count("ledger", "write", "no-grant") >= 1);
    assert.match(replica.digestText("ledger"), new RegExp(`a:e:${forbidden}=`));
  }
  assert.ok(x.holds(forbidden), "the spoiler's own replica holds what it wrote");
});

test("closed until the book arrives (D27): a refused entry is judged again when the book counts (AZ-J-07)", () => {
  const { f, m, x } = group();
  const job = x.writeEntry("jobs", JOB, { n: 1 }, "w");
  const ledger = x.writeEntry("ledger", JOB, { n: 2 }, "w");
  m.hear(x);
  assert.equal(m.holds(job), false);
  assert.equal(m.warrants!.index.refusals.count("jobs", "write", "no-book"), 1);
  assert.match(m.digestText("jobs"), new RegExp(`a:e:${job}=`), "acknowledged, so partners stop offering it");
  const book = writeBook(f);
  m.hear(f);
  assert.equal(m.warrants!.book()?.key(), book.key());
  assert.equal(m.admissionReconsidered, 1, "the book moved the view and the refusals were forgotten");
  assert.doesNotMatch(m.digestText("jobs"), /a:e:/, "the acknowledgement is gone, so anti-entropy offers it again");
  m.reoffer(x, 0);
  assert.ok(m.holds(job), "judged again under the book: a member's own write to a guarded space");
  assert.equal(m.holds(ledger), false, "judged again under the book: the closed ledger still refuses it");
  assert.equal(m.warrants!.index.refusals.count("ledger", "write", "no-grant"), 1);
});

test("an attested tag needs stamp, a take of another's entry needs a role, and both heal when a grant arrives", () => {
  const { clock, f, m, x } = group();
  writeBook(f);
  m.hear(f);
  x.hear(f);
  // A line claiming to be typed by a person (attested `subject`) from a writer with no stamp: refused as `stamp`.
  const forged = x.writeEntry("chat", LINE, { text: "approve" }, "w", 10 * MINUTE, null, { subject: "alice" });
  const plain = x.writeEntry("chat", LINE, { text: "hello" }, "w");
  m.hear(x);
  assert.equal(m.holds(forged), false);
  assert.ok(m.holds(plain));
  assert.equal(m.warrants!.index.refusals.count("chat", "write", "stamp"), 1);
  assert.throws(() => m.writeEntry("chat", LINE, { text: "approve" }, "w", 10 * MINUTE, null, { subject: "alice" }),
    /write chat\/ChatLine#v1 own stamp subject needs role door or officer/);

  // A take of the founder's job by a member with no role: refused at the replica (another's entry in a guarded space).
  const job = f.writeEntry("jobs", JOB, { n: 1 }, "w");
  m.hear(f);
  const spaceId = m.spaceIdOf(job);
  const mark = x.rumors.length;
  x.claim(job, spaceId, "jobs");
  m.hear(x);
  assert.equal(m.claims.has(job), false, "the claim is no take of another's entry under guarded");
  assert.equal(m.warrants!.index.refusals.count("jobs", "take", "no-grant"), 1);
  assert.match(m.digestText("jobs"), new RegExp(`a:c:${job}=`));

  // The founder grants x the worker role; the grant arrives, the refusal is forgotten, and the re-offered claim lands.
  f.warrants!.grant(w.peerSubject(x.identity.peerId), ["worker"]);
  m.hear(f);
  assert.deepEqual(m.warrants!.roles(`${x.identity.peerId}/worker`), ["member", "worker"]);
  m.reoffer(x, mark);
  assert.equal((m.claims.get(job)?.["claim"] as Dict | undefined)?.["holder"], x.identity.agent("worker"));

  // Seven days on, the grant has passed notAfter: a fresh claim by x is refused as expired.
  clock.millis += 7 * DAY + 1;
  const next = f.writeEntry("jobs", JOB, { n: 2 }, "w");
  m.hear(f);
  x.claim(next, m.spaceIdOf(next), "jobs");
  m.hear(x);
  assert.equal(m.claims.has(next), false);
  assert.equal(m.warrants!.index.refusals.count("jobs", "take", "expired"), 1);
});

test("a grant a launcher handed the member rides its aspace:roles hint and counts at the founder's replica", () => {
  const { f, m, x } = group();
  writeBook(f);
  const grant = f.warrants!.signGrant(w.peerSubject(x.identity.peerId), ["worker"]);
  // x is now a warranted peer, launched with the grant (GrantSource): it carries it in its hint.
  x.enableWarrants({ founder: f.identity.peerId, grants: [w.hint([grant])] });
  x.introduce();
  assert.equal(x.warrants!.publishedHint, w.hint([grant]));
  m.hear(f, x);
  f.hear(x);
  for (const replica of [f, m]) {
    assert.equal(replica.hintsOf(x)[w.ROLES_HINT], w.hint([grant]));
    assert.deepEqual(replica.warrants!.roles(`${x.identity.peerId}/a`), ["member", "worker"], "read from the hint");
  }
  const job = f.writeEntry("jobs", JOB, { n: 1 }, "w");
  m.hear(f);
  x.claim(job, m.spaceIdOf(job), "jobs");
  m.hear(x);
  f.hear(x);
  assert.ok(m.claims.has(job), "a worker takes another's job");
  assert.ok(f.claims.has(job), "at the founder's replica too");
});

test("a delegated credential under aspace:join proves delegation:<hash> until the delegation's expiry (AZ-J-09)", () => {
  const { clock, f, m, x } = group();
  writeBook(f);
  m.hear(f);
  const invite = Identity.generate();
  const delegation = social.delegate(f.identity, GROUP, invite.publicRaw, NOW + 2 * DAY, "deploy");
  const subject = w.delegationSubject(social.delegationHash(delegation)!);
  f.warrants!.grant(subject, ["worker"]);
  m.hear(f);
  x.resourceHints[social.JOIN_HINT] = social.issueDelegated(delegation, invite, x.identity.peerId);
  x.introduce();
  m.hear(x);
  assert.ok(m.warrants!.index.subjectsOf(`${x.identity.peerId}/w`, clock.millis).includes(subject));
  assert.deepEqual(m.warrants!.roles(`${x.identity.peerId}/w`), ["member", "worker"]);
  const job = f.writeEntry("jobs", JOB, { n: 1 }, "w");
  m.hear(f);
  x.claim(job, m.spaceIdOf(job), "jobs");
  m.hear(x);
  assert.ok(m.claims.has(job), "the delegation proves the worker");

  // Past the delegation's notAfter, the subject proves nothing, though the grant is still live.
  clock.millis = NOW + 2 * DAY;
  const next = f.writeEntry("jobs", JOB, { n: 2 }, "w");
  m.hear(f);
  x.claim(next, m.spaceIdOf(next), "jobs");
  m.hear(x);
  assert.equal(m.claims.has(next), false);
  assert.equal(m.warrants!.index.refusals.count("jobs", "take", "expired"), 1);
  assert.match(m.warrants!.index.refusals.lastExplain.get("jobs take expired")!, /the delegation that proves the granted subject has expired/);
});

test("D25: a delegation signed by another key counts only while the book trusts the key", () => {
  const { f, m, x } = group();
  const deployer = Identity.generate(); // the platform's K2
  const invite = Identity.generate();
  const delegation = social.delegate(deployer, GROUP, invite.publicRaw, NOW + 2 * DAY, "deploy");
  const subject = w.delegationSubject(social.delegationHash(delegation)!);
  writeBook(f); // trusts no other key
  f.warrants!.grant(subject, ["worker"]);
  m.hear(f);
  x.resourceHints[social.JOIN_HINT] = social.issueDelegated(delegation, invite, x.identity.peerId);
  x.introduce();
  m.hear(x);
  const job = f.writeEntry("jobs", JOB, { n: 1 }, "w");
  m.hear(f);
  const mark = x.rumors.length;
  x.claim(job, m.spaceIdOf(job), "jobs");
  m.hear(x);
  assert.equal(m.claims.has(job), false, "untrusted signer");
  assert.equal(m.warrants!.index.refusals.count("jobs", "take", "standing"), 1);
  writeBook(f, [toHex(deployer.publicRaw)]);
  m.hear(f);
  assert.equal(m.warrants!.book()?.version, 2n);
  m.reoffer(x, mark);
  assert.ok(m.claims.has(job), "the book now trusts the key");
});

test("only signers with standing write books and grants: a member's self-grant is refused, a forged book is dropped", () => {
  const { f, m, x } = group();
  writeBook(f);
  m.hear(f);
  // x, warranted too, grants itself officer: no standing.
  x.enableWarrants({ founder: f.identity.peerId });
  x.hear(f);
  assert.throws(() => x.warrants!.grant(w.peerSubject(x.identity.peerId), ["officer"]), /standing: the signer has no standing/);
  // A book signed by x but bypassing the local check, offered to m: refused, standing, not counted.
  const spoiler = new Member(x.clock, x.identity);
  const stolen = w.signBook({ group: GROUP, version: 1n << 40n, issuedAt: `${NOW}:0:${x.identity.peerId}`,
    defaultPosture: "open" }, x.identity);
  spoiler.writeEntry(w.SPACE, w.BOOK_TYPE, stolen.dict, "w", 10 * MINUTE);
  m.hear(spoiler);
  assert.equal(m.warrants!.book()?.version, 1n, "the founder's book still counts");
  assert.equal(m.warrants!.index.refusals.count(w.SPACE, "write", "standing"), 1);
  // Someone else's book carried by x: a forgery.
  const carried = new Member(x.clock);
  carried.writeEntry(w.SPACE, w.BOOK_TYPE, stolen.dict, "w", 10 * MINUTE);
  m.hear(carried);
  assert.equal(m.warrants!.index.refusals.count(w.SPACE, "write", "forged"), 1);
});

test("a take fails at once without a take right in the space; SPACE_READ follows the posture", async () => {
  const { f, m } = group();
  writeBook(f);
  m.hear(f);
  await assert.rejects(m.takeEntry("ledger", JOB, "w", 60_000, 1, 1), (e: unknown) =>
    e instanceof SpaceAdmissionError && /not admitted to take on space 'ledger'/.test(e.message));
  // In guarded jobs the member may take its own entries, so the take is not refused at once.
  assert.ok(m.warrants!.admits(m.identity.agent("w"), "TAKE", "jobs"));
  assert.equal(m.warrants!.permitsOperation(m.identity.agent("w"), "SPACE_READ", "ledger"), false);
  assert.equal(m.warrants!.permitsOperation(m.identity.agent("w"), "SPACE_READ", "jobs"), true);
  assert.equal(m.warrants!.permitsOperation(f.identity.agent("w"), "SPACE_READ", "ledger"), true, "the founder is officer");
  assert.equal(m.warrants!.admitsRead(m.identity.agent("w"), "ledger"), false);
});

test("a warranted replica restores a snapshot's book before its entries, so they are judged under it", () => {
  const { clock, f, m } = group();
  writeBook(f);
  m.hear(f);
  const job = m.writeEntry("jobs", JOB, { n: 1 }, "w");
  const snapshot = m.exportSnapshot();
  (snapshot["states"] as Dict[]).reverse(); // the job first, the book last
  const fresh = new Member(clock);
  fresh.enableWarrants({ founder: f.identity.peerId });
  fresh.restoreSnapshot(snapshot);
  assert.equal(fresh.warrants!.book()?.version, 1n);
  assert.ok(fresh.holds(job));
  assert.equal(fresh.warrants!.index.refusals.count(), 0);
});

test("the signer renews each live grant it signed once a day, with the same lifetime (D8)", () => {
  const { clock, f, m, x } = group();
  writeBook(f);
  f.warrants!.grant(w.peerSubject(x.identity.peerId), ["worker"]);
  m.hear(f);
  assert.equal(f.warrants!.renewDue(), 0, "nothing is a day old yet");
  clock.millis += DAY;
  assert.equal(f.warrants!.renewDue(), 1, "the grant is re-signed; the book is far from two thirds of its lease");
  m.hear(f);
  const renewed = m.warrants!.index.grant(w.peerSubject(x.identity.peerId), clock.millis)!;
  assert.equal(renewed.version, 2n);
  assert.equal(renewed.notAfterNanos - renewed.notBeforeNanos, BigInt(w.DEFAULT_GRANT_LIFETIME_MILLIS) * 1_000_000n);
  assert.equal(m.warrants!.renewDue(), 0, "a member with no standing renews nothing");
});

test("D46, outrank to replace: a steward cannot demote an officer or revoke what the founder granted", () => {
  const founder = Identity.generate();
  const officer = Identity.generate();
  const steward = Identity.generate();
  const member = Identity.generate();
  const index = new w.WarrantsIndex(GROUP, founder.peerId);
  const iso = (ms: number) => new Date(ms).toISOString().replace(".000Z", "Z");
  const grant = (signer: Identity, subject: string, roles: string[], version: bigint, at: number) => w.signGrant({
    group: GROUP, subject, roles, book: 0, version, issuedAt: `${at}:0:${signer.peerId}`, notBefore: iso(at),
    notAfter: iso(at + 7 * DAY) }, signer);
  index.offerBook(w.signBook({ group: GROUP, version: 1, issuedAt: `${NOW}:0:${founder.peerId}`, defaultPosture: "guarded",
    officers: [w.peerSubject(officer.peerId)], roles: { worker: { say: "Works", grants: ["take jobs any"] } } }, founder), NOW);
  index.offerGrant(grant(founder, w.peerSubject(officer.peerId), ["officer"], 1n, NOW), NOW);
  index.offerGrant(grant(officer, w.peerSubject(steward.peerId), ["steward"], 1n, NOW), NOW);
  index.offerGrant(grant(founder, w.peerSubject(member.peerId), ["worker"], 1n, NOW), NOW);
  const later = NOW + MINUTE;
  for (const g of [grant(steward, w.peerSubject(officer.peerId), ["member"], 1n << 40n, later),
    grant(steward, w.peerSubject(member.peerId), [], 2n, later)]) {
    const v = index.judgeRecord(g, `${steward.peerId}/ts`, later);
    assert.equal(v.counts, false);
    assert.equal(v.reason, "outranked");
    assert.equal(v.strikes, false);
    index.offerGrant(g, later);
  }
  assert.ok(index.officers(later).includes(w.peerSubject(officer.peerId)), "PREVENTED: the officer keeps officer");
  assert.equal(index.standing(officer.peerId, later), "officer");
  assert.deepEqual([...index.grant(w.peerSubject(member.peerId), later)!.roles], ["worker"]);
});

test("D50: an owner's take heard before its entry lands once the entry arrives; a stranger's take of it is still refused", () => {
  const { clock, f, m, x } = group();
  const r = new Member(clock); // the replica that hears the takes before the entry, as after a partition
  r.enableWarrants({ founder: f.identity.peerId });
  writeBook(f);
  m.hear(f);
  r.hear(f);
  assert.ok(r.warrants!.book() !== null);

  const job = m.writeEntry("jobs", JOB, { n: 1 }, "w");
  const written = m.rumors.length;
  const spaceId = m.spaceIdOf(job);
  m.claim(job, spaceId, "jobs", "w"); // the owner's own agent takes its own entry (guarded: own)
  x.claim(job, spaceId, "jobs"); // a stranger with no role takes it too, bypassing its own check
  const owner = m.identity.agent("w");

  // The takes reach r before the entry: neither is judged yet, both wait, acknowledged.
  r.reoffer(m, written);
  r.hear(x);
  assert.equal(r.holds(job), false);
  assert.equal(r.claims.has(job), false);
  assert.equal(r.claimsPending(), 1, "both takes wait under their entry");
  assert.equal(r.claimsHeldPending, 2);
  assert.equal(r.warrants!.index.refusals.count("jobs", "take", "no-grant"), 0, "nothing judged before the entry");
  assert.equal((r.digestText("jobs").match(/a:c:/g) ?? []).length, 2, "acknowledged, so partners stop offering them");

  // The entry arrives, alone (no take is offered again): each take is judged by the entry's real writer.
  for (const body of m.rumors.slice(0, written)) {
    r.deliver(m, body);
  }
  assert.ok(r.holds(job));
  assert.equal((r.claims.get(job)?.["claim"] as Dict | undefined)?.["holder"], owner, "the owner's take lands");
  assert.equal(r.claimsJudgedLate, 2);
  assert.equal(r.claimsPending(), 0);
  assert.equal(r.warrants!.index.refusals.count("jobs", "take", "no-grant"), 1, "the stranger's take is refused, counted");
  assert.equal(r.warrants!.index.refusals.count("jobs", "take", "forged"), 0, "a late take is no forgery");
  assert.equal((r.digestText("jobs").match(/a:c:/g) ?? []).length, 1, "only the stranger's refusal stays acknowledged");
});

/**
 * D65 (srad/authorization.md; SPEC §7.5a, draft): an act is judged at its own time. `x` holds `worker` and `clerk`,
 * writes into the closed ledger and takes a job while it holds them, then the founder ends (or revokes) its roles, and
 * `x` acts again. A replica that hears it all only after the end judges each write at its record's `issued` stamp and
 * each claim at its claim's `stamp`.
 */
function actsAcrossAnEnd(end: (f: Member, subject: string) => void): { r: Member; before: string[]; after: string[];
  jobs: string[]; owner: string } {
  const { clock, f, x } = group();
  f.warrants!.writeBook({
    defaultPosture: "guarded",
    roles: {
      worker: { say: "Takes jobs", grants: ["take jobs any"] },
      clerk: { say: "Keeps the ledger", grants: ["write ledger own"] },
    },
    spaces: { jobs: { posture: "guarded" }, ledger: { posture: "closed" } },
  });
  const subject = w.peerSubject(x.identity.peerId);
  f.warrants!.grant(subject, ["clerk", "worker"]);
  const jobs = [f.writeEntry("jobs", JOB, { n: 1 }, "w"), f.writeEntry("jobs", JOB, { n: 2 }, "w")];
  x.hear(f);
  const before = x.writeEntry("ledger", JOB, { n: 1 }, "w");
  x.claim(jobs[0]!, x.spaceIdOf(jobs[0]!), "jobs");
  clock.millis += MINUTE;
  end(f, subject);
  clock.millis += MINUTE;
  const after = x.writeEntry("ledger", JOB, { n: 2 }, "w");
  x.claim(jobs[1]!, x.spaceIdOf(jobs[1]!), "jobs");
  clock.millis += MINUTE;
  const r = new Member(clock); // the replica that hears it all late
  r.enableWarrants({ founder: f.identity.peerId });
  r.hear(f);
  r.hear(x);
  return { r, before: [before], after: [after], jobs, owner: x.identity.agent("worker") };
}

test("D65: an ended grant counts for the acts stamped before its end, at a replica that hears them late, and not after", () => {
  let ended: w.RoleGrant | null = null;
  const { r, before, after, jobs, owner } = actsAcrossAnEnd((f, subject) => { ended = f.warrants!.end(subject); });
  assert.ok(ended !== null, "the founder ended a grant that names roles");
  const g = ended as w.RoleGrant;
  assert.deepEqual([...g.roles], ["clerk", "worker"], "the same roles, ended");
  assert.equal(g.version, 2n);
  assert.equal(g.notAfterNanos - g.notBeforeNanos, BigInt(w.MAX_GRANT_LIFETIME_MILLIS) * 1_000_000n);
  assert.equal(r.warrants!.index.grant(g.subject, r.clock.millis)?.key(), g.key(), "the ended grant counts at r");
  assert.ok(r.holds(before[0]!), "a write stamped while the role was held merges after the end");
  assert.equal((r.claims.get(jobs[0]!)?.["claim"] as Dict | undefined)?.["holder"], owner,
    "a take claimed while the role was held merges after the end");
  assert.equal(r.holds(after[0]!), false, "a write stamped after the end is refused");
  assert.equal(r.claims.has(jobs[1]!), false, "a take claimed after the end is refused");
  assert.equal(r.warrants!.index.refusals.count("ledger", "write", "expired"), 1);
  assert.equal(r.warrants!.index.refusals.count("jobs", "take", "expired"), 1);
  // the same question at the judge: the act's own time, or none
  const agent = `${g.subject.substring(w.PEER_PREFIX.length)}/w`;
  const now = r.clock.millis;
  const endedAt = Number(g.notAfterNanos / 1_000_000n);
  assert.equal(r.warrants!.index.judge(agent, w.WRITE, "ledger", JOB, true, {}, now, endedAt - 1).permitted, true);
  assert.equal(r.warrants!.index.judge(agent, w.WRITE, "ledger", JOB, true, {}, now, endedAt).permitted, false);
  assert.equal(r.warrants!.index.judge(agent, w.WRITE, "ledger", JOB, true, {}, now).permitted, false,
    "an act with no stamp of its own is judged as it happens");
});

test("D65: a revocation counts for no act, whenever the act was stamped", () => {
  const { r, before, after, jobs } = actsAcrossAnEnd((f, subject) => { f.warrants!.revoke(subject); });
  assert.equal(r.holds(before[0]!), false, "a write stamped before the revocation is refused too");
  assert.equal(r.claims.has(jobs[0]!), false, "and a take claimed before it");
  assert.equal(r.holds(after[0]!), false);
  assert.equal(r.claims.has(jobs[1]!), false);
  assert.equal(r.warrants!.index.refusals.count("ledger", "write"), 2);
  assert.equal(r.warrants!.index.refusals.count("jobs", "take"), 2);
});

/**
 * SPEC §7.4 rule two (the store race) under the warrants, as Java's ReplicatedSpace.noteOutbidCompletion: `m` holds
 * the better claim on its own job; `x`, holding `worker`, claimed it later, never heard of `m`'s claim, and completed
 * it. `m` hears the displaced claim while `x` holds the role, then (when `revoke`) the founder's revocation of `x`, then
 * `x`'s completion in a frame of its own. When `completedFirst`, `m` already did the work itself.
 */
function storeRace(revoke: boolean, completedFirst: boolean): { m: Member; job: string; refusedTakes: number } {
  const { clock, f, m, x } = group();
  writeBook(f);
  f.warrants!.grant(w.peerSubject(x.identity.peerId), ["worker"]);
  m.hear(f);
  const job = m.writeEntry("jobs", JOB, { n: 1 }, "w");
  x.hear(m);
  const mClaim = m.signClaim(job, "w", clock.millis);
  const xClaim = x.signClaim(job, "worker", clock.millis + 10);
  m.holdClaim(job, mClaim); // the owner's own take of its job (guarded: own)
  x.holdClaim(job, xClaim);
  x.completeEntry("jobs", job); // x does not judge, and never heard of m's better claim: it did the work
  const delta = loads((loads(x.rumors.at(-1)!) as Dict)["payload"] as Uint8Array) as Dict;
  const stateOnly = wire.rumorBody("space:jobs", `d:${job}`, 6, dumps({ state: delta["state"], claimEntry: null, claim: null }));
  m.deliver(x, wire.rumorBody("space:jobs", `c:${job}:x`, 6, wire.claimDelta(job, xClaim)));
  assert.equal((m.claims.get(job)?.["claim"] as Dict)["holder"], m.identity.agent("w"), "m's earlier claim holds");
  if (completedFirst) {
    m.completeEntry("jobs", job);
  }
  if (revoke) {
    clock.millis += MINUTE;
    f.warrants!.revoke(w.peerSubject(x.identity.peerId));
    m.hear(f);
  }
  const before = m.warrants!.index.refusals.count("jobs", "take");
  m.deliver(x, stateOnly);
  return { m, job, refusedTakes: m.warrants!.index.refusals.count("jobs", "take") - before };
}

test("rule two under the warrants: an unadmitted displaced holder's completion is no evidence, noted nowhere", () => {
  const present = storeRace(true, false);
  assert.equal(present.m.knowsDisplacedCompletion(present.job), false, "m's take does not acknowledge it");
  assert.equal(present.refusedTakes, 1, "the holder's take of the entry is refused, at its claim's stamp, and counted");
  assert.notEqual(present.m.states.get(present.job)!["completed"], true, "the completion itself stays dropped");
  const done = storeRace(true, true);
  assert.equal(done.m.duplicateCompletions, 0, "nor is it counted as a duplicate of m's own completion");
  assert.equal(done.refusedTakes, 1);
});

test("rule two under the warrants: an admitted displaced holder's completion is noted as before", () => {
  const present = storeRace(false, false);
  assert.equal(present.m.knowsDisplacedCompletion(present.job), true, "m's take acknowledges it");
  assert.equal(present.refusedTakes, 0);
  const done = storeRace(false, true);
  assert.equal(done.m.duplicateCompletions, 1, "m did the work too: counted once as a duplicate");
  assert.equal(done.refusedTakes, 0);
});

/**
 * srad/person-subject.md (SPEC §7.5a "Person subjects", draft 2026-12-20), as Java's
 * WarrantsIndexTest.aPersonGrantIsLookedUpOnlyAndNeverGivesAnAgentARight: a `person:` grant is looked up only. The
 * lookup counts the live counted grant's roles that the counted book defines as custom roles with no permission, and
 * no agent, peer or delegation is ever judged under the subject.
 */
test("a person grant is looked up only: personRoles counts its permission-free custom roles and no agent gains a right", () => {
  const founder = Identity.generate();
  const stranger = Identity.generate();
  const iso = (ms: number) => new Date(ms).toISOString().replace(".000Z", "Z");
  const ana = w.personSubject("https://login.example.org", "ana");
  const grant = (subject: string, roles: string[], version: bigint, at: number, life = 7 * DAY) => w.signGrant({
    group: GROUP, subject, roles, book: 1, version, issuedAt: `${at}:0:${founder.peerId}`, notBefore: iso(at),
    notAfter: iso(at + life) }, founder);
  const book = w.signBook({ group: GROUP, version: 1, issuedAt: `${NOW}:0:${founder.peerId}`, defaultPosture: "guarded",
    roles: { analyst: { say: "Acknowledges alerts", grants: [] }, clerk: { say: "Writes the ledger", grants: ["write ledger own"] },
      reader: { say: "Reads the ledger", grants: ["read ledger"] } },
    spaces: { ledger: { posture: "closed" } } }, founder);

  const bookless = new w.WarrantsIndex(GROUP, founder.peerId);
  bookless.offerGrant(grant(ana, ["analyst"], 1n, NOW), NOW);
  assert.deepEqual([...bookless.personRoles(ana, NOW)], [], "no book: no role");

  const index = new w.WarrantsIndex(GROUP, founder.peerId);
  index.offerBook(book, NOW);
  index.offerGrant(grant(ana, ["analyst", "clerk", "reader"], 1n, NOW), NOW);
  assert.deepEqual([...index.personRoles(ana, NOW)], ["analyst"], "a role carrying a permission never counts for a person");
  assert.throws(() => index.personRoles(w.peerSubject(stranger.peerId), NOW), /person/);
  assert.equal(index.heldUntil(ana), NOW + 7 * DAY);
  assert.equal(index.heldUntil(w.peerSubject(stranger.peerId)), null);

  // never an acting subject: no peer, agent or delegation is judged under it
  for (const agent of [`${stranger.peerId}/ana`, `${stranger.peerId}/${w.PEER_ASKS}`, `${founder.peerId}/app`]) {
    assert.ok(!index.subjectsOf(agent, NOW).includes(ana), agent);
  }
  const agent = `${stranger.peerId}/ana`;
  assert.ok(!index.roles(agent, NOW).includes("analyst") && !index.roles(agent, NOW).includes("clerk"));
  assert.equal(index.judge(agent, w.WRITE, "ledger", JOB, true, {}, NOW).permitted, false, "no write");
  assert.equal(index.judge(agent, w.TAKE, "ledger", JOB, false, {}, NOW).permitted, false, "no take");
  assert.equal(index.peerReads(stranger.peerId, "ledger", NOW), false, "no read");
  assert.equal(index.standing(stranger.peerId, NOW), "none", "no standing");
  assert.ok(!index.officers(NOW).includes(ana), "never an officer");

  const later = NOW + MINUTE;
  index.offerGrant(grant(ana, [], 2n, later), later);
  assert.deepEqual([...index.personRoles(ana, later)], [], "revoked");
  const other = w.personSubject("https://login.example.org", "bo");
  index.offerGrant(grant(other, ["analyst"], 1n, NOW, DAY), NOW);
  assert.deepEqual([...index.personRoles(other, NOW + DAY - 1)], ["analyst"]);
  assert.deepEqual([...index.personRoles(other, NOW + DAY + 1)], [], "expired");
});

test("the signer writes a person grant of a permission-free role, refuses a permission-bearing one, and never hints it", () => {
  const { clock, f, m } = group();
  f.warrants!.writeBook({
    defaultPosture: "guarded",
    roles: { analyst: { say: "Acknowledges alerts", grants: [] }, worker: { say: "Takes jobs", grants: ["take jobs any"] } },
    spaces: { jobs: { posture: "guarded" } },
  });
  const ana = w.personSubject("https://login.example.org", "ana");
  assert.throws(() => f.warrants!.grant(ana, ["worker"]), /person/, "a role carrying a permission is refused");
  assert.throws(() => f.warrants!.grant(ana, ["member"]), "a built-in role is undecodable for a person");
  const granted = f.warrants!.grant(ana, ["analyst"]);
  m.hear(f);
  assert.deepEqual([...m.warrants!.index.personRoles(ana, clock.millis)], ["analyst"], "the member's replica looks it up");
  for (const value of [f.warrants!.publishedHint, m.warrants!.publishedHint]) {
    assert.ok(value === null || w.readHint(value).every((g) => !w.isPersonSubject(g.subject)));
  }
  // a configured person grant is never carried in the hint
  const clock2 = { millis: clock.millis };
  const carrier = new Member(clock2);
  const warrants = carrier.enableWarrants({ founder: f.identity.peerId, grants: [granted] });
  assert.deepEqual(warrants.sourced, [], "a person grant is no source of the roles hint");
  assert.equal(warrants.publishedHint, null);
});

/**
 * Task 3fd3cc49 (SPEC §7.5a "Revocations", draft 2026-12-20), as Java's
 * WarrantedSpaceTest.aRevocationIsKeptUntilTheRevokedGrantWouldHaveExpired: a 30-day grant revoked at once; a replica
 * that joins at day 29 still receives the revocation and the subject holds nothing there; at day 31 both lapsed.
 */
test("a revocation is kept until the revoked grant would have expired (3fd3cc49)", () => {
  const { clock, f, x } = group();
  writeBook(f);
  const subject = w.peerSubject(x.identity.peerId);
  const month = f.warrants!.grant(subject, ["worker"], w.MAX_GRANT_LIFETIME_MILLIS);
  clock.millis += MINUTE;
  const revocation = f.warrants!.revoke(subject);
  assert.ok(revocation.revokes);
  assert.ok(revocation.notAfterNanos >= month.notAfterNanos, "it lives as long as the grant it revokes");
  assert.ok(revocation.notAfterNanos - revocation.notBeforeNanos <= BigInt(w.MAX_GRANT_LIFETIME_MILLIS) * 1_000_000n);
  const plain = f.warrants!.revoke(w.peerSubject(Identity.generate().peerId));
  assert.equal(plain.notAfterNanos - plain.notBeforeNanos, BigInt(w.DEFAULT_GRANT_LIFETIME_MILLIS) * 1_000_000n,
    "with nothing held, at least the default 7 days");

  // a replica that joins later receives what the founder still holds: its store after the collection sweep
  const joinAfter = (days: number): Member => {
    clock.millis += days * DAY;
    f.collectTombstones();
    const joined = new Member(clock);
    joined.enableWarrants({ founder: f.identity.peerId });
    joined.restoreSnapshot(f.exportSnapshot());
    return joined;
  };
  const fresh = joinAfter(29);
  const counted = fresh.warrants!.index.grant(subject, clock.millis);
  assert.ok(counted !== null && counted.revokes, "day 29: the fresh replica counts the revocation");
  assert.ok(!fresh.warrants!.roles(`${x.identity.peerId}/app`).includes("worker"));

  const later = joinAfter(2);
  assert.ok(later.warrants!.index.book(clock.millis) !== null, "the book still reaches it");
  assert.equal(later.warrants!.index.grant(subject, clock.millis), null, "day 31: both lapsed with the grant's expiry");
  assert.ok(!later.warrants!.roles(`${x.identity.peerId}/app`).includes("worker"));
});
