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
 * SPEC §7.5a and annex I.10 (v0.1.39 draft; srad/authorization.md AZ-M-08, AZ-G-07): every warrants vector of
 * golden.json reads here as Java's WarrantsVectorsTest reads it. Each permission text parses to its canonical text and
 * CBOR; each malformed text is refused at its position with Java's expected token; each book and grant decodes to
 * exactly its bytes and verifies, or is undecodable, refused by its signer's standing, or expired at the judging
 * instant, as `warrants_cases` says; and the roles hint carries `warrants_role_grant_cbor`. The file must hold all 20
 * entries (the 19 of annex I.10 and `warrants_role_grant_person_cbor`, SPEC §7.5a "Person subjects"): a missing one fails.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { createHash } from "node:crypto";

import { fromHex, toBase64Url, toHex } from "../src/bytes.js";
import { dumps } from "../src/cbor.js";
import { Identity } from "../src/identity.js";
import * as records from "../src/records.js";
import * as w from "../src/warrants.js";

const here = dirname(fileURLToPath(import.meta.url));
const GOLDEN: { [key: string]: unknown } = JSON.parse(readFileSync(join(here, "..", "..", "test", "golden.json"), "utf-8"));

const bytes = (key: string): Uint8Array => {
  assert.ok(typeof GOLDEN[key] === "string", `golden.json holds ${key}`);
  return fromHex(GOLDEN[key] as string);
};

type Case = { vector: string; record: "book" | "grant"; signer: string; now?: string; verdict: string; why: string };
/** D36 (2026-12-10): a kind case of warrants_cases, with no vector. */
type KindCase = { record: "kind"; permission: string; schemaName: string; verdict: string; names?: string; why: string };
type ReplaceCase = { record: "replace"; olderSigner: string; olderRoles: string[]; newerSigner: string; newerRoles: string[];
  verdict: string; why: string };
/** D65 (2026-12-15): whether a grant counts for an act, judged at the act's own time. */
type ActCase = { record: "act"; vector: string; signer: string; now: string; act?: string; verdict: string; why: string };
type AnyCase = Case | KindCase | ReplaceCase | ActCase;
const recordCases = (): Case[] => (GOLDEN["warrants_cases"] as AnyCase[])
  .filter((c): c is Case => c.record === "book" || c.record === "grant");
const kindCases = (): KindCase[] => (GOLDEN["warrants_cases"] as AnyCase[])
  .filter((c): c is KindCase => c.record === "kind");
const replaceCases = (): ReplaceCase[] => (GOLDEN["warrants_cases"] as AnyCase[])
  .filter((c): c is ReplaceCase => c.record === "replace");
const actCases = (): ActCase[] => (GOLDEN["warrants_cases"] as AnyCase[])
  .filter((c): c is ActCase => c.record === "act");

test("D65: every act case counts the grant by the act's own time (warrants_cases, record act)", () => {
  const cases = actCases();
  assert.equal(cases.length, 5);
  for (const c of cases) {
    const grant = w.readGrant(bytes(c.vector));
    const act = c.act === undefined ? null : Date.parse(c.act);
    const got = w.countsFor(grant, Date.parse(c.now), act) ? "counts" : "not-counted";
    assert.equal(got, c.verdict, `${c.vector}: ${c.why}`);
  }
  assert.deepEqual([...new Set(cases.map((c) => c.verdict))].sort(), ["counts", "not-counted"]);
});

test("every replace case replaces or is outranked as it says (D46, outrank to replace)", () => {
  const cases = replaceCases();
  assert.equal(cases.length, 10);
  for (const c of cases) {
    const r = w.replaceRefusal(c.olderSigner as w.Standing, c.olderRoles, c.newerSigner as w.Standing, c.newerRoles);
    assert.equal(r === null ? "replaces" : "outranked", c.verdict, c.why);
  }
  assert.deepEqual([...new Set(cases.map((c) => c.verdict))].sort(), ["outranked", "replaces"]);
});

test("golden.json holds the 20 warrants entries of annex I.10 (19, and the person grant of 2026-12-20)", () => {
  const keys = Object.keys(GOLDEN).filter((k) => k.startsWith("warrants_"));
  assert.equal(keys.length, 20, keys.join(", "));
  assert.ok(keys.includes("warrants_role_grant_person_cbor"));
  for (const c of recordCases()) {
    assert.ok(keys.includes(c.vector), `${c.vector} is a vector of the file`);
  }
});

test("every permission text parses to its canonical text and CBOR, and the CBOR reads back (warrants_permission_cases)", () => {
  const cases = GOLDEN["warrants_permission_cases"] as { text: string; canonical: string; cbor: string }[];
  assert.equal(cases.length, 12);
  for (const c of cases) {
    const p = w.Permission.parse(c.text);
    assert.equal(p.text(), c.canonical, c.text);
    assert.equal(toHex(dumps(p.toDict())), c.cbor, c.text);
    const read = w.Permission.fromDict(records.decodeRecord(fromHex(c.cbor), w.PERMISSION) as never);
    assert.equal(read.text(), p.text(), c.text);
    assert.equal(w.Permission.parse(p.text()).text(), p.text(), `${c.text}: the canonical text reads to itself`);
  }
});

test("every malformed text is refused at its position, naming Java's expected token (warrants_permission_malformed)", () => {
  const cases = GOLDEN["warrants_permission_malformed"] as { text: string; position: number; expected: string }[];
  assert.equal(cases.length, 10);
  for (const c of cases) {
    assert.throws(() => w.Permission.parse(c.text), (e: unknown) => {
      assert.ok(e instanceof w.PermissionSyntaxError, `'${c.text}' refused with a PermissionSyntaxError`);
      assert.equal(e.position, c.position, `'${c.text}' position`);
      assert.equal(e.expected, c.expected, `'${c.text}' expected`);
      return true;
    }, `'${c.text}' parsed`);
  }
});

test("a permission map that names cond, a write of any, or tags out of order is undecodable", () => {
  const take = w.Permission.parse("write chat stamp subject,issuer").toDict();
  const withCond = { ...take, cond: { subject: "x" } };
  assert.throws(() => records.decodeRecord(dumps(withCond), w.PERMISSION));
  const any = { v: 1, verb: "write", space: "jobs", whose: "any" };
  assert.throws(() => records.decodeRecord(dumps(any), w.PERMISSION));
  const unsorted = { v: 1, verb: "write", space: "chat", whose: "own", stamp: ["subject", "issuer"] };
  assert.throws(() => records.decodeRecord(dumps(unsorted), w.PERMISSION));
  assert.equal((records.decodeRecord(dumps(take), w.PERMISSION) as { stamp: string[] }).stamp.join(","), "issuer,subject");
});

test("every book and grant vector reads as its case says (warrants_cases)", () => {
  const founders = w.readBook(bytes("warrants_role_book_cbor"));
  const verdicts: string[] = [];
  for (const c of recordCases()) {
    const wire = bytes(c.vector);
    const standing = c.signer as w.Standing;
    let got: string;
    try {
      if (c.record === "book") {
        const book = w.readBook(wire);
        assert.equal(toHex(dumps(book.dict)), toHex(wire), `${c.vector} re-encodes to its bytes`);
        assert.ok(book.verifies(), `${c.vector} verifies`);
        got = w.bookRefusalWith(book, standing, founders.officers) !== null ? "refused" : "valid";
      } else {
        const grant = w.readGrant(wire);
        assert.equal(toHex(dumps(grant.dict)), toHex(wire), `${c.vector} re-encodes to its bytes`);
        assert.ok(grant.verifies(), `${c.vector} verifies`);
        got = w.grantRefusal(grant, standing) !== null ? "refused"
          : grant.liveAt(Date.parse(c.now!)) ? "valid" : "expired";
      }
    } catch (e) {
      if (e instanceof assert.AssertionError) {
        throw e;
      }
      got = "undecodable";
    }
    assert.equal(got, c.verdict, `${c.vector}: ${c.why}`);
    verdicts.push(got);
  }
  for (const verdict of ["valid", "refused", "undecodable", "expired"]) {
    assert.ok(verdicts.includes(verdict), `the cases cover ${verdict}`);
  }
  assert.equal(founders.officers.length, 1);
  assert.equal(founders.postureOf("ledger"), "closed");
  assert.equal(founders.postureOf("unnamed"), "guarded");
  assert.deepEqual(founders.attestedOf("chat"), ["subject"]);
  assert.deepEqual([...founders.roles.keys()], ["worker", "reporter"], "roles in canonical order");
  assert.deepEqual(founders.roles.get("worker")!.grants.map((p) => p.text()), ["take jobs any", "write results own"]);
  assert.equal(w.readBook(bytes("warrants_role_book_officers_at_cap_cbor")).officers.length, w.MAX_OFFICERS);
  assert.equal(founders.delegationKeys, null, "a book without delegation keys carries no field");
  const trusting = w.readBook(bytes("warrants_role_book_delegation_keys_cbor"));
  assert.equal(trusting.delegationKeys!.length, 1);
  assert.ok(trusting.trustsDelegationKey(trusting.delegationKeys![0]!));
  assert.equal(trusting.version, 2n);
  const revoke = w.readGrant(bytes("warrants_role_grant_revoke_cbor"));
  const worker = w.readGrant(bytes("warrants_role_grant_cbor"));
  assert.ok(revoke.revokes);
  assert.equal(revoke.subject, worker.subject);
  assert.ok(w.compareGrants(revoke, worker) > 0, "the revocation is the newer grant");
  assert.ok(w.isDelegationSubject(worker.subject));
});

test("D36: every kind case covers and names as it says (warrants_cases, record kind)", () => {
  const kinds = kindCases();
  assert.equal(kinds.length, 12);
  for (const c of kinds) {
    const p = w.Permission.parse(c.permission);
    const got = w.coversKind(p, c.schemaName) ? "covered" : "not-covered";
    assert.equal(got, c.verdict, `${c.permission} on ${c.schemaName}: ${c.why}`);
    assert.equal(w.shortKind(c.schemaName), c.names ?? null, `the kind a refusal names ${c.schemaName} by`);
  }
  assert.deepEqual([...new Set(kinds.map((c) => c.verdict))].sort(), ["covered", "not-covered"]);
});

test("D36: a namespaced kind is named by its tail and the judge never throws on a kind", () => {
  const group = GOLDEN["founding_group_id"] as string;
  const founder = Identity.generate();
  const member = Identity.generate();
  const other = Identity.generate();
  const finding = "https://example.org/console#Finding";
  const chat = "https://example.org/agentspaces/a2ui/v1/ChatMessage";
  const at = Date.parse("2026-01-01T00:00:00Z");
  const now = Date.parse("2026-01-02T00:00:00Z");
  const index = new w.WarrantsIndex(group, founder.peerId);
  index.offerBook(w.signBook({ group, version: 1, issuedAt: `${at}:0:${founder.peerId}`, defaultPosture: "guarded",
    roles: { analyst: { grants: ["write findings/console#Finding own"] },
      talker: { grants: ["write lines/ChatMessage", `take lines/${chat} any`] },
      old: { grants: ["write lines/ChatMessage#v1"] } },
    spaces: { findings: { posture: "closed" }, lines: { posture: "closed" } } }, founder), now);
  const grant = (who: Identity, roles: string[]) => w.signGrant({ group, subject: w.peerSubject(who.peerId), roles,
    book: 1, version: 1, issuedAt: `${at}:0:${founder.peerId}`, notBefore: "2026-01-01T00:00:00Z",
    notAfter: "2026-01-08T00:00:00Z" }, founder);
  index.offerGrant(grant(member, ["analyst", "talker"]), now);
  index.offerGrant(grant(other, ["old"]), now);
  const m = `${member.peerId}/ts`;
  const x = `${other.peerId}/ts`;
  assert.ok(index.judge(m, w.WRITE, "findings", finding, true, {}, now).permitted);
  assert.ok(index.judge(m, w.WRITE, "lines", chat, true, {}, now).permitted);
  assert.ok(index.judge(m, w.TAKE, "lines", chat, false, {}, now).permitted, "the full name covers itself");
  const old = index.judge(x, w.WRITE, "lines", chat, true, {}, now);
  assert.ok(!old.permitted);
  assert.equal(old.reason, "kind");
  assert.ok(old.explain.startsWith("write lines/ChatMessage own needs role officer or talker"), old.explain);
  const none = index.judge(x, w.WRITE, "findings", finding, true, {}, now);
  assert.ok(!none.permitted);
  assert.ok(none.explain.startsWith("write findings/console#Finding own needs role analyst or officer"), none.explain);
  assert.ok(index.judge(x, w.WRITE, "findings", "a.b,c", true, {}, now).explain.startsWith("write findings own needs"));
  assert.ok(index.judge(x, w.WRITE, "findings", "https://example.org/app/", true, {}, now).explain
    .startsWith("write findings/https://example.org/app/ own needs"));
  const badSpace = index.judge(x, w.TAKE, "no/such space", finding, false, {}, now);
  assert.ok(!badSpace.permitted);
  assert.ok(badSpace.explain.startsWith("take no/such space/console#Finding any needs"), badSpace.explain);
  assert.equal(w.Permission.parse(`write findings/${finding}`).kind, finding);
});

test("the signer rules a steward breaks: a sensitive book, an officer grant, a self grant, and dropped officers or keys", () => {
  const sensitive = w.readBook(bytes("warrants_role_book_sensitive_by_steward_cbor"));
  assert.match(w.bookRefusalWith(sensitive, "steward", w.readBook(bytes("warrants_role_book_cbor")).officers)!, /^sensitive:/);
  assert.equal(w.bookRefusalWith(sensitive, "officer", []), null, "an officer signs any book");
  assert.match(w.grantRefusal(w.readGrant(bytes("warrants_role_grant_officer_by_steward_cbor")), "steward")!, /^officer:/);
  assert.match(w.grantRefusal(w.readGrant(bytes("warrants_role_grant_steward_self_cbor")), "steward")!, /^self:/);
  assert.match(w.grantRefusal(w.readGrant(bytes("warrants_role_grant_cbor")), "none")!, /^standing:/);
  // D23 and D25: a steward keeps the officers and the delegation keys of the book it supersedes.
  const founders = w.readBook(bytes("warrants_role_book_cbor"));
  const trusting = w.readBook(bytes("warrants_role_book_delegation_keys_cbor"));
  assert.match(w.bookRefusal(founders, "steward", trusting)!, /^delegation keys:/);
  assert.match(w.bookRefusalWith(founders, "steward", [])!, /^officers:/);
});

test("the roles hint carries the worker grant and re-encodes to the vector (warrants_roles_hint)", () => {
  const text = GOLDEN["warrants_roles_hint"] as string;
  const grants = w.readHint(text);
  assert.equal(grants.length, 1);
  assert.equal(toHex(grants[0]!.bytes), toHex(bytes("warrants_role_grant_cbor")));
  assert.equal(w.hint(grants), text);
  assert.throws(() => w.readHint(`${text}=`), /unpadded/);
  assert.throws(() => w.readHint(text.replace(/_/g, "/")), /base64url/);
  const parsed = w.parseGrants(text);
  assert.ok(parsed[0]!.verifies());
});

test("a book and a grant signed here are byte for byte the founder's vectors (Ed25519 is deterministic)", () => {
  const golden = Identity.fromPkcs8(fromHex(GOLDEN["private_key_pkcs8"] as string));
  for (const key of ["warrants_role_book_cbor", "warrants_role_book_delegation_keys_cbor", "warrants_role_book_officers_at_cap_cbor"]) {
    const book = w.readBook(bytes(key));
    assert.equal(book.issuer, golden.peerId, `${key} is the founder's`);
    const roles: { [name: string]: { say: string; grants: w.Permission[] } } = {};
    for (const [name, role] of book.roles) {
      roles[name] = { say: role.say, grants: [...role.grants] };
    }
    const spaces: { [name: string]: { posture: w.Posture; attested?: string[] } } = {};
    for (const [name, rule] of book.spaces) {
      spaces[name] = rule.attested === null ? { posture: rule.posture } : { posture: rule.posture, attested: [...rule.attested] };
    }
    const signed = w.signBook({ group: book.group, version: book.version, issuedAt: book.issuedAt,
      defaultPosture: book.defaultPosture, officers: [...book.officers].reverse(), roles, spaces,
      delegationKeys: book.delegationKeys }, golden);
    assert.equal(toHex(signed.bytes), toHex(bytes(key)), key);
  }
  for (const key of ["warrants_role_grant_cbor", "warrants_role_grant_officer_cbor", "warrants_role_grant_revoke_cbor"]) {
    const grant = w.readGrant(bytes(key));
    const signed = w.signGrant({ group: grant.group, subject: grant.subject, roles: grant.roles, book: grant.book,
      version: grant.version, issuedAt: grant.issuedAt, notBefore: grant.notBefore, notAfter: grant.notAfter }, golden);
    assert.equal(toHex(signed.bytes), toHex(bytes(key)), key);
  }
  assert.equal(w.readBook(bytes("warrants_role_book_cbor")).group, GOLDEN["founding_group_id"]);
});

test("the person grant vector decodes, verifies, re-encodes and re-signs byte for byte (warrants_role_grant_person_cbor)", () => {
  const wire = bytes("warrants_role_grant_person_cbor");
  const grant = w.readGrant(wire);
  assert.equal(toHex(dumps(grant.dict)), toHex(wire), "re-encodes to its bytes");
  assert.ok(grant.verifies());
  assert.equal(grant.subject, w.personSubject("https://idp.example.org", "ana"), "person:<sha-256 of issuer|sub>");
  assert.ok(w.isPersonSubject(grant.subject));
  assert.deepEqual([...grant.roles], ["analyst"]);
  const row = (GOLDEN["warrants_cases"] as Case[]).find((c) => c.vector === "warrants_role_grant_person_cbor");
  assert.ok(row !== undefined, "warrants_cases has the person grant's row");
  assert.equal(row.verdict, "valid");
  assert.equal(w.grantRefusal(grant, row.signer as w.Standing), null);
  assert.ok(grant.liveAt(Date.parse(row.now!)));
  const golden = Identity.fromPkcs8(fromHex(GOLDEN["private_key_pkcs8"] as string));
  const signed = w.signGrant({ group: grant.group, subject: grant.subject, roles: grant.roles, book: grant.book,
    version: grant.version, issuedAt: grant.issuedAt, notBefore: grant.notBefore, notAfter: grant.notAfter }, golden);
  assert.equal(toHex(signed.bytes), toHex(wire));
});

test("a person subject is the SHA-256 hex of issuer|sub, names custom roles only, and never rides the roles hint", () => {
  const ana = w.personSubject("https://idp.example.org", "ana");
  assert.equal(ana, `person:${createHash("sha256").update("https://idp.example.org|ana", "utf8").digest("hex")}`);
  assert.ok(ana.startsWith(w.PERSON_PREFIX));
  assert.ok(w.isSubject(ana));
  for (const bad of [ana.toUpperCase().replace("PERSON:", "person:"), ana.slice(0, -1), "person:", `${ana}0`, `Person:${ana.slice(7)}`]) {
    assert.equal(w.isPersonSubject(bad), false, bad);
    assert.equal(w.isSubject(bad), false, bad);
  }
  assert.throws(() => w.personSubject("", "ana"));
  assert.throws(() => w.personSubject("https://idp.example.org", ""));
  const golden = Identity.fromPkcs8(fromHex(GOLDEN["private_key_pkcs8"] as string));
  const person = w.readGrant(bytes("warrants_role_grant_person_cbor"));
  const fields = { group: person.group, subject: person.subject, book: person.book, version: person.version,
    issuedAt: person.issuedAt, notBefore: person.notBefore, notAfter: person.notAfter };
  for (const builtIn of w.BUILT_IN_ROLES) {
    assert.throws(() => w.signGrant({ ...fields, roles: [builtIn] }, golden), `a person grant naming ${builtIn} is undecodable`);
    assert.throws(() => w.signGrant({ ...fields, roles: ["analyst", builtIn] }, golden), `analyst and ${builtIn}`);
  }
  const worker = w.readGrant(bytes("warrants_role_grant_cbor"));
  assert.throws(() => w.hint([person]), /person/, "a hint written never carries a person grant");
  assert.throws(() => w.hint([worker, person]), /person/);
  const smuggled = toBase64Url(dumps([worker.dict, person.dict]));
  assert.throws(() => w.readHint(smuggled), /person/, "a reader refuses a hint that carries a person grant");
  assert.throws(() => w.parseGrants(smuggled));
  assert.equal(w.readHint(w.hint([worker])).length, 1);
});
