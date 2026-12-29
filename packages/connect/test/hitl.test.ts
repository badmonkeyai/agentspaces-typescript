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
 * The source gate (SPEC §6.1a conventions, v0.1.38, "A desk of people"), the port of
 * Java's `ApprovalGate` and Python's `hitl.ApprovalGate`: an operation whose card names a desk in
 * `hitl.<op>` runs only with that desk's approval, used once, for these arguments, while valid, and
 * only as the desk's own issuer decided it. An operation naming no desk runs as before.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import { Identity, MemoryNetwork, Peer, Space, Template, eq, settle } from "@agentspaces/client";
import type { wire } from "@agentspaces/client";
import { ASSET_CARD_TYPE, ASSET_INVOKE_CAPABILITY, ApprovalGate, AssetInvocation, AssetInvocationResult,
  ConnectorRuntime, DATA_QUERY_CAPABILITY, assetCard, assetCards, hitl, invoke, invokeFailed, invokeResult,
  queryResult } from "../src/index.js";
import type { AssetProvider, StringMap } from "../src/index.js";

type Dict = wire.Dict;
const GROUP = "zHitlGroup";
const sleep = (millis: number) => new Promise((resolve) => setTimeout(resolve, millis));

async function until(check: () => boolean, maxMillis = 5_000): Promise<void> {
  const deadline = Date.now() + maxMillis;
  while (!check() && Date.now() < deadline) {
    await settle(2);
    await sleep(20);
  }
  assert.ok(check(), "the condition held in time");
}

/** A claims table whose `pay` names the desk and whose `close` names none. */
function claims(deskRef: string): AssetProvider & { ran: string[] } {
  const ran: string[] = [];
  return {
    ran,
    describeAssets: (group, issuer, now) => [assetCard(group, issuer, now, "PT15M", "claims", "mem://claims", "Claims",
      "com.example.Claim#v1", "PT5M", {}, { mode: "read-only,invoke", query: DATA_QUERY_CAPABILITY,
        invoke: ASSET_INVOKE_CAPABILITY, "invoke-ops": "pay,close", "effects.pay": "write", "hitl.pay": deskRef })],
    query: () => queryResult([]),
    invoke: (_asset, operation, params, invocationId) => {
      ran.push(`${operation}:${invocationId}`);
      return invokeResult({ paid: params["amount"] ?? "" });
    },
  };
}

function deskCard(issuer: string, now: number): StringMap & Record<string, unknown> {
  return assetCard(GROUP, issuer, now, "PT15M", "claims-desk", "mem://desk", "Claims desk", "hitl:approval", "PT1M", {},
    { "invoke-ops": "ask,status,cancel,pending,decide", "decide-within": "PT2H" }) as never;
}

/** The desk's decision on the ask `approval`, bound to the call of `pay` with `params`. */
function decide(space: Space, approval: string, verdict: string, params: StringMap, validUntil: string | null = null): void {
  const call = new AssetInvocation("claims", "pay", params, "any");
  const result: StringMap = { verdict, by: "ada", argsHash: hitl.callHash(call), decidedAt: new Date().toISOString() };
  if (validUntil !== null) {
    result["validUntil"] = validUntil;
  }
  space.write(new AssetInvocationResult(approval, "claims-desk", "ask", true, result, null), "1h");
}

test("an operation with a desk runs only with its approval, once, for its arguments (r3 P1)", async () => {
  const net = new MemoryNetwork();
  const hub = new Peer(Identity.generate(), GROUP);
  hub.endpoints.push({ transport: "mem", address: "hub:1", priority: 0 });
  const closeListener = await net.listen("hub:1", (channel) => hub.acceptChannel(channel));
  const deskPeer = new Peer(Identity.generate(), GROUP);
  const agent = new Peer(Identity.generate(), GROUP);
  const desk = deskCard(deskPeer.identity.peerId, deskPeer.now());
  const provider = claims(String(desk["id"]));
  const gate = new ApprovalGate(() => assetCards(hub), (d) => new Space(hub, hitl.spaceOf(d), null, "gate"));
  const lines: string[] = [];
  const runtime = new ConnectorRuntime(hub, provider, { connectorName: "ts-claims", pollTimeout: 200, approvalGate: gate,
    log: (line) => lines.push(line) });
  hub.pullAds();
  runtime.start();
  for (const member of [deskPeer, agent]) {
    member.registerDialer(net.dialer());
    await member.connectAny([{ host: "hub", port: 1, scheme: "mem" }]);
    member.pullSpace("data");
    member.pullAds();
  }
  deskPeer.publishAd(ASSET_CARD_TYPE, desk);
  try {
    await until(() => assetCards(agent, "claims").length === 1 && assetCards(hub, "claims-desk").length === 1);
    const card = assetCards(agent, "claims")[0]!;
    assert.equal((card["access"] as StringMap)["hitl.pay"], desk["id"]);
    const space = new Space(agent, "data", null, "planner");
    const deskSpace = new Space(deskPeer, "data", null, "desk");
    const pay = { claim: "C-7", amount: "120.00" };
    const call = async (params: StringMap) => {
      const r = await invoke(space, card, "pay", params, { timeoutMillis: 15_000 });
      assert.ok(r !== null, "the connector answered");
      return r;
    };

    const without = await call(pay);
    assert.equal(without.ok, false);
    assert.equal(without.error, "approval-required");
    assert.equal(without.result["rule"], "hitl.pay");
    assert.match(without.result["detail"]!, /pass approval=<its invocation id>/);
    assert.ok(lines.some((l) => /refused: approval-required \(rule hitl\.pay, \d+\.\d\d ms\)/.test(l)),
      "the refusal's trace line names the rule and the time it took");
    assert.equal((await call({ ...pay, approval: "ask-1" })).error, "approval-pending");

    decide(deskSpace, "ask-1", "approved", pay);
    await until(() => hitl.decided(new Space(hub, "data"), deskPeer.identity.peerId, "ask-1") !== null);
    const paid = await call({ ...pay, approval: "ask-1" });
    assert.equal(paid.ok, true, JSON.stringify(paid.result));
    assert.deepEqual(paid.result, { paid: "120.00" });
    assert.equal(provider.ran.length, 1, "the approved call ran once");
    assert.equal((await call({ ...pay, approval: "ask-1" })).error, "approval-used", "one approval runs one call");

    decide(deskSpace, "ask-2", "approved", pay);
    decide(deskSpace, "ask-3", "rejected", pay);
    decide(deskSpace, "ask-4", "approved", pay, "2020-01-01T00:00:00Z");
    // another writer's "decision" is not the desk's
    new Space(agent, "data", null, "forger").write(new AssetInvocationResult("ask-5", "claims-desk", "ask", true,
      { verdict: "approved", argsHash: hitl.callHash(new AssetInvocation("claims", "pay", pay, "x")) }, null), "1h");
    await until(() => ["ask-2", "ask-3", "ask-4"].every((id) =>
      hitl.decided(new Space(hub, "data"), deskPeer.identity.peerId, id) !== null)
      && new Space(hub, "data").entries(new Template<Dict>(AssetInvocationResult.schema,
        { invocationId: eq("ask-5") })).length === 1);
    assert.equal((await call({ ...pay, amount: "99.00", approval: "ask-2" })).error, "approval-mismatch");
    const refused = await call({ ...pay, approval: "ask-3" });
    assert.equal(refused.error, "approval-refused");
    assert.match(refused.result["detail"]!, /decided rejected/);
    const expired = await call({ ...pay, approval: "ask-4" });
    assert.equal(expired.error, "approval-expired");
    assert.match(expired.result["detail"]!, /valid until 2020-01-01T00:00:00Z/);
    assert.equal((await call({ ...pay, approval: "ask-5" })).error, "approval-pending", "only the desk's issuer decides");
    assert.equal(provider.ran.length, 1, "no refused call reached the provider");

    // close names no desk: it runs without an approval
    const closed = await invoke(space, card, "close", { claim: "C-7" }, { timeoutMillis: 15_000 });
    assert.equal(closed?.ok, true);
    assert.equal(provider.ran.length, 2);
    assert.equal(runtime.refused, 7);
  } finally {
    await runtime.close();
    closeListener();
    for (const p of [hub, deskPeer, agent]) {
      p.close();
    }
  }
});

test("a pending approval is judged again on a retry under the same id and runs once (srad/replica-caught-up.md §20)",
  async () => {
  const net = new MemoryNetwork();
  const hub = new Peer(Identity.generate(), GROUP);
  hub.endpoints.push({ transport: "mem", address: "hub:2", priority: 0 });
  const closeListener = await net.listen("hub:2", (channel) => hub.acceptChannel(channel));
  const deskPeer = new Peer(Identity.generate(), GROUP);
  const agent = new Peer(Identity.generate(), GROUP);
  const desk = deskCard(deskPeer.identity.peerId, deskPeer.now());
  const provider = claims(String(desk["id"]));
  const gate = new ApprovalGate(() => assetCards(hub), (d) => new Space(hub, hitl.spaceOf(d), null, "gate"));
  const runtime = new ConnectorRuntime(hub, provider, { connectorName: "ts-claims", pollTimeout: 200, approvalGate: gate,
    log: () => undefined });
  hub.pullAds();
  runtime.start();
  for (const member of [deskPeer, agent]) {
    member.registerDialer(net.dialer());
    await member.connectAny([{ host: "hub", port: 2, scheme: "mem" }]);
    member.pullSpace("data");
    member.pullAds();
  }
  deskPeer.publishAd(ASSET_CARD_TYPE, desk);
  try {
    await until(() => assetCards(agent, "claims").length === 1 && assetCards(hub, "claims-desk").length === 1);
    const card = assetCards(agent, "claims")[0]!;
    const space = new Space(agent, "data", null, "feed");
    const pay = { claim: "C-8", amount: "40.00", approval: "ask-1" };
    // the feed retries an approved write under one id, <ask>-approved
    const retryId = "ask-1-approved";
    const first = await invoke(space, card, "pay", pay, { timeoutMillis: 15_000, invocationId: retryId });
    assert.equal(first?.error, "approval-pending");

    decide(new Space(deskPeer, "data", null, "desk"), "ask-1", "approved", pay);
    await until(() => hitl.decided(new Space(hub, "data"), deskPeer.identity.peerId, "ask-1") !== null);
    space.write(new AssetInvocation("claims", "pay", pay, retryId), "5m");
    await until(() => provider.ran.length === 1, 15_000);
    assert.deepEqual(provider.ran, [`pay:${retryId}`], "the retry was judged again and ran");
    assert.equal(runtime.repeated, 0, "the pending refusal was not remembered");

    space.write(new AssetInvocation("claims", "pay", pay, retryId), "5m");
    await until(() => runtime.repeated === 1, 15_000);
    assert.equal(provider.ran.length, 1, "a run result is remembered: the approval ran once");

    const used = await invoke(space, card, "pay", pay, { timeoutMillis: 15_000, invocationId: "ask-1-again" });
    assert.equal(used?.error, "approval-used");
    space.write(new AssetInvocation("claims", "pay", pay, "ask-1-again"), "5m");
    await until(() => runtime.repeated === 2, 15_000);
    assert.equal(provider.ran.length, 1, "a used refusal is still remembered");
  } finally {
    await runtime.close();
    closeListener();
    for (const p of [hub, deskPeer, agent]) {
      p.close();
    }
  }
});

test("an approval is given back when the provider's answer is not final, and a final one uses it once", async () => {
  // Owner approved 2026-12-28: an approved write resent under <ask>-approved whose provider answered `unavailable` ran
  // nothing, so the gate gives the approval back and the resend runs on it, once. Before, the gate had used the approval
  // up before the provider ran, and the resend was refused approval-used.
  const net = new MemoryNetwork();
  const hub = new Peer(Identity.generate(), GROUP);
  hub.endpoints.push({ transport: "mem", address: "hub:3", priority: 0 });
  const closeListener = await net.listen("hub:3", (channel) => hub.acceptChannel(channel));
  const deskPeer = new Peer(Identity.generate(), GROUP);
  const agent = new Peer(Identity.generate(), GROUP);
  const desk = deskCard(deskPeer.identity.peerId, deskPeer.now());
  const base = claims(String(desk["id"]));
  let ready = false;
  const provider: AssetProvider & { ran: string[] } = { ...base, invoke: (asset, operation, params, invocationId) => {
    if (params["claim"] === "BAD") {
      base.ran.push(`failed:${invocationId}`);
      return invokeFailed("target-error", "target", "the claim is closed");
    }
    if (!ready) {
      base.ran.push(`unavailable:${invocationId}`);
      return invokeFailed("unavailable", "provider", "the replica is still catching up");
    }
    return base.invoke!(asset, operation, params, invocationId);
  } };
  const gate = new ApprovalGate(() => assetCards(hub), (d) => new Space(hub, hitl.spaceOf(d), null, "gate"));
  const runtime = new ConnectorRuntime(hub, provider, { connectorName: "ts-claims", pollTimeout: 200, approvalGate: gate,
    log: () => undefined });
  hub.pullAds();
  runtime.start();
  for (const member of [deskPeer, agent]) {
    member.registerDialer(net.dialer());
    await member.connectAny([{ host: "hub", port: 3, scheme: "mem" }]);
    member.pullSpace("data");
    member.pullAds();
  }
  deskPeer.publishAd(ASSET_CARD_TYPE, desk);
  try {
    await until(() => assetCards(agent, "claims").length === 1 && assetCards(hub, "claims-desk").length === 1);
    const card = assetCards(agent, "claims")[0]!;
    const space = new Space(agent, "data", null, "feed");
    const deskSpace = new Space(deskPeer, "data", null, "desk");
    const pay = { claim: "C-9", amount: "40.00", approval: "ask-1" };
    const bad = { claim: "BAD", amount: "5.00", approval: "ask-2" };
    decide(deskSpace, "ask-1", "approved", pay);
    decide(deskSpace, "ask-2", "approved", bad);
    await until(() => ["ask-1", "ask-2"].every((id) =>
      hitl.decided(new Space(hub, "data"), deskPeer.identity.peerId, id) !== null));
    const results = (id: string) => new Space(agent, "data").entries(new Template<Dict>(AssetInvocationResult.schema,
      { invocationId: eq(id) })).map((e) => AssetInvocationResult.from(e.value));

    const retryId = "ask-1-approved";
    const first = await invoke(space, card, "pay", pay, { timeoutMillis: 15_000, invocationId: retryId });
    assert.equal(first?.error, "unavailable");
    ready = true;
    space.write(new AssetInvocation("claims", "pay", pay, retryId), "5m");
    await until(() => results(retryId).some((r) => r.error !== "unavailable"), 15_000);
    const resent = results(retryId).find((r) => r.error !== "unavailable")!;
    assert.equal(resent.ok, true, `the resend runs on the approval given back: ${resent.error} ${JSON.stringify(resent.result)}`);
    assert.deepEqual(provider.ran, [`unavailable:${retryId}`, `pay:${retryId}`], "the write landed once");
    const again = await invoke(space, card, "pay", pay, { timeoutMillis: 15_000, invocationId: "ask-1-again" });
    assert.equal(again?.error, "approval-used", "the run used the approval");

    const failed = await invoke(space, card, "pay", bad, { timeoutMillis: 15_000, invocationId: "ask-2-approved" });
    assert.equal(failed?.error, "target-error");
    const reused = await invoke(space, card, "pay", bad, { timeoutMillis: 15_000, invocationId: "ask-2-again" });
    assert.equal(reused?.error, "approval-used", "a final error used the approval once");
    assert.equal(provider.ran.length, 3);
  } finally {
    await runtime.close();
    closeListener();
    for (const p of [hub, deskPeer, agent]) {
      p.close();
    }
  }
});

test("desks resolve as Java's HitlClient.resolve does, and the arguments' hash is Java's", () => {
  const deskIssuer = Identity.generate().peerId;
  const desk = deskCard(deskIssuer, Date.now());
  const cards = () => [desk];
  assert.equal(hitl.resolve("#claims-desk", cards()).refusal,
    "the group is open, so anyone could offer #claims-desk; pin the desk's card id");
  assert.equal(hitl.resolve("#claims-desk", cards(), "CLOSED").desk?.["id"], desk["id"]);
  const pinned = new hitl.Trust(new Set([deskIssuer]));
  assert.equal(hitl.resolve("#claims-desk", cards(), "OPEN", pinned).desk?.["id"], desk["id"]);
  assert.equal(hitl.resolve("#nobody", cards(), "OPEN", pinned).refusal, "no live desk named #nobody");
  assert.equal(hitl.resolve(String(desk["id"]), cards()).desk?.["id"], desk["id"]);
  assert.equal(hitl.required({ access: { "hitl.pay": "chat" } }, "pay"), null, "a step, not a desk");
  assert.equal(hitl.required({ access: { "hitl.pay": "#claims-desk" } }, "pay"), "#claims-desk");
  // sorted keys (UTF-16 order, as Java's TreeMap), approval left out, Java's escapes
  assert.equal(hitl.argumentsOf({ b: "2", a: "1\n", approval: "x", Z: "\u0001" }), '{"Z":"\\u0001","a":"1\\n","b":"2"}');
  assert.equal(hitl.argumentsOf({ arguments: "{\"whole\":1}", a: "1" }), "{\"whole\":1}");
  assert.equal(hitl.argsHash("claims#pay", "{}"), createHash("sha256").update("claims#pay#{}").digest("hex"));
  // the ask: the arguments' hash binds the decision, and the desk's decide-within caps the wait
  const ask = hitl.ask(desk, { action: "claims#pay", arguments: "{\"amount\":\"120.00\"}", question: "Pay C-7?",
    requester: "planner", within: "PT8H" });
  assert.equal(ask.operation, "ask");
  assert.equal(ask.asset, "claims-desk");
  assert.equal(ask.params["argsHash"], hitl.argsHash("claims#pay", "{\"amount\":\"120.00\"}"));
  assert.equal(ask.params["within"], "PT2H");
  assert.equal(hitl.ask(desk, { action: "a#b", question: "q", within: "PT1H" }).params["within"], "PT1H");
  assert.match(ask.invocationId, /^[0-9a-f-]{36}$/);
});

test("the gate's own rules, without a network: used approvals lapse past their validity", () => {
  let now = Date.parse("2026-12-15T10:00:00Z");
  const deskIssuer = Identity.generate().peerId;
  const desk = deskCard(deskIssuer, now);
  const pay = { amount: "1" };
  const decision = new AssetInvocationResult("ask-9", "claims-desk", "ask", true, { verdict: "amended",
    argsHash: hitl.callHash(new AssetInvocation("claims", "pay", pay, "x")), decidedAt: "2026-12-15T09:59:00Z",
    validUntil: "2026-12-15T10:30:00Z" }, null);
  const space = { entries: () => [{ issuer: `${deskIssuer}/desk`, value: { ...decision } }] } as unknown as Space;
  const gate = new ApprovalGate(() => [desk], () => space, () => "OPEN", new hitl.Trust(), () => now);
  const card = { access: { "hitl.pay": String(desk["id"]) } };
  const callOf = (id: string) => new AssetInvocation("claims", "pay", { ...pay, approval: "ask-9" }, id);
  assert.equal(gate.refusal(card, callOf("i-1")), null, "amended approves");
  assert.match(gate.refusal(card, callOf("i-2"))!, /^approval-used:/);
  now = Date.parse("2026-12-15T10:31:00Z");
  assert.match(gate.refusal(card, callOf("i-3"))!, /^approval-used:/, "remembered five minutes past its validity");
  now = Date.parse("2026-12-15T10:36:00Z");
  assert.match(gate.refusal(card, callOf("i-4"))!, /^approval-expired: the approval was valid until 2026-12-15T10:30:00Z/);
  assert.equal(gate.refusal({ access: {} }, callOf("i-5")), null, "no desk named, no gate");
});
