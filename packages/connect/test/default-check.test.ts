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
 * The default digest check and the conflict state (SPEC §6.1a, "Resolving and trust"; Java's conflict
 * and digest-reuse rules, ported). `DataQueryClient.items` through a card checks a typed result with `SchemaCards.check` by default: a result
 * whose digest no verified schema card publishes is refused, an item that fails its schema is left out, and
 * `{ check: false }` (or `checkSchemas: false`) opts out. `SchemaCards` counts the digests of the cards live now whose
 * documents verify, so a conflict clears once the stale card lapses, and an unreadable card raises none. No timers of
 * its own: the in-memory network settles, and the conflict tests list cards by hand.
 */

import assert from "node:assert/strict";
import test from "node:test";

import { Identity, MemoryNetwork, Peer, settle } from "@agentspaces/client";
import type { wire } from "@agentspaces/client";
import { ConnectorHost, DataQueryClient, DataResult, Item, Schema, SchemaCard, SchemaCards, SchemaRef, TypedProvider,
  UNTRUSTED_RESULT, assetCards, canonicalJson, schemaDigest } from "../src/index.js";
import type { Cards } from "../src/index.js";

type Dict = wire.Dict;
const GROUP = "zTsSchemaDefaultCheck";
const ORDER: Dict = { "$id": "urn:example:Order", type: "object", required: ["id", "qty"],
  properties: { id: { type: "string" }, qty: { type: "integer" } } };
const ORDER_ALT: Dict = { ...ORDER, required: ["id"] };
const ROWS: Dict[] = [{ id: "1", qty: 2 }, { id: "2", qty: 5 }];

async function settled(check: () => boolean, turns = 400): Promise<void> {
  for (let i = 0; i < turns && !check(); i++) {
    await settle(2);
  }
  assert.ok(check(), "the condition held");
}

/** A hub hosting `orders` (whose card declares `conformsTo`) and its honest schema card, and one reader. */
async function hosted(conformsTo: SchemaRef, rows: Dict[], name: string,
                      body: (reader: Peer, card: Dict, order: Schema) => Promise<void>): Promise<void> {
  const net = new MemoryNetwork();
  const hub = new Peer(Identity.generate(), GROUP);
  hub.endpoints.push({ transport: "mem", address: "hub:1", priority: 0 });
  const closeListener = await net.listen("hub:1", (channel) => hub.acceptChannel(channel));
  const order = new Schema("Order", new SchemaRef("urn:example:Order", "1", ""), ORDER, ["id"]);
  const provider = new TypedProvider([{ asset: "orders", conformsTo: [conformsTo],
    items: () => rows.map((r) => new Item(String(r["id"]), "", null, false, { ...r })) }], [order]);
  const host = new ConnectorHost(hub, provider, { connectorName: name, pollTimeout: 300 }).start();
  const reader = new Peer(Identity.generate(), GROUP);
  reader.registerDialer(net.dialer());
  await reader.connectAny([{ host: "hub", port: 1, scheme: "mem" }]);
  reader.pullSpace("data");
  reader.pullAds();
  try {
    await settled(() => assetCards(reader, "orders").length === 1
      && assetCards(reader).filter((c) => SchemaCard.of(c) !== null).length === 1);
    await body(reader, assetCards(reader, "orders")[0]!, order);
  } finally {
    await host.close();
    closeListener();
    hub.close();
    reader.close();
  }
}

test("a forged digest is refused by default and the opt-out lets it through", async () => {
  // the data card pins (and the answer names) a digest the published schema card does not have
  const forged = new SchemaRef("urn:example:Order", "1", schemaDigest(ORDER_ALT));
  await hosted(forged, ROWS, "ts-forged", async (reader, card, order) => {
    const client = new DataQueryClient(reader, { requester: "analyst" });
    const refused = (await client.items(card, {}, "10s"))!;
    assert.deepEqual(refused.result.items, []);
    assert.equal(refused.result.errorCode, UNTRUSTED_RESULT);
    assert.ok(refused.result.error!.startsWith("the result of orders does not hold: "));
    assert.ok(refused.result.error!.includes(order.ref.digest), "the finding names the published digest");
    assert.deepEqual(refused.findings!.filter((f) => f.kind !== "unresolved").map((f) => f.kind), ["digest"]);
    assert.ok(refused.writer!.startsWith(String(card["issuer"])));

    const opted = (await client.items(card, {}, "10s", null, { check: false }))!;
    assert.deepEqual(opted.result.items.map((i) => i.key), ["1", "2"]);
    assert.equal(opted.findings, undefined);
    const unchecked = (await new DataQueryClient(reader, { requester: "trusting", checkSchemas: false })
      .items(card, {}, "10s"))!;
    assert.deepEqual(unchecked.result.items.map((i) => i.key), ["1", "2"]);
  });
});

test("an item that fails its schema is left out with a finding, and a clean result stands", async () => {
  const honest = new SchemaRef("urn:example:Order", "1", schemaDigest(ORDER));
  await hosted(honest, [...ROWS, { id: "9", qty: "many" }], "ts-items", async (reader, card) => {
    const client = new DataQueryClient(reader, { requester: "analyst" });
    const fetched = (await client.items(card, {}, "10s"))!;
    assert.equal(fetched.result.errorCode, "");
    assert.equal(fetched.result.error, null);
    assert.deepEqual(fetched.result.items.map((i) => i.key), ["1", "2"], "the failing item is left out");
    assert.deepEqual(fetched.findings!.map((f) => [f.kind, f.key]), [["schema", "9"]]);
    const grouped = (await client.items(card, { groupBy: "qty" }, "10s"))!;
    assert.deepEqual(grouped.findings, [], "an aggregate's items are not checked as records");
  });
});

/** Cards listed by hand: `live` is what the group holds now (a card that lapsed is removed). */
function listed(...cards: Dict[]): Cards & { live: Dict[] } {
  const live = [...cards];
  const local = (shape: string): Dict[] => live.filter((c) => c["shape"] === shape);
  return { live, local, remote: async (shape) => local(shape) };
}

function cardOf(issuer: string, schema: Dict, name = "Order", iri = "urn:example:Order"): Dict {
  return SchemaCard.card({ group: "zG", issuer, nowMillis: 0, ttlSeconds: 3600, name,
    ref: new SchemaRef(iri, "1", schemaDigest(schema)) });
}

test("a conflict clears once the stale card lapses and is reported again if it returns", async () => {
  const a = cardOf("zA", ORDER);
  const b = cardOf("zB", ORDER_ALT);
  const documents: Record<string, string> = { zA: canonicalJson(ORDER), zB: canonicalJson(ORDER_ALT) };
  const cards = listed(a, b);
  const resolver = new SchemaCards(cards, { querier: async (card) => documents[String(card["issuer"])] ?? null });
  const unnamed = new SchemaRef("urn:example:Order", "1", "");
  const conflicts = (): number => resolver.findings().filter((f) => f.kind === "conflict").length;
  assert.equal(await resolver.resolve(unnamed), null);
  assert.equal(await resolver.resolve(unnamed), null);
  assert.equal(conflicts(), 1, "reported once while it stands");

  cards.live.splice(cards.live.indexOf(b), 1);   // the stale card's lease lapsed
  const resolved = await resolver.resolve(unnamed);
  assert.equal(resolved?.card.card["issuer"], "zA", "the conflict cleared");

  cards.live.push(b);   // it comes back
  assert.equal(await resolver.resolve(unnamed), null);
  assert.equal(conflicts(), 2, "reported again");
});

test("a card that does not verify raises no conflict, and a result naming its digest does not hold", async () => {
  const a = cardOf("zA", ORDER);
  const unreadable = cardOf("zC", ORDER_ALT);
  const resolver = new SchemaCards(listed(a, unreadable),
    { querier: async (card) => String(card["issuer"]) === "zA" ? canonicalJson(ORDER) : null });
  const resolved = await resolver.resolve(new SchemaRef("urn:example:Order", "1", ""));
  assert.equal(resolved?.card.card["issuer"], "zA");
  assert.ok(!resolver.findings().some((f) => f.kind === "conflict"));
  const forged = new DataResult("h", "orders", [], null, "s", new SchemaRef("urn:example:Order", "1", schemaDigest(ORDER_ALT)),
    [new Item("1", "", null, false, { id: "1", qty: 1 })], null, null, "");
  assert.deepEqual((await resolver.check(forged)).map((f) => f.kind), ["digest"]);
});

test("a digest verified for one IRI is not reused for another", async () => {
  const first = cardOf("zA", ORDER);
  const other = cardOf("zA", ORDER, "Invoice", "urn:example:Invoice");
  const resolver = new SchemaCards(listed(first, other),
    { querier: async (card) => String(card["asset"]).includes("Order") ? canonicalJson(ORDER) : null });
  assert.ok(await resolver.verify(first) !== null);
  assert.equal(await resolver.verify(other), null, "the Invoice card's own document was never read");
});
