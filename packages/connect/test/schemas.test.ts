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
 * Data cards and schema cards from TypeScript (srad/a2ui-remix.md §6.3.5, §6.3.6 L5, §10.21):
 * the views parse as Java's do, `accepts` names a schema and moves the hash, the renderings are the
 * bytes Java writes (`test/vectors/`, written by `SchemaRenderings` and `SchemaCards.digest` of
 * agentspaces-connect-core 0.8.0 over `claim.schema.json`), and over in-memory peers a TypeScript
 * `ConnectorHost` serves a typed asset of two schemas and their schema cards while a reader chooses a
 * schema, is refused an unlisted one, resolves and verifies the cards by query, and checks results with
 * the `not-declared`, `digest`, `unresolved` and aggregate rules. The cross-language proof against Java
 * is agentspaces-connect-core's `SchemaCardsCrossLanguageTest`. No sleeps: waits settle the in-memory
 * network, and every query waits on the space.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { Identity, MemoryNetwork, Peer, settle } from "@agentspaces/client";
import type { wire } from "@agentspaces/client";
import { CANONICAL, ConnectorHost, DataCard, DataQueryClient, DataResult, Item, JSON_LD, MALLI, Schema, SchemaCard,
  SchemaCards, SchemaRef, SchemaServer, TypedProvider, acceptedSchema, aggregate, assetCards, canonicalHash,
  canonicalJson, checkValue, edn, formatConformsTo, javaDouble, jsonLd, malli, parseConformsTo, peerCards, querierOf,
  schemaDigest, textDigest, valuesOf } from "../src/index.js";
import { ConnectorRuntime } from "../src/index.js";
import type { AssetProvider, StringMap } from "../src/index.js";

type Dict = wire.Dict;
const here = dirname(fileURLToPath(import.meta.url));
const vector = (name: string): string => readFileSync(join(here, "..", "..", "test", "vectors", name), "utf-8");
const GROUP = "zTsSchemaCards";

const ORDER: Dict = { "$id": "urn:example:Order", type: "object", additionalProperties: false, required: ["id", "qty"],
  properties: { id: { type: "string" }, qty: { type: "integer", minimum: 0 }, status: { enum: ["open", "shipped"] },
    placed: { type: "string", format: "date" } } };
const ORDER_V2: Dict = { "$id": "urn:example:OrderV2", type: "object", required: ["id", "quantity"],
  properties: { id: { type: "string" }, quantity: { type: "integer" } } };
const ROWS = [{ id: "1", qty: 2, status: "open", placed: "2026-12-01", region: "eu" },
  { id: "2", qty: 5, status: "shipped", placed: "2026-12-03", region: "us" },
  { id: "3", qty: 1, status: "open", placed: "2026-12-04", region: "eu" }];

function orderSchemas(): [Schema, Schema] {
  return [new Schema("Order", new SchemaRef("urn:example:Order", "1", ""), ORDER, ["id"], "An order"),
    new Schema("OrderV2", new SchemaRef("urn:example:OrderV2", "2", ""), ORDER_V2, ["id"])];
}

function itemsIn(parameters: StringMap, schema: SchemaRef): Item[] | null {
  const rows = ROWS.filter((r) => (parameters["region"] ?? r.region) === r.region);
  if (schema.iri === "urn:example:Order") {
    return rows.map((r) => new Item(r.id, "r1", null, false, { id: r.id, qty: r.qty, status: r.status, placed: r.placed }));
  }
  if (schema.iri === "urn:example:OrderV2") {
    return rows.map((r) => new Item(r.id, "", null, false, { id: r.id, quantity: r.qty }));
  }
  return null;
}

/** Settles the in-memory network until `check` holds; a bounded number of turns, no timers of its own. */
async function settled(check: () => boolean, turns = 400): Promise<void> {
  for (let i = 0; i < turns && !check(); i++) {
    await settle(2);
  }
  assert.ok(check(), "the condition held");
}

// ------------------------------------------------------------ the views

test("conformsTo parses and writes as Java's DataCard does", () => {
  const refs = parseConformsTo(" urn:a@1#sha256:AB12 , https://x.example/s#Thing@2,,urn:b, urn:c@v@3 ");
  assert.deepEqual(refs.map((r) => [r.iri, r.version, r.digest]), [["urn:a", "1", "sha256:AB12"],
    ["https://x.example/s#Thing", "2", ""], ["urn:b", "", ""], ["urn:c@v", "3", ""]]);
  assert.equal(formatConformsTo(refs), "urn:a@1#sha256:AB12,https://x.example/s#Thing@2,urn:b,urn:c@v@3");
  assert.deepEqual(parseConformsTo("https://x.example/a@b/c#frag").map((r) => r.iri), ["https://x.example/a@b/c#frag"]);
  const access = DataCard.declare({}, [new SchemaRef("urn:a", "1", "sha256:ab"), new SchemaRef("", "x", "")]);
  assert.deepEqual(access, { results: "items", conformsTo: "urn:a@1#sha256:ab" });
  const view = DataCard.of({ issuer: "zP", asset: "orders", access });
  assert.ok(view.typed && view.conforms("urn:a@1") && !view.conforms("urn:a@2"));
  assert.notEqual(view.declared(new SchemaRef("urn:a", "1", "sha256:ab")), null);
  assert.equal(view.declared(new SchemaRef("urn:a", "1", "sha256:cd")), null, "a pinned digest must match");
});

test("a schema card carries its issuer in its id and refuses to be unreadable", () => {
  const ref = new SchemaRef("urn:example:Order", "1", schemaDigest(ORDER));
  const card = SchemaCard.card({ group: "zG", issuer: "zIssuer", nowMillis: 1_765_000_000_123, ttlSeconds: 3600,
    name: "Order", ref, renderings: [MALLI, CANONICAL], identity: ["id"] });
  assert.equal(card["id"], "aspace://zG/asset/schema.Order@1~zIssuer");
  assert.equal(card["asset"], "schema.Order@1~zIssuer");
  assert.equal(card["shape"], "schema:urn:example:Order@1");
  assert.equal(card["ttl"], "PT1H");
  assert.equal(card["issued"], "2025-12-06T05:46:40Z");
  const access = card["access"] as StringMap;
  assert.equal(access["renderings"], `${CANONICAL},${MALLI}`);
  assert.equal(access["parameters"], "format");
  const view = SchemaCard.of(card)!;
  assert.deepEqual([view.iri, view.version, view.digest, view.servedByQuery, view.bundled],
    ["urn:example:Order", "1", ref.digest, true, false]);
  assert.equal(SchemaCard.of({ access: { kind: "schema" }, shape: "orders" }), null);
  assert.throws(() => SchemaCard.card({ group: "zG", issuer: "zI", nowMillis: 0, ttlSeconds: 60, name: "Order", ref,
    query: false }), /neither a query nor a bundle root/);
});

test("accepts names one schema and the hash covers it", () => {
  const named = acceptedSchema(["items", "schema:urn:c@v@3"])!;
  assert.deepEqual([named.iri, named.version, named.digest], ["urn:c@v", "3", ""]);
  assert.equal(acceptedSchema(["items"]), null);
  assert.throws(() => acceptedSchema(["schema:urn:a@1", "schema:urn:b@1"]), /two schemas/);
  assert.throws(() => acceptedSchema(["schema:urn:a"]), /not schema:<iri>@<version>/);
  assert.notEqual(canonicalHash("orders", { region: "eu" }, ["items", "schema:urn:a@1"]),
    canonicalHash("orders", { region: "eu" }, ["items"]));
});

// ------------------------------------------------------- Java's bytes

test("the renderings and the digest are the bytes Java writes", () => {
  const schema = JSON.parse(vector("claim.schema.json")) as Dict;
  assert.equal(schemaDigest(schema), vector("claim.digest"));
  assert.equal(malli(schema), vector("claim.malli.expected"));
  assert.equal(jsonLd(schema), vector("claim.jsonld.expected"));
  assert.equal(javaDouble(1e10), "1.0E10");
  assert.equal(javaDouble(0.001), "0.001");
  assert.equal(javaDouble(12345678), "1.2345678E7");
  assert.equal(edn({ min: 0, max: 2.5e-7 }), "{:min 0, :max 2.5e-7}"); // an integral JS number is written as an integer
  assert.throws(() => malli({ type: "object", properties: { x: { oneOf: [] } } }), /Malli: #\/properties\/x uses oneOf/);
  assert.throws(() => jsonLd({ type: "object" }), /no \$id/);
});

test("items are checked against the schema subset Java checks", () => {
  const problems: string[] = [];
  checkValue(ORDER, { id: 7, qty: true, status: "lost", placed: "2026-13-40" }, "", problems);
  assert.deepEqual(problems, ["id is not string", "qty is not integer", "status is not one of [open, shipped]",
    "placed is not a date: 2026-13-40"]);
  const clean: string[] = [];
  checkValue(ORDER, { id: "1", qty: 2, status: "open", placed: "2026-12-01" }, "", clean);
  assert.deepEqual(clean, []);
  for (const [format, good, bad] of [["date-time", "2026-12-14T09:30:00Z", "2026-12-14 09:30"],
    ["time", "09:30:00+01:00", "9:30"], ["decimal", "120.50", "1_000"]] as const) {
    const ok: string[] = [];
    const ko: string[] = [];
    checkValue({ format }, good, "f", ok);
    checkValue({ format }, bad, "f", ko);
    assert.deepEqual([ok.length, ko.length], [0, 1], format);
  }
});

test("a forged answer, a bundle and an unknown canonical form", async () => {
  const ref = new SchemaRef("urn:example:Order", "1", schemaDigest(ORDER));
  const card = SchemaCard.card({ group: "zG", issuer: "zIssuer", nowMillis: 0, ttlSeconds: 3600, name: "Order", ref });
  const none = { local: () => [], remote: async () => [] };
  const forged = new SchemaCards(none, { querier: async () => canonicalJson({ ...ORDER, required: [] }) });
  assert.equal(await forged.verify(card), null);
  assert.equal(forged.findings().at(-1)!.kind, "digest");
  const honest = new SchemaCards(none, { querier: async () => canonicalJson(ORDER) });
  const resolved = (await honest.verify(card))!;
  assert.ok(resolved.checks);
  // Parquet and Turtle stay Java's (srad/a2ui-remix.md §6.8)
  const parquet = "application/vnd.apache.parquet.schema";
  const parquetCard = SchemaCard.card({ group: "zG", issuer: "zI", nowMillis: 0, ttlSeconds: 60, name: "Order",
    ref: new SchemaRef("urn:x", "1", "sha256:00"), form: parquet });
  assert.equal(await honest.verify(parquetCard), null);
  assert.match(honest.findings().at(-1)!.detail, /not a canonical form this reader holds/);
  assert.throws(() => Schema.of("Order", "urn:x", "1", parquet, "message Order { required binary id (STRING); }"),
    /not a canonical form/);
  const bundled = SchemaCard.card({ group: "zG", issuer: "zI", nowMillis: 0, ttlSeconds: 60, name: "Order", ref,
    root: "zRoot", size: 10, query: false });
  const m = malli(ORDER);
  const bundle = new TextEncoder().encode(JSON.stringify({ renderings: { [CANONICAL]: { text: canonicalJson(ORDER) },
    [MALLI]: { digest: textDigest(m), text: m }, [JSON_LD]: { digest: "sha256:00", text: "{}" } } }));
  const reader = new SchemaCards(none, { fetcher: async (root) => root === "zRoot" ? bundle : null });
  const fromBundle = (await reader.verify(bundled))!;
  assert.equal(fromBundle.renderings.get(MALLI), m);
  assert.equal(fromBundle.renderings.has(JSON_LD), false);
  assert.deepEqual(reader.findings().map((f) => f.kind), ["digest"], "the tampered rendering is left out");
});

test("the schema server refuses what it cannot serve", () => {
  const [order] = orderSchemas();
  const server = new SchemaServer(() => [order]);
  const [card] = server.describeAssets("zG", "zI", 0);
  assert.deepEqual(SchemaCard.of(card!)!.renderings, [CANONICAL, JSON_LD, MALLI]);
  const asset = String(card!["asset"]);
  assert.deepEqual(server.queryItems(asset, {})!.items[0]!.value,
    { format: CANONICAL, text: canonicalJson(ORDER), digest: order.ref.digest });
  assert.equal(server.queryItems(asset, { format: MALLI })!.items[0]!.value["text"], malli(ORDER));
  assert.equal(server.queryItems(asset, { format: "xsd" })!.errorCode, "invalid");
  assert.equal(server.queryItems(asset, { limit: "1" })!.errorCode, "unknown-parameter");
  assert.equal(server.queryItems("schema.Nobody@1~zI", {}), null);
  const odd = new Schema("Odd", new SchemaRef("urn:odd", "1", ""), { type: "object", properties: { x: { anyOf: [] } } });
  const [oddCard] = new SchemaServer(() => [odd]).describeAssets("zG", "zI", 0);
  assert.deepEqual(SchemaCard.of(oddCard!)!.renderings, [CANONICAL], "a rendering that cannot map is left off");
});

// --------------------------------------------------------- over the network

test("a TypeScript host serves a typed asset and its schema cards and a reader resolves them", async () => {
  const net = new MemoryNetwork();
  const hub = new Peer(Identity.generate(), GROUP);
  hub.endpoints.push({ transport: "mem", address: "hub:1", priority: 0 });
  const closeListener = await net.listen("hub:1", (channel) => hub.acceptChannel(channel));
  const [order, orderV2] = orderSchemas();
  const asked: (SchemaRef | null)[] = [];
  const provider = new TypedProvider([{ asset: "orders", description: "Orders, typed",
    conformsTo: [order.ref, new SchemaRef(orderV2.ref.iri, orderV2.ref.version, "")], items: itemsIn }], [order, orderV2]);
  const counting = Object.assign(Object.create(provider) as TypedProvider, {
    queryItems: (asset: string, parameters: StringMap, schema: SchemaRef | null = null) => {
      asked.push(schema);
      return provider.queryItems(asset, parameters, schema);
    },
  });
  const host = new ConnectorHost(hub, counting, { connectorName: "ts-orders", pollTimeout: 300 }).start();
  const members: Peer[] = [];
  for (let i = 0; i < 2; i++) {
    const member = new Peer(Identity.generate(), GROUP);
    member.registerDialer(net.dialer());
    await member.connectAny([{ host: "hub", port: 1, scheme: "mem" }]);
    member.pullSpace("data");
    member.pullAds();
    members.push(member);
  }
  const [reader, rogue] = members as [Peer, Peer];
  try {
    await settled(() => assetCards(reader, "orders").length === 1
      && assetCards(reader).filter((c) => SchemaCard.of(c) !== null).length === 2);
    const card = assetCards(reader, "orders")[0]!;
    const dataCard = DataCard.of(card);
    assert.ok(dataCard.typed);
    assert.deepEqual(dataCard.conformsTo.map((r) => `${r.iri}@${r.version}`), ["urn:example:Order@1", "urn:example:OrderV2@2"]);
    assert.equal(dataCard.conformsTo[0]!.digest, order.ref.digest, "the first schema is pinned");
    const issuer = hub.identity.peerId;
    assert.deepEqual(assetCards(reader).filter((c) => SchemaCard.of(c) !== null).map((c) => String(c["asset"])).sort(),
      [`schema.Order@1~${issuer}`, `schema.OrderV2@2~${issuer}`]);

    const client = new DataQueryClient(reader, { requester: "analyst" });
    const first = (await client.items(card, { region: "eu" }, "10s"))!;
    assert.deepEqual([first.result.schema!.iri, first.result.schema!.digest], [order.ref.iri, order.ref.digest]);
    assert.deepEqual(first.result.items.map((i) => i.key), ["1", "3"]);
    assert.equal(first.result.servedBy, "ts-orders");
    const chosen = (await client.items(card, { region: "eu" }, "10s", orderV2.ref))!;
    assert.deepEqual([chosen.result.schema!.iri, chosen.result.schema!.digest], [orderV2.ref.iri, orderV2.ref.digest]);
    assert.deepEqual(valuesOf(chosen.result), [{ id: "1", quantity: 2 }, { id: "3", quantity: 1 }]);
    const before = asked.length;
    const refused = (await client.items(card, { region: "eu" }, "10s", new SchemaRef("urn:example:Invoice", "1", "")))!;
    assert.equal(refused.result.errorCode, "unknown-schema");
    assert.deepEqual(refused.result.items, []);
    assert.equal(asked.length, before, "an unlisted schema is refused before the provider runs");

    const resolver = new SchemaCards(peerCards(reader), { querier: querierOf(client, "10s") });
    const resolved = (await resolver.resolve(first.result.schema!))!;
    assert.ok(resolved !== null, JSON.stringify(resolver.findings()));
    assert.deepEqual(resolved.schema, ORDER);
    assert.equal(resolved.card.card["issuer"], issuer);
    assert.equal(await resolver.rendering(resolved, MALLI), malli(ORDER));
    assert.equal(await resolver.rendering(resolved, JSON_LD), jsonLd(ORDER));
    assert.deepEqual(await resolver.check(first.result, card, String(card["issuer"])), []);

    const r = first.result;
    const bad = new DataResult(r.queryHash, "orders", [], null, "ts-orders", order.ref,
      [new Item("9", "", null, false, { id: "9", qty: -1, status: "lost" })], null, null, "");
    assert.deepEqual((await resolver.check(bad, card, issuer)).map((f) => [f.kind, f.key]), [["schema", "9"]]);
    const other = new DataResult("h", "orders", [], null, "ts-orders", new SchemaRef("urn:example:Invoice", "1", "sha256:00"),
      [], null, null, "");
    assert.deepEqual((await resolver.check(other, card, issuer)).map((f) => f.kind), ["not-declared"]);
    const grouped = new DataResult("h", "orders", [], null, "ts-orders", order.ref,
      [new Item("open", "", null, false, { status: "open", count: 2 })], null, null, "");
    assert.deepEqual(await resolver.check(grouped, card, issuer, aggregate({ groupBy: "status" })), []);
    assert.deepEqual((await resolver.check(grouped, card, issuer)).map((f) => f.kind), ["schema"]);
    assert.deepEqual((await resolver.check(first.result, card, rogue.identity.peerId)).map((f) => f.kind), ["issuer"]);

    // a rogue publishes the same IRI and version under another digest, but serves no document: its card never
    // verifies, so it raises no conflict (Java's T2, srad/a2ui-remix.md §10.38) and the host's card resolves; a
    // conflict between two verifying cards is default-check.test.ts's
    const forgedRef = new SchemaRef("urn:example:OrderV2", "2", schemaDigest({ ...ORDER_V2, required: [] }));
    rogue.publishAd("AssetCard", SchemaCard.card({ group: GROUP, issuer: rogue.identity.peerId, nowMillis: rogue.now(),
      ttlSeconds: 3600, name: "OrderV2", ref: forgedRef }));
    await settled(() => assetCards(reader).filter((c) => String(c["issuer"]) === rogue.identity.peerId).length === 1);
    const checker = new SchemaCards(peerCards(reader), { querier: querierOf(client, "2s") });
    const unnamed = await checker.resolve(new SchemaRef("urn:example:OrderV2", "2", ""));
    assert.equal(unnamed?.card.card["issuer"], issuer);
    assert.ok(!checker.findings().some((f) => f.kind === "conflict"));
    const named = (await checker.resolve(orderV2.ref))!;
    assert.equal(named.card.card["issuer"], issuer);

    // only trusted issuers count: with the host untrusted, nothing resolves and the finding says why
    const wary = new SchemaCards(peerCards(reader), { querier: querierOf(client, "2s"),
      trustedIssuer: (peer) => peer !== issuer });
    assert.equal(await wary.resolve(order.ref), null);
    assert.match(wary.findings().at(-1)!.detail, /1 card\(s\) from issuers this reader does not trust/);
    assert.deepEqual((await wary.check(first.result, card, issuer)).map((f) => f.kind), ["unresolved"]);

    // a provider of one schema that ignores the schema argument is held to it, as Java's default method holds it
    const single: AssetProvider = {
      describeAssets: (group, by, now) => [{ ...provider.describeAssets(group, by, now)[0]!, id: `aspace://${group}/asset/lines`,
        asset: "lines" }],
      query: () => ({ rows: [], error: "typed only" }),
      queryItems: (asset, parameters) => ({ schema: order.ref, items: itemsIn(parameters, order.ref) ?? [] }),
    };
    const lines = new ConnectorRuntime(hub, single, { connectorName: "ts-lines", pollTimeout: 300 });
    lines.start();
    try {
      await settled(() => assetCards(reader, "lines").length === 1);
      const linesCard = assetCards(reader, "lines")[0]!;
      const inOrder = (await client.items(linesCard, { region: "us" }, "10s", order.ref))!;
      assert.deepEqual(inOrder.result.items.map((i) => i.key), ["2"]);
      const inV2 = (await client.items(linesCard, { region: "us" }, "10s", orderV2.ref))!;
      assert.equal(inV2.result.errorCode, "unknown-schema");
      assert.deepEqual(inV2.result.items, []);
    } finally {
      await lines.close();
    }
  } finally {
    await host.close();
    closeListener();
    hub.close();
    members.forEach((m) => m.close());
  }
});
