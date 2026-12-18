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
 * The canonical forms a TypeScript peer holds (srad/a2ui-remix.md §6.8: Malli, Avro with L10, Iceberg and CSVW
 * beside JSON Schema): every vector in `test/vectors/forms/` digests, canonicalizes and maps to JSON Schema exactly
 * as Java's `SchemaForms` does (`forms.json` was written by Java), an Avro logical type reaches the digest,
 * canonical EDN refuses what it must, a whole double bound renders in Malli as Java renders it (`1.0`,
 * `bounds.malli.expected` written by Java's `SchemaRenderings.malli`), and over in-memory peers a TypeScript host
 * publishes a card of each form that a reader verifies by query and checks items through. The cross-language proof
 * against Java is agentspaces-connect-schemas' `SchemaFormsCrossLanguageTest`. No sleeps.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { Identity, MemoryNetwork, Peer, settle } from "@agentspaces/client";
import { AVRO, CANONICAL, CSVW, ConnectorHost, DataQueryClient, DataResult, ICEBERG, Item, JSON_LD, Keyword, MALLI,
  Schema, SchemaCard, SchemaCards, SchemaRef, SchemaServer, TypedProvider, assetCards, canonicalEdn, canonicalJson,
  canonicalText, formDigest, formJsonSchema, holds, malli, parseSchema, peerCards, querierOf, readEdn,
  EdnMap, EDN_MAX_BYTES, EDN_MAX_DEPTH, jsonSchemaOfMalli } from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const FORMS = join(here, "..", "..", "test", "vectors", "forms");
const text = (name: string): string => readFileSync(join(FORMS, name), "utf-8");
type Vector = { file: string; form: string; digest: string; canonical: string; jsonSchema: string | null;
  pythonAndTypeScript: boolean };
const MANIFEST = JSON.parse(text("forms.json")) as { vectors: Vector[] };

test("every vector is digested and mapped as Java does", () => {
  for (const v of MANIFEST.vectors) {
    const document = text(v.file);
    if (!v.pythonAndTypeScript) {
      assert.equal(holds(v.form), false, `${v.file}: Parquet and Turtle stay Java's`);
      assert.throws(() => formDigest(v.form, document), /not a canonical form a TypeScript peer holds/);
      continue;
    }
    assert.equal(canonicalText(v.form, document), v.canonical, v.file);
    assert.equal(formDigest(v.form, document), v.digest, v.file);
    if (v.file !== "policy.avsc") {
      assert.equal(formDigest(v.form, v.canonical), v.digest, `${v.file}: the canonical text is a fixed point`);
    }
    let mapped: string | null;
    try {
      mapped = canonicalJson(formJsonSchema(v.form, document));
    } catch {
      mapped = null;
    }
    assert.equal(mapped, v.jsonSchema, v.file);
  }
});

test("an Avro logical type reaches the digest", () => {
  const order = text("order.avsc");
  const digest = formDigest(AVRO, order);
  for (const other of [order.replace('"logicalType": "date"', '"logicalType": "time-millis"'),
    order.replace('{"type": "int", "logicalType": "date"}', '"int"'), order.replace('"precision": 9', '"precision": 10'),
    order.replace('"scale": 2', '"scale": 3')]) {
    assert.notEqual(other, order);
    assert.notEqual(formDigest(AVRO, other), digest, other);
  }
  const restyled = order.replace('"doc": "the key"', '"doc": "another"').replace('"aliases": ["Purchase"],', "");
  assert.equal(formDigest(AVRO, restyled.replaceAll("\n", " ")), digest);
  assert.equal(formDigest(AVRO, order.replace(', "scale": 2', "")), formDigest(AVRO, order.replace('"scale": 2', '"scale": 0')));
  for (const bad of [order.replace('"precision": 9', '"precision": 0'), order.replace('"precision": 9', '"precision": "9"'),
    order.replace('"scale": 2', '"scale": 10'), order.replace('"precision": 9, ', ""),
    order.replace('"precision": 9', '"precision": 9.0'), '{"type": "record"}',
    '{"type": "record", "name": "A", "fields": [{"name": "b", "type": "Missing"}]}']) {
    assert.throws(() => formDigest(AVRO, bad), Error, bad);
  }
});

test("canonical EDN refuses what is not EDN", () => {
  for (const bad of ["1/2", "##Inf", "^:meta [1]", "::auto", "{:a 1 :a 2}", "#{1 1}", "[1 2", "1 2", "#?(:clj 1)", "",
    '"\\q"', "01"]) {
    assert.throws(() => canonicalText(MALLI, bad), Error, bad);
  }
  assert.equal(canonicalEdn(readEdn("{:b 1.50M, :a [1N -0.0 2e0] #_ :gone}")), "{:a [1 0.0 2.0] :b 1.5M}");
  assert.equal((readEdn("[:string {:min 1}]") as unknown[])[1] instanceof EdnMap, true);
  assert.equal(((readEdn("[:string {:min 1}]") as unknown[])[1] as EdnMap).get(new Keyword("min")), 1n);
  for (const [bad, where] of [["[:map [:a [:or :int :string]]]", "#/properties/a"], ["[:map {:registry {}} [:a :int]]", "#"],
    ['[:map [:a {:doc "x"} :int]]', "#/properties/a"], ["(:map [:a :int])", "#"]] as const) {
    assert.throws(() => formJsonSchema(MALLI, bad), new RegExp(`Malli: ${where}`));
  }
});

// srad/a2ui-remix.md §10.37 (S5), SPEC §6.1a: the same bounds as Java's `Edn` and Python's reader
test("a document too deep or too long is refused cleanly", () => {
  assert.equal(EDN_MAX_DEPTH, 64);
  assert.equal(EDN_MAX_BYTES, 1_048_576);
  for (const deep of ["[".repeat(10_000) + "]".repeat(10_000), "#_".repeat(10_000) + "1 2", "#t ".repeat(10_000) + "1",
    "[".repeat(65) + "]".repeat(65), "{:a " + "(".repeat(64) + ")".repeat(64) + "}"]) {
    assert.throws(() => readEdn(deep), (e: unknown) => e instanceof Error && !(e instanceof RangeError)
      && e.message.startsWith("EDN: nesting deeper than 64 levels"));
  }
  const ok = "[".repeat(64) + "]".repeat(64);
  assert.equal(canonicalEdn(readEdn(ok)), ok);
  const longest = '"' + "a".repeat(EDN_MAX_BYTES - 2) + '"';
  assert.equal(typeof readEdn(longest), "string");
  for (const long of [longest + " ", '"' + "\u00e9".repeat(EDN_MAX_BYTES / 2) + '"']) {
    assert.throws(() => readEdn(long), { message: "EDN: the document is longer than 1048576 bytes" });
  }
  let value: unknown = 1n;
  for (let i = 0; i < 10_000; i++) {
    value = [value];
  }
  const tooDeep = value;
  assert.throws(() => canonicalEdn(tooDeep), { message: "EDN: nested deeper than 64 levels" });
  assert.throws(() => jsonSchemaOfMalli(tooDeep), { message: "Malli: nested deeper than 64 levels" });
  assert.throws(() => formJsonSchema(MALLI, "[:vector ".repeat(10_000) + ":int" + "]".repeat(10_000)),
    /^Error: EDN: nesting deeper than 64 levels/);
});

test("a whole double bound renders in Malli as Java renders it", () => {
  const expected = text("bounds.malli.expected");
  assert.equal(malli(parseSchema(text("bounds.schema.json"))), expected);
  assert.match(expected, /\{:min 1\.0, :max 2\.5\}/);
  // the Malli a Malli card maps to renders back with its doubles
  const back = formJsonSchema(MALLI, "[:map [:n [number? {:min 1.0 :max 2}]]]");
  assert.equal(malli(back), "[:map [:n [number? {:min 1.0, :max 2}]]]");
});

const forms = (): Schema[] => [
  Schema.of("Claim", "urn:example:ClaimMalli", "1", MALLI, text("claim.malli.edn"), ["claimId"], "A claim in Malli"),
  Schema.of("Order", "urn:example:OrderAvro", "1", AVRO, text("order.avsc"), ["id"]),
  Schema.of("Placed", "urn:example:OrderIceberg", "1", ICEBERG, text("order.iceberg.json")),
  Schema.of("Row", "urn:example:OrdersCsvw", "1", CSVW, text("orders.csvm.json")),
];
const FILES = ["claim.malli.edn", "order.avsc", "order.iceberg.json", "orders.csvm.json"];
const byFile = new Map(MANIFEST.vectors.map((v) => [v.file, v]));

test("a schema of another form is served as Java serves it, and a forged answer is a digest finding", async () => {
  const claim = forms()[0]!;
  assert.equal(claim.ref.digest, byFile.get("claim.malli.edn")!.digest);
  const server = new SchemaServer(() => [claim]);
  const [card] = server.describeAssets("zG", "zI", 0);
  assert.deepEqual(SchemaCard.of(card!)!.renderings, [MALLI, CANONICAL], "no $id, so no JSON-LD");
  const own = server.queryItems(String(card!["asset"]), {})!.items[0]!.value;
  assert.deepEqual(own, { format: MALLI, text: text("claim.malli.edn"), digest: claim.ref.digest });
  const derived = server.queryItems(String(card!["asset"]), { format: CANONICAL })!.items[0]!.value;
  assert.equal(derived["text"], byFile.get("claim.malli.edn")!.jsonSchema);

  const order = forms()[1]!;
  const avroCard = SchemaCard.card({ group: "zG", issuer: "zI", nowMillis: 0, ttlSeconds: 60, name: "Order",
    ref: order.ref, form: AVRO });
  const none = { local: () => [], remote: async () => [] };
  const forged = new SchemaCards(none, { querier: async () => order.text.replace('"date"', '"time-millis"') });
  assert.equal(await forged.verify(avroCard), null);
  assert.equal(forged.findings().at(-1)!.kind, "digest");
  const garbage = new SchemaCards(none, { querier: async () => "not json" });
  assert.equal(await garbage.verify(avroCard), null);
  assert.match(garbage.findings().at(-1)!.detail, /not a application\/vnd\.apache\.avro\+json document/);

  // S5: a Malli card whose answer nests 10,000 deep is a finding
  const malliCard = SchemaCard.card({ group: "zG", issuer: "zI", nowMillis: 0, ttlSeconds: 60, name: "Claim",
    ref: claim.ref, form: MALLI });
  const deep = new SchemaCards(none, { querier: async () => "[:vector ".repeat(10_000) + ":int" + "]".repeat(10_000) });
  assert.equal(await deep.verify(malliCard), null);
  assert.equal(deep.findings().at(-1)!.kind, "digest");
  assert.match(deep.findings().at(-1)!.detail, /nesting deeper than 64 levels/);
});

test("a TypeScript host publishes each form and a reader verifies it and checks items", async () => {
  const net = new MemoryNetwork();
  const hub = new Peer(Identity.generate(), "zTsSchemaForms");
  hub.endpoints.push({ transport: "mem", address: "formshub:1", priority: 0 });
  const closeListener = await net.listen("formshub:1", (channel) => hub.acceptChannel(channel));
  const schemas = forms();
  const claim = schemas[0]!;
  const provider = new TypedProvider([{ asset: "claims", description: "Claims", conformsTo: [claim.ref],
    items: () => [new Item("C-1", "", null, false, { claimId: "C-1", amount: "10.00" })] }], schemas);
  const host = new ConnectorHost(hub, provider, { connectorName: "ts-forms", pollTimeout: 300 }).start();
  const reader = new Peer(Identity.generate(), "zTsSchemaForms");
  reader.registerDialer(net.dialer());
  await reader.connectAny([{ host: "formshub", port: 1, scheme: "mem" }]);
  reader.pullSpace("data");
  reader.pullAds();
  try {
    for (let i = 0; i < 400 && (assetCards(reader, "claims").length === 0
      || assetCards(reader).filter((c) => SchemaCard.of(c) !== null).length < 4); i++) {
      await settle(2);
    }
    const client = new DataQueryClient(reader, { requester: "checker" });
    const resolver = new SchemaCards(peerCards(reader), { querier: querierOf(client, "10s") });
    for (let i = 0; i < schemas.length; i++) {
      const schema = schemas[i]!;
      const vector = byFile.get(FILES[i]!)!;
      const resolved = await resolver.resolve(new SchemaRef(schema.ref.iri, "1", ""));
      assert.ok(resolved, JSON.stringify(resolver.findings()));
      assert.equal(resolved.ref.digest, vector.digest);
      assert.equal(resolved.card.form, schema.form);
      assert.equal(canonicalJson(resolved.schema), vector.jsonSchema);
      assert.equal(await resolver.rendering(resolved, schema.form), schema.text);
      assert.equal(await resolver.rendering(resolved, CANONICAL), vector.jsonSchema);
    }
    const card = assetCards(reader, "claims")[0]!;
    const good = await client.items(card, {}, "10s");
    assert.ok(good);
    assert.deepEqual(await resolver.check(good.result, card, String(card["issuer"])), []);
    const bad = new DataResult("h", "claims", [], null, "ts-forms", claim.ref,
      [new Item("C-x", "", null, false, { claimId: "X", amount: "ten", extra: 1 })]);
    const findings = await resolver.check(bad, card, String(card["issuer"]));
    assert.deepEqual(findings.map((f) => [f.kind, f.key]), [["schema", "C-x"]]);
    const claimCard = assetCards(reader).find((c) => c["shape"] === claim.ref.shape())!;
    assert.equal(SchemaCard.of(claimCard)!.renderings.includes(JSON_LD), false);
  } finally {
    await host.close();
    closeListener();
    hub.close();
    reader.close();
  }
});
