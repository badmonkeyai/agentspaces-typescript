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
 * The connector entries against the golden vectors (srad/agentspaces-js.md
 * JS-C-01, JS-C-03, JS-N-01): the bytes `tools/golden/GoldenVectors.java`
 * writes for fixed `DataQuery`, `DataResult`, `AssetChange`,
 * `AssetInvocation`, and `AssetInvocationResult` values are what
 * `toPayload` of the TypeScript classes encodes to, and the canonical query
 * hash agrees with `DataQueryEntries.canonicalHash`.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

import { bytes, cbor, toPayload } from "@agentspaces/client";
import type { wire } from "@agentspaces/client";
import { AssetChange, AssetInvocation, AssetInvocationResult, DataQuery, DataResult, Item, Page, SchemaRef, canonicalHash,
  canonicalJson, schemaDigest, verifyBundle } from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const GOLDEN: { [key: string]: string } = JSON.parse(
  readFileSync(join(here, "..", "..", "..", "..", "test", "golden.json"), "utf-8"));

const hex = (value: object): string => bytes.toHex(cbor.dumps(toPayload(value)));
const INVOCATION_ID = "6f1d2c3b-4a59-4e8f-9b7a-0c1d2e3f4a5b";

test("the data-query entries encode as DataQueryEntries.java does (golden data_query_cbor, data_result_cbor, asset_change_cbor)", () => {
  assert.ok(GOLDEN["data_query_cbor"] !== undefined, "the generator has run with the connector vectors");
  const hash = canonicalHash("orders", { region: "eu", limit: "10" });
  assert.equal(hash, GOLDEN["data_query_canonical_hash"]);
  assert.equal(hex(new DataQuery(hash, "orders", { region: "eu", limit: "10" }, "zPeer/analyst")), GOLDEN["data_query_cbor"]);
  assert.equal(hex(new DataResult(hash, "orders",
    [{ id: "1", region: "eu", amount: "120.00" }, { id: "3", region: "eu", amount: "45.50" }], null, "pg-connector")),
    GOLDEN["data_result_cbor"]);
  assert.equal(hex(new AssetChange("orders", "1", { id: "1", region: "eu", amount: "125.00" }, "pg-connector")),
    GOLDEN["asset_change_cbor"]);
});

test("the asset-invoke entries encode as AssetInvocations.java does (golden asset_invocation_cbor, asset_invocation_result_cbor)", () => {
  assert.ok(GOLDEN["asset_invocation_cbor"] !== undefined, "the generator has run with the connector vectors");
  assert.equal(hex(new AssetInvocation("do/Inventory", "reserveStock", { sku: "A-1", qty: "2" }, INVOCATION_ID)),
    GOLDEN["asset_invocation_cbor"]);
  assert.equal(hex(new AssetInvocationResult(INVOCATION_ID, "do/Inventory", "reserveStock", true, { reserved: "2" }, null)),
    GOLDEN["asset_invocation_result_cbor"]);
  // The bytes decode back to the same values through the field-picking readers.
  const decoded = AssetInvocation.from(cbor.loads(bytes.fromHex(GOLDEN["asset_invocation_cbor"]!)) as wire.Dict);
  assert.deepEqual(decoded, new AssetInvocation("do/Inventory", "reserveStock", { sku: "A-1", qty: "2" }, INVOCATION_ID));
});

const AT = "2026-12-14T09:30:00Z";
const REF = new SchemaRef("https://example.com/schemas/Order", "1",
  "sha256:9f2c1e0d8b7a6f5e4d3c2b1a0f9e8d7c6b5a49382716f5e4d3c2b1a0f9e8d7c6");

test("the typed records encode as DataQueryEntries.java does (SPEC §6.1a)", () => {
  const parameters = { region: "eu", limit: "10" };
  assert.equal(canonicalHash("orders", parameters, []), GOLDEN["data_query_canonical_hash"]);
  const typedHash = canonicalHash("orders", parameters, ["items"]);
  assert.equal(typedHash, GOLDEN["data_query_accepts_canonical_hash"]);
  assert.equal(canonicalHash("orders", parameters, ["items", " items", ""]), typedHash);
  assert.equal(hex(new DataQuery(typedHash, "orders", parameters, "zPeer/analyst", ["items"])), GOLDEN["data_query_accepts_cbor"]);
  const first = { id: "1", region: "eu", amount: "120.00", placed: "2026-12-01", qty: 2, paid: true, weight: 0.5,
    ship: { geo: { type: "Point", coordinates: [4.85, 45.75] }, city: "Lyon" }, tags: ["rush", "gift"], dropped: null };
  const third = { id: "3", region: "eu", amount: "45.50", placed: "2026-12-03", qty: 5, paid: false,
    label: { size: 1234, root: "zQmLabel", name: "label.pdf", mime: "application/pdf" } };
  const typed = new DataResult(typedHash, "orders", [], null, "pg-connector", REF,
    [new Item("1", "r7", AT, false, first), new Item("3", "r2", new Date(AT), false, third)], new Page("3", true, 42), AT, "");
  assert.equal(hex(typed), GOLDEN["data_result_items_cbor"]);
  assert.equal(hex(new AssetChange("orders", "3", { id: "3" }, "pg-connector", REF, new Item("3", "r3", AT, true, {}), "delete")),
    GOLDEN["asset_change_item_cbor"]);
  assert.equal(hex(new AssetInvocationResult("6f1d2c3b-4a59-4e8f-9b7a-0c1d2e3f4a5b", "orders", "update", true, { rev: "r8" },
    null, 1, REF, new Item("1", "r8", AT, false, { id: "1", qty: 3 }))), GOLDEN["asset_invocation_result_item_cbor"]);
  // Java's bytes read back into the typed records, values keeping their types
  const back = DataResult.from(cbor.loads(bytes.fromHex(GOLDEN["data_result_items_cbor"]!)) as wire.Dict);
  assert.ok(back.typed());
  assert.deepEqual(back.schema, REF);
  assert.equal(back.items[0]!.value["qty"], 2);
  assert.equal(back.items[0]!.value["weight"], 0.5);
  assert.equal(back.items[0]!.value["amount"], "120.00");
  assert.equal(back.page!.total, 42);
  assert.equal(hex(back), GOLDEN["data_result_items_cbor"]);
  // the previous release's bytes decode with the new fields empty
  const old = DataResult.from({ queryHash: "h", asset: "orders", rows: [{ id: "1" }], error: null, servedBy: "pg" });
  assert.ok(!old.typed());
  assert.deepEqual(old.items, []);
  assert.equal(old.errorCode, "");
  assert.deepEqual(DataQuery.from({ queryHash: "h", asset: "a", parameters: {}, requester: "r" }).accepts, []);
});

test("the data card digest is canonical JSON as DataCards.java computes it (SPEC §6.1a)", () => {
  const schema = JSON.parse(GOLDEN["data_card_schema_json"]!) as wire.Dict;
  assert.equal(canonicalJson(schema), GOLDEN["data_card_canonical_json"]);
  assert.equal(schemaDigest(schema), GOLDEN["data_card_digest"]);
  assert.equal(canonicalJson([1.0, 1e21, 1e-7, 0.000001, -0.5, 123.456]), "[1,1e+21,1e-7,0.000001,-0.5,123.456]");
  const card = { access: { kind: "schema", digest: GOLDEN["data_card_digest"]! } };
  const bundle = new TextEncoder().encode(JSON.stringify({ renderings: { "application/schema+json": { text: GOLDEN["data_card_canonical_json"] } } }));
  assert.deepEqual(verifyBundle(card, bundle), schema);
  const tampered = new TextEncoder().encode(JSON.stringify({ renderings: { "application/schema+json": { text: "{\"type\":\"string\"}" } } }));
  assert.throws(() => verifyBundle(card, tampered));
});
