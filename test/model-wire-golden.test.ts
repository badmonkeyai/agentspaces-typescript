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
 * MW-02 (srad/model-wire-clients.md): every vector of the Java `wire-golden.properties` decodes and re-encodes to
 * the same bytes, through the raw codec and through the typed records (decode, encode, and the payload
 * `Space.write` builds from an entry). The vectors are read from the workspace; without them the test says so and
 * passes, unless AGENTSPACES_INTEROP_REQUIRED=1.
 */

import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { dumps, loads } from "../src/cbor.js";
import { fromHex, toHex } from "../src/bytes.js";
import { ENTRIES, PACKAGE, decodeRecord, encodeRecord, entryOf, schemaName } from "../src/models/records.js";
import type { EntryName } from "../src/models/records.js";
import { toPayload } from "../src/space.js";

const here = dirname(fileURLToPath(import.meta.url));
const VECTORS = resolve(here, "..", "..", "..", "agentspaces-model-wire", "src", "main", "resources",
  "wire-golden.properties");
const REQUIRED = process.env.AGENTSPACES_INTEROP_REQUIRED === "1";

function vectors(): Array<[string, EntryName, Uint8Array]> {
  const out: Array<[string, EntryName, Uint8Array]> = [];
  for (const line of readFileSync(VECTORS, "utf-8").split("\n")) {
    const text = line.trim();
    if (text === "" || text.startsWith("#")) {
      continue;
    }
    const at = text.indexOf("=");
    const key = text.slice(0, at);
    out.push([key, key.split("_")[0] as EntryName, fromHex(text.slice(at + 1))]);
  }
  return out;
}

test("the model-wire golden vectors round-trip byte for byte, raw and through the typed records", (t) => {
  if (!existsSync(VECTORS)) {
    if (REQUIRED) {
      assert.fail(`the model-wire vectors are missing at ${VECTORS} (AGENTSPACES_INTEROP_REQUIRED=1)`);
    }
    t.skip(`no model-wire vectors at ${VECTORS}`);
    return;
  }
  const all = vectors();
  assert.equal(all.length, 11, "eleven vectors");
  const covered = new Set<string>();
  for (const [key, record, bytes] of all) {
    const hex = toHex(bytes);
    const raw = loads(bytes);
    assert.equal(toHex(dumps(raw)), hex, `${key}: the raw codec`);
    const typed = decodeRecord(record, raw);
    assert.ok(typed instanceof ENTRIES[record], `${key}: decodes as its entry class`);
    assert.equal(toHex(dumps(encodeRecord(record, typed))), hex, `${key}: decode then encode`);
    assert.equal(toHex(dumps(toPayload(entryOf(record, typed)))), hex, `${key}: the payload Space.write builds`);
    covered.add(record);
  }
  assert.deepEqual([...covered].sort(), Object.keys(ENTRIES).sort(), "a vector for every entry record");
});

test("the records carry the Java schema names and read leniently", () => {
  assert.equal(schemaName("ModelRequest"), `${PACKAGE}.ModelRequest#v1`);
  assert.equal((ENTRIES.SessionLock as unknown as { schema: string }).schema,
    "ai.badmonkey.agentspaces.springai.model.wire.SessionLock#v1");
  // a missing field is its default; what Java normalises is never null
  const part = decodeRecord("WirePart", {});
  assert.deepEqual(part, { kind: "unknown", text: "", summary: "", toolCall: null, toolResult: null, media: null,
    payload: null, attributes: {}, origin: "", originKind: "" });
  const request = decodeRecord("ModelRequest", { requestId: "r", messages: [{ role: "user", text: "hi" }] });
  assert.equal(request.model, "");
  assert.deepEqual(request.tools, []);
  assert.deepEqual(request.messages[0]!.parts, []);
  // a Double stays a float64 when it is whole, as Java writes it
  const options = encodeRecord("WireOptions", { temperature: 1, maxTokens: 64 });
  assert.equal(toHex(dumps(options["temperature"]!)), "fb3ff0000000000000");
  assert.equal(toHex(dumps(options["maxTokens"]!)), "1840");
});
