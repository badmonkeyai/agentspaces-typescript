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
 * Withdrawing cached answers (CC-L-09) and the answer race (a change that lands while an answer is read, and the retry cap),
 * the port of Java's `ConnectorAnswerRaceTest`. No sleeps: the provider reads the source and holds its
 * answer on a promise; the test adds a row and calls `withdrawResults`, as a records provider does on a
 * change, then releases it. A query for another key, answered by the same serial loop, marks the end of
 * the held answer, retries included. The next identical query must see both rows.
 */

import assert from "node:assert/strict";
import test from "node:test";

import { Identity, Peer, Template, eq } from "@agentspaces/client";
import type { wire } from "@agentspaces/client";
import { CAPPED_ANSWER_LEASE_MS, ConnectorRuntime, DataQueryClient, DataResult, Item, SchemaRef, assetCard, assetCards,
  canonicalHash, queryResult, valuesOf } from "../src/index.js";
import type { AssetProvider, ItemsResult, StringMap } from "../src/index.js";

type Dict = wire.Dict;
const GROUP = "zAnswerRace";
const REF = new SchemaRef("https://example.com/schemas/Row", "1", "sha256:" + "cd".repeat(32));

type Path = "text" | "items" | "schema";

/**
 * A source of rows whose first read of the `{}` query is held: it reads the rows, says it has, and waits for
 * `release` before it answers what it read. `onRead` runs at every read (the L12 test changes the asset there).
 */
function heldSource(onRead: () => void = () => undefined) {
  const rows: StringMap[] = [{ id: "1" }];
  let entered!: () => void;
  const reading = new Promise<void>((r) => { entered = r; });
  let release!: () => void;
  const released = new Promise<void>((r) => { release = r; });
  let held = true;
  let reads = 0;
  const read = async (parameters: StringMap): Promise<StringMap[]> => {
    const snapshot = rows.map((r) => ({ ...r }));
    if (Object.keys(parameters).length > 0) {
      return snapshot; // the marker query
    }
    reads += 1;
    onRead();
    if (held) {
      held = false;
      entered();
      await released;
    }
    return snapshot;
  };
  const provider: AssetProvider = {
    describeAssets: (group, issuer, now) => [assetCard(group, issuer, now, "PT15M", "rows", "mem://rows", "Rows",
      `${REF.iri}@${REF.version}`, "PT5M", {}, { mode: "read-only", query: "aspace:cap/data-query", results: "items",
        conformsTo: `${REF.iri}@${REF.version}#${REF.digest}` })],
    query: async (_asset, parameters) => queryResult(await read(parameters)),
    queryItems: async (_asset, parameters): Promise<ItemsResult> => ({ schema: REF,
      items: (await read(parameters)).map((r) => new Item(r["id"]!, "r1", "2026-12-15T00:00:00Z", false, { id: r["id"]! })) }),
  };
  return { rows, provider, reading, release, get reads() { return reads; } };
}

async function oneConnector(provider: AssetProvider, lines: string[] = []) {
  const peer = new Peer(Identity.generate(), GROUP);
  const runtime = new ConnectorRuntime(peer, provider, { connectorName: "rows-connector", pollTimeout: 100,
    log: (line) => lines.push(line) });
  runtime.start();
  const client = new DataQueryClient(peer, { requester: "reader", readThroughMillis: 20, checkSchemas: false });
  const card = assetCards(peer, "rows")[0]!;
  assert.ok(card !== undefined, "the card is published");
  return { peer, runtime, client, card, stop: async () => { await runtime.close(); peer.close(); } };
}

function ask(client: DataQueryClient, card: Dict, path: Path, parameters: StringMap) {
  return path === "text" ? client.fetch("rows", parameters, "10s")
    : client.items(card, parameters, "10s", path === "schema" ? REF : null);
}

for (const path of ["text", "items", "schema"] as Path[]) {
  test(`a change while an answer is read is not served from the space afterwards (§10.22, ${path})`, async () => {
    const source = heldSource();
    const { runtime, client, card, stop } = await oneConnector(source.provider);
    try {
      const first = ask(client, card, path, {});
      await source.reading;
      source.rows.push({ id: "2" });
      runtime.withdrawResults("rows"); // as a records provider does on every change; nothing registered yet
      source.release();
      await first;
      // the serve loop is serial: once the marker is answered, the held answer and its retries are done
      assert.ok(await ask(client, card, path, { marker: "1" }) !== null);
      const next = await ask(client, card, path, {});
      assert.ok(next !== null);
      assert.deepEqual(valuesOf(next.result).map((v) => v["id"]), ["1", "2"], "the next identical query sees both rows");
      assert.equal(source.reads, 2, "the source was read again once");
    } finally {
      await stop();
    }
  });
}

test("withdrawResults takes this connector's live results back, so the next query reaches the source (CC-L-09)", async () => {
  const source = heldSource();
  source.release();
  const { peer, runtime, client, card, stop } = await oneConnector(source.provider);
  try {
    assert.equal((await client.fetch("rows", {}, "10s"))!.fromCache, false);
    assert.equal((await client.fetch("rows", {}, "10s"))!.fromCache, true, "a live result serves the window");
    source.rows.push({ id: "2" });
    assert.equal(runtime.withdrawResults("rows"), 1);
    assert.equal(runtime.withdrawn, 1);
    const hash = canonicalHash("rows", {}, []);
    assert.equal(peer.states.size > 0, true);
    const live = new DataQueryClient(peer, { requester: "x" }).space
      .entries(new Template<Dict>(DataResult.schema, { queryHash: eq(hash) }), 16);
    assert.equal(live.length, 0, "the withdrawn result is live nowhere");
    const after = await client.fetch("rows", {}, "10s");
    assert.equal(after!.fromCache, false);
    assert.deepEqual(valuesOf(after!.result).map((v) => v["id"]), ["1", "2"]);
    assert.equal(runtime.withdrawResults("other"), 0, "an asset with nothing live withdraws nothing");
    assert.ok(card !== undefined);
  } finally {
    await stop();
  }
});

test("an asset that changes during every answer leaves its last answer for at most 2 s (L12)", async () => {
  let runtime: ConnectorRuntime | null = null;
  const source = heldSource(() => runtime!.withdrawResults("rows"));
  source.release();
  const lines: string[] = [];
  const connector = await oneConnector(source.provider, lines);
  runtime = connector.runtime;
  try {
    const before = connector.peer.now();
    await connector.client.fetch("rows", {}, "10s");
    assert.ok(await connector.client.fetch("rows", { marker: "1" }, "10s") !== null);
    assert.equal(source.reads, 4, "the first answer and three retries");
    const hash = canonicalHash("rows", {}, []);
    const live = connector.client.space.entries(new Template<Dict>(DataResult.schema, { queryHash: eq(hash) }), 16);
    assert.equal(live.length, 1, "one answer stands");
    assert.ok(live[0]!.expiresAtMillis <= connector.peer.now() + CAPPED_ANSWER_LEASE_MS,
      `the standing answer's lease is capped (${live[0]!.expiresAtMillis - before} ms from the start)`);
    assert.ok(lines.some((l) => /changed while each of its last 4 answers was read; the last stands for 2000 ms/.test(l)));
  } finally {
    await connector.stop();
  }
});
