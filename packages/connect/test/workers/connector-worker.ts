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
 * The Node worker of the Java cross-language connector test
 * (agentspaces-connect-core `TypeScriptConnectorTest`; srad/agentspaces-js.md
 * JS-C-01, JS-C-03, JS-C-10): dials a Java seed over tcp, joins by the
 * founding, and runs a TypeScript connector serving the `orders` table with
 * one invoke operation, `reserve`. It prints one JSON line per event on
 * stdout: `up` with its PeerID once the card is published, `stats` whenever
 * a counter moves (`executed`, `invoked`, `repeated`, `refused`), and stops
 * on `stop` from stdin, SIGTERM, or after `maxSeconds`.
 *
 *   node packages/connect/build/test/workers/connector-worker.js <host> <port> <founding> [maxSeconds]
 */

import { createInterface } from "node:readline";
import { Identity, Peer, cbor, groupIdFromFounding } from "@agentspaces/client";
import type { wire } from "@agentspaces/client";
import "@agentspaces/client/node";
import { ConnectorRuntime, Item, Page, SchemaRef, TableAssetProvider } from "../../src/index.js";
import type { AssetProvider, ItemsResult, StringMap } from "../../src/index.js";

const sleep = (millis: number) => new Promise((resolve) => setTimeout(resolve, millis));

async function main(): Promise<number> {
  const [host, port, founding, maxSeconds] = process.argv.slice(2);
  const peer = new Peer(Identity.generate(), groupIdFromFounding(founding!));
  await peer.connect(host!, Number(port));
  await sleep(1000);
  const reserved: string[] = [];
  const provider = new TableAssetProvider("orders", "postgres://ops/public.orders",
    "Customer order history with line items and settlement status", "com.example.OrderRow#v1", "PT5M",
    [{ id: "1", region: "eu", amount: "120.00" }, { id: "2", region: "us", amount: "80.00" },
      { id: "3", region: "eu", amount: "45.50" }],
    { reserve: (params, invocationId) => {
      reserved.push(invocationId);
      console.log(JSON.stringify({ event: "reserve", invocationId, qty: params["qty"] ?? "0", runs: reserved.length }));
      return { reserved: params["qty"] ?? "0", invocationId };
    } });
  // SPEC §6.1a: the table answers typed items to an asker that accepts them,
  // values keeping their types (a decimal as text, an integer, a date as text), and says so on its card
  const ref = new SchemaRef("https://example.com/schemas/Order", "1", process.env["ORDER_SCHEMA_DIGEST"] ?? "");
  const qty: { [id: string]: number } = { "1": 2, "2": 1, "3": 5 };
  const typed: AssetProvider = {
    describeAssets: (group, issuer, now) => provider.describeAssets(group, issuer, now).map((card) => ({
      // the data card (D23): typed items conforming to the order schema, which the Java reader's default check holds it to
      ...card, access: cbor.canonicalMap({ ...(card["access"] as wire.Dict), results: "items",
        conformsTo: "https://example.com/schemas/Order@1" }) })),
    query: (asset, parameters) => provider.query(asset, parameters),
    invoke: (asset, operation, params, invocationId) => provider.invoke(asset, operation, params, invocationId),
    queryItems: async (asset, parameters): Promise<ItemsResult> => {
      const rows = (await provider.query(asset, parameters)).rows as StringMap[];
      return { schema: ref, items: rows.map((r) => new Item(r["id"]!, "r1", "2026-12-14T00:00:00Z", false,
        { id: r["id"], region: r["region"], amount: r["amount"], qty: qty[r["id"]!], placed: `2026-12-0${r["id"]}` })),
        page: new Page(rows.length > 0 ? rows[rows.length - 1]!["id"]! : "", false, rows.length), asOf: "2026-12-14T00:00:00Z" };
    },
  };
  const connector = new ConnectorRuntime(peer, typed, { connectorName: "ts-connector", pollTimeout: 500,
    log: (line) => console.log(JSON.stringify({ event: "log", line })) });
  connector.start();
  console.log(JSON.stringify({ event: "up", peerId: peer.identity.peerId, assets: connector.assets() }));
  let stopping = false;
  const stop = (): void => { stopping = true; };
  process.on("SIGTERM", stop);
  createInterface({ input: process.stdin }).on("line", (line) => { if (line.trim() === "stop") { stop(); } });
  const deadline = Date.now() + Number(maxSeconds ?? 120) * 1000;
  let last = "";
  while (!stopping && Date.now() < deadline) {
    const stats = JSON.stringify({ event: "stats", executed: connector.executed, servedFromSpace: connector.servedFromSpace,
      invoked: connector.invoked, repeated: connector.repeated, refused: connector.refused, runs: reserved.length });
    if (stats !== last) {
      console.log(stats);
      last = stats;
    }
    await sleep(250);
  }
  await connector.close();
  console.log(JSON.stringify({ event: "done", runs: reserved.length, invoked: connector.invoked, repeated: connector.repeated }));
  peer.close();
  return 0;
}

main().then((code) => process.exit(code), (e) => {
  console.log(JSON.stringify({ event: "error", reason: String(e instanceof Error ? e.message : e) }));
  process.exit(1);
});
