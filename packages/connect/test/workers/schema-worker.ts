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
 * The Node worker of the Java cross-language schema card test (agentspaces-connect-core
 * `SchemaCardsCrossLanguageTest`; srad/a2ui-remix.md §6.3.6 L5, §10.21). It dials a Java seed over tcp
 * and joins by the founding.
 *
 * `read <asset>`: finds the asset's data card, queries typed items through it, resolves and verifies the
 * schema card the result names by query to its issuer, checks the result, chooses the data card's second
 * schema through `accepts`, is refused an unlisted one, reads the Malli and JSON-LD renderings by query,
 * and prints one JSON line.
 *
 * `serve <asset>`: runs a TypeScript `ConnectorHost` whose typed asset conforms to two JSON Schemas and
 * publishes and answers their schema cards; prints `up` and stops on `stop` from stdin.
 *
 * The canonical forms (srad/a2ui-remix.md §6.8, agentspaces-connect-schemas `SchemaFormsCrossLanguageTest`), each
 * reading `request.json` in a directory the Java test writes (`vectors`: `{file, form}`; `schemas`: `{name, iri,
 * form, file}`):
 *
 * - `forms <dir>` (no network): prints one line per vector, its digest, canonical text and the JSON Schema it maps
 *   to, and the Malli rendering of a JSON Schema document;
 * - `read-forms <dir>`: resolves and verifies each schema's card (`<iri>@1`) by query and prints what it found;
 * - `serve-forms <dir>`: publishes each schema as a schema card of its form; prints `up`, stops on `stop`.
 *
 *   node packages/connect/build/test/workers/schema-worker.js <host> <port> <founding> read|serve <asset> [maxSeconds]
 *   node packages/connect/build/test/workers/schema-worker.js <host> <port> <founding> read-forms|serve-forms <dir> [maxSeconds]
 *   node packages/connect/build/test/workers/schema-worker.js forms <dir>
 *
 * Ads are awaited on the peer's own intake (its `acceptAd` wrapped), never by a timed poll.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { Identity, Peer, groupIdFromFounding } from "@agentspaces/client";
import type { wire } from "@agentspaces/client";
import "@agentspaces/client/node";
import { CANONICAL, ConnectorHost, DataCard, DataQueryClient, Item, JSON_LD, MALLI, Schema, SchemaCards, SchemaRef,
  TypedProvider, assetCards, canonicalJson, canonicalText, formDigest, formJsonSchema, holds, malli, parseSchema,
  peerCards, querierOf, valuesOf } from "../../src/index.js";
import type { StringMap } from "../../src/index.js";

type Dict = wire.Dict;

const ORDER_CENTS: Dict = { "$id": "urn:example:OrderCents", title: "Order in cents", type: "object",
  required: ["id", "cents"], properties: { id: { type: "string" }, cents: { type: "integer" },
    placed: { type: "string", format: "date" } } };
const ORDER: Dict = { "$id": "urn:example:Order", type: "object", additionalProperties: false, required: ["id", "amount"],
  properties: { id: { type: "string" }, amount: { type: "string", format: "decimal" }, region: { enum: ["eu", "us"] },
    qty: { type: "integer", minimum: 0 } } };
const ROWS = [{ id: "1", amount: "120.00", region: "eu", qty: 2 }, { id: "2", amount: "80.00", region: "us", qty: 1 },
  { id: "3", amount: "45.50", region: "eu", qty: 5 }];

const out = (report: object): void => console.log(JSON.stringify(report));

/** Wraps the peer's ad intake so a waiter wakes on each admitted advertisement. */
function watchAds(peer: Peer): { until<T>(check: () => T | null | false, deadline: number): Promise<T | null> } {
  const waiters = new Set<() => void>();
  const accept = peer.acceptAd.bind(peer);
  peer.acceptAd = (stored: unknown) => {
    const entry = accept(stored);
    for (const wake of [...waiters]) {
      wake();
    }
    return entry;
  };
  return {
    async until<T>(check: () => T | null | false, deadline: number): Promise<T | null> {
      while (true) {
        const found = check();
        if (found) {
          return found;
        }
        const remaining = deadline - Date.now();
        if (remaining <= 0) {
          return null;
        }
        await new Promise<void>((resolve) => {
          const timer = setTimeout(done, remaining);
          function done(): void {
            clearTimeout(timer);
            waiters.delete(done);
            resolve();
          }
          waiters.add(done);
        });
      }
    },
  };
}

async function read(peer: Peer, ads: ReturnType<typeof watchAds>, asset: string, deadline: number): Promise<number> {
  peer.pullAds();
  const card = await ads.until(() => assetCards(peer, asset)[0] ?? null, deadline);
  if (card === null) {
    out({ ok: false, reason: `no ${asset} AssetCard in the ads`, ads: peer.ads.size });
    return 2;
  }
  const dataCard = DataCard.of(card);
  const shapes = dataCard.conformsTo.map((r) => r.shape());
  await ads.until(() => shapes.every((s) => assetCards(peer).some((c) => c["shape"] === s)), deadline);
  const remaining = (): number => Math.max(1000, deadline - Date.now());
  const client = new DataQueryClient(peer, { requester: "ts-reader" });
  const fetched = await client.items(card, { region: "eu" }, remaining());
  if (fetched === null) {
    out({ ok: false, reason: "the typed query was not answered" });
    return 3;
  }
  const resolver = new SchemaCards(peerCards(peer), { querier: querierOf(client, remaining()) });
  const resolved = fetched.result.schema === null ? null : await resolver.resolve(fetched.result.schema);
  const findings = await resolver.check(fetched.result, dataCard, String(card["issuer"]));
  const second = dataCard.conformsTo[1] ?? null;
  const chosen = second === null ? null : await client.items(card, { region: "eu" }, remaining(), second);
  const chosenResolved = chosen?.result.schema ? await resolver.resolve(chosen.result.schema) : null;
  const chosenFindings = chosen === null ? null : (await resolver.check(chosen.result, dataCard, String(card["issuer"])))
    .map((f) => f.kind);
  const refused = await client.items(card, { region: "eu" }, remaining(), new SchemaRef("urn:example:Nobody", "1", ""));
  const report = {
    ok: resolved !== null && fetched.result.typed(),
    conformsTo: dataCard.conformsTo.map((r) => `${r.iri}@${r.version}`),
    schema: fetched.result.schema?.iri ?? null,
    keys: fetched.result.items.map((i) => i.key),
    values: valuesOf(fetched.result),
    digest: resolved?.ref.digest ?? null,
    cardIssuer: resolved === null ? null : String(resolved.card.card["issuer"]),
    schemaDocument: resolved?.schema ?? null,
    findings: [...findings.map((f) => f.kind), ...resolver.findings().map((f) => `${f.kind}:${f.detail}`)],
    chosenSchema: chosen?.result.schema?.iri ?? null,
    chosenValues: chosen === null ? null : valuesOf(chosen.result),
    chosenDigest: chosenResolved?.ref.digest ?? null,
    chosenFindings,
    refused: refused?.result.errorCode ?? null,
    malli: resolved === null ? null : await resolver.rendering(resolved, MALLI),
    jsonLd: resolved === null ? null : await resolver.rendering(resolved, JSON_LD),
  };
  out(report);
  return report.ok ? 0 : 4;
}

async function serve(peer: Peer, asset: string, deadline: number): Promise<number> {
  const order = new Schema("Order", new SchemaRef("urn:example:Order", "1", ""), ORDER, ["id"], "An order");
  const cents = new Schema("OrderCents", new SchemaRef("urn:example:OrderCents", "1", ""), ORDER_CENTS, ["id"]);
  const items = (parameters: StringMap, schema: SchemaRef): Item[] | null => {
    const rows = ROWS.filter((r) => (parameters["region"] ?? r.region) === r.region);
    if (schema.iri === "urn:example:Order") {
      return rows.map((r) => new Item(r.id, "r1", null, false, { ...r }));
    }
    if (schema.iri === "urn:example:OrderCents") {
      return rows.map((r) => new Item(r.id, "r1", null, false, { id: r.id, cents: Math.round(Number(r.amount) * 100) }));
    }
    return null;
  };
  const provider = new TypedProvider([{ asset, description: "Orders from TypeScript",
    conformsTo: [new SchemaRef(order.ref.iri, order.ref.version, ""), new SchemaRef(cents.ref.iri, cents.ref.version, "")],
    items }], [order, cents]);
  const host = new ConnectorHost(peer, provider, { connectorName: "ts-orders", pollTimeout: 500,
    log: (line) => out({ event: "log", line }) }).start();
  out({ event: "up", peerId: peer.identity.peerId, orderDigest: order.ref.digest, centsDigest: cents.ref.digest,
    cards: assetCards(peer).filter((c) => c["issuer"] === peer.identity.peerId).map((c) => String(c["asset"])) });
  await new Promise<void>((resolve) => {
    const timer = setTimeout(resolve, Math.max(0, deadline - Date.now()));
    process.on("SIGTERM", () => { clearTimeout(timer); resolve(); });
    createInterface({ input: process.stdin }).on("line", (line) => {
      if (line.trim() === "stop") {
        clearTimeout(timer);
        resolve();
      }
    });
  });
  await host.close();
  out({ event: "done", executed: host.runtime.executed, typed: host.runtime.typedAnswers,
    schemaQueries: host.schemaRuntime?.executed ?? 0 });
  return 0;
}

type FormsRequest = { vectors?: { file: string; form: string }[]; schemas?: { name: string; iri: string; form: string;
  file: string }[] };

const request = (dir: string): FormsRequest => JSON.parse(readFileSync(join(dir, "request.json"), "utf-8")) as FormsRequest;

/** Each vector's digest, canonical text and JSON Schema, as this port computes them. */
function forms(dir: string): number {
  for (const v of request(dir).vectors ?? []) {
    const text = readFileSync(join(dir, v.file), "utf-8");
    const line: Record<string, unknown> = { file: v.file, form: v.form, held: holds(v.form) };
    try {
      line["digest"] = formDigest(v.form, text);
      line["canonical"] = canonicalText(v.form, text);
    } catch (e) {
      line["error"] = String(e instanceof Error ? e.message : e);
    }
    try {
      line["jsonSchema"] = canonicalJson(formJsonSchema(v.form, text));
    } catch {
      line["jsonSchema"] = null;
    }
    if (v.form === CANONICAL) {
      line["malli"] = malli(parseSchema(text));
    }
    out(line);
  }
  out({ event: "done" });
  return 0;
}

async function readForms(peer: Peer, ads: ReturnType<typeof watchAds>, dir: string, deadline: number): Promise<number> {
  const schemas = request(dir).schemas ?? [];
  peer.pullAds();
  await ads.until(() => schemas.every((s) => assetCards(peer).some((c) => c["shape"] === `schema:${s.iri}@1`)), deadline);
  const client = new DataQueryClient(peer, { requester: "ts-forms-reader" });
  const resolver = new SchemaCards(peerCards(peer), { querier: querierOf(client, Math.max(1000, deadline - Date.now())) });
  const cards: Record<string, unknown>[] = [];
  for (const s of schemas) {
    const resolved = await resolver.resolve(new SchemaRef(s.iri, "1", ""));
    cards.push({ iri: s.iri, digest: resolved?.ref.digest ?? null, form: resolved?.card.form ?? null,
      jsonSchema: resolved === null ? null : canonicalJson(resolved.schema),
      text: resolved === null ? null : await resolver.rendering(resolved, s.form) });
  }
  const ok = cards.every((c) => c["digest"] !== null);
  out({ ok, cards, findings: resolver.findings().map((f) => `${f.kind}:${f.detail}`) });
  return ok ? 0 : 4;
}

async function serveForms(peer: Peer, dir: string, deadline: number): Promise<number> {
  const schemas = (request(dir).schemas ?? []).map((s) =>
    Schema.of(s.name, s.iri, "1", s.form, readFileSync(join(dir, s.file), "utf-8")));
  const host = new ConnectorHost(peer, new TypedProvider([], schemas), { connectorName: "ts-forms", pollTimeout: 500 })
    .start();
  out({ event: "up", peerId: peer.identity.peerId, digests: Object.fromEntries(schemas.map((s) => [s.ref.iri, s.ref.digest])) });
  await stopped(deadline);
  await host.close();
  out({ event: "done", schemaQueries: host.schemaRuntime?.executed ?? 0 });
  return 0;
}

function stopped(deadline: number): Promise<void> {
  return new Promise<void>((resolve) => {
    const timer = setTimeout(resolve, Math.max(0, deadline - Date.now()));
    process.on("SIGTERM", () => { clearTimeout(timer); resolve(); });
    createInterface({ input: process.stdin }).on("line", (line) => {
      if (line.trim() === "stop") {
        clearTimeout(timer);
        resolve();
      }
    });
  });
}

async function main(): Promise<number> {
  if (process.argv[2] === "forms") {
    return forms(process.argv[3]!);
  }
  const [host, port, founding, mode, asset, maxSeconds] = process.argv.slice(2);
  const deadline = Date.now() + Number(maxSeconds ?? 90) * 1000;
  const peer = new Peer(Identity.generate(), groupIdFromFounding(founding!));
  const ads = watchAds(peer);
  await peer.connect(host!, Number(port));
  try {
    switch (mode) {
      case "read": return await read(peer, ads, asset!, deadline);
      case "read-forms": return await readForms(peer, ads, asset!, deadline);
      case "serve-forms": return await serveForms(peer, asset!, deadline);
      default: return await serve(peer, asset!, deadline);
    }
  } finally {
    peer.close();
  }
}

main().then((code) => process.exit(code), (e) => {
  out({ event: "error", reason: String(e instanceof Error ? e.stack ?? e.message : e) });
  process.exit(1);
});
