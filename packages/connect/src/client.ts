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
 * The agent side (srad/agentspaces-js.md JS-C-01, JS-C-10): `DataQueryClient`
 * fetches data by asset name and parameters, local-first (a live result
 * under the same canonical hash answers at once and costs the source
 * nothing), and `invoke` runs one operation on an asset through
 * `aspace:cap/asset-invoke`, resolving with the connector's result. Both
 * trust a result only from the peers the caller names or the authorizer
 * permits (ASF-009): a result forged by any other admitted peer is ignored.
 */

import { Peer, Space, Template, WRITTEN, durationMillis, eq } from "@agentspaces/client";
import type { AgentIdentity, wire } from "@agentspaces/client";
import { bytes } from "@agentspaces/client";
import type { Authorizer } from "./authorizer.js";
import { AssetInvocation, AssetInvocationResult, DataQuery, DataResult, ITEMS, Item, SchemaRef, StringMap, TypedMap,
  acceptSchema, canonicalHash } from "./entries.js";
import { answersItems } from "./datacards.js";
import { ASSET_CARD_TYPE, DEFAULT_DATA_SPACE } from "./runtime.js";
import { SchemaCards, checked, peerCards, querierOf } from "./schemas.js";
import type { Finding } from "./schemas.js";

type Dict = wire.Dict;

/**
 * One fetch's answer (`DataQueryClient.Fetched`): the result and whether a live space result answered it. `writer` is
 * who wrote the result entry, as the space verified it (absent for an answer made without an entry); `findings` are
 * the default check's (`SchemaCards.check`), absent or empty when the result held or was not checked.
 */
export type Fetched = { result: DataResult; fromCache: boolean; writer?: string | null; findings?: Finding[] };

/** Options of one `DataQueryClient.items` read. */
export type ItemsOptions = {
  /** Whether a typed answer is checked (`SchemaCards.check`); the client's `checkSchemas` by default. */
  check?: boolean;
};

/**
 * A result's items (SPEC §6.1a): the typed items, or one item
 * per text row (empty key, the row as its value) when the provider answered
 * with text, so a reader of a mixed fleet reads both alike.
 */
export function itemsOf(result: DataResult): Item[] {
  return result.typed() ? [...result.items] : result.rows.map((row) => new Item("", "", null, false, row));
}

/** Each live item's value as an object; tombstones are left out. */
export function valuesOf(result: DataResult): TypedMap[] {
  return itemsOf(result).filter((item) => !item.deleted).map((item) => item.value);
}

export type DataQueryClientOptions = {
  /** The asking agent's name, stamped into queries. */
  requester: string;
  /** The space queries and results flow through; default `data`. */
  dataSpace?: string;
  /** Connector peers whose results to accept; empty accepts any peer's result. */
  trustedConnectors?: Iterable<string>;
  /** Trust a result only from a peer permitted `CONNECTOR_SERVE` for its asset. */
  authorizer?: Authorizer | null;
  /** The lease on a written query; default 1 minute. */
  queryLease?: number | string;
  /** How often the wait re-reads the space between folds; default 100 ms. */
  readThroughMillis?: number;
  /** The agent the queries are written as (v0.1.13); default the peer-signed `requester`. */
  agent?: AgentIdentity | null;
  /**
   * Whether `items` through a card checks typed answers (srad/a2ui-remix.md §6.8, Phase C decision 2); default true.
   * `false` opts every read out; `items(..., { check: false })` opts one out.
   */
  checkSchemas?: boolean;
  /**
   * The resolver the default check uses; default one over this client's peer (its cached ads, then the group's),
   * trusting every admitted peer's schema cards, reading each card by query through this client, unchecked.
   */
  schemaCards?: SchemaCards | null;
  /** How long the default resolver waits for a schema card's issuer; default 5 s. */
  schemaTimeout?: number | string;
};

/** The peer id of an issuer agent id (`<peer>/<name>`). */
function peerOf(issuer: string): string {
  const slash = issuer.indexOf("/");
  return slash < 0 ? issuer : issuer.slice(0, slash);
}

/** A trusted result read from the space, and its writer as the space verified it. */
type Read = { result: DataResult; writer: string };

/** Whether a result written by `issuer` for `asset` is trusted. */
type Trust = (issuerPeer: string, asset: string) => boolean;

function trustOf(trusted: Set<string>, authorizer: Authorizer | null): Trust {
  if (authorizer !== null) {
    return (peer, asset) => authorizer.permits(peer, "CONNECTOR_SERVE", asset);
  }
  return (peer) => trusted.size === 0 || trusted.has(peer);
}

/** The `DataQueryClient` of Java: fetch by asset and parameters, pull-once by canonical hash. */
export class DataQueryClient {
  /** Fetches answered by a live space result, with no source execution. */
  cacheHits = 0;
  /** Fetches that wrote a query entry for a connector to execute. */
  queriesSent = 0;
  readonly space: Space;
  private readonly requester: string;
  private readonly trust: Trust;
  private readonly queryLease: number;
  private readonly readThroughMillis: number;
  private readonly checkSchemas: boolean;
  private readonly schemaTimeout: number | string;
  private resolver: SchemaCards | null;

  constructor(readonly peer: Peer, options: DataQueryClientOptions) {
    this.requester = options.requester;
    this.space = new Space(peer, options.dataSpace ?? DEFAULT_DATA_SPACE, options.agent ?? null, options.requester);
    this.trust = trustOf(new Set(options.trustedConnectors ?? []), options.authorizer ?? null);
    this.queryLease = durationMillis(options.queryLease ?? "1m");
    this.readThroughMillis = options.readThroughMillis ?? 100;
    this.checkSchemas = options.checkSchemas ?? true;
    this.schemaTimeout = options.schemaTimeout ?? "5s";
    this.resolver = options.schemaCards ?? null;
    peer.pullSpace(this.space.name);
  }

  /** The resolver the default check uses: the one given, else one over this client's peer, made on first use. */
  get schemaCards(): SchemaCards {
    if (this.resolver === null) {
      this.resolver = new SchemaCards(peerCards(this.peer), { querier: querierOf(this, this.schemaTimeout) });
    }
    return this.resolver;
  }

  /**
   * Fetches one asset query, pull-once: a trusted live result for the
   * canonical hash answers at once; otherwise a query is written and the
   * connector's result awaited. Null when no connector answered in time.
   */
  /**
   * Fetches typed items (DataQueryClient.items, SPEC §6.1a). Given a card, it
   * asks for items only when the card lists `items` in its `results` key, and
   * text rows otherwise, and accepts a result only from the card's issuer
   * (SPEC §6.1a). Given an asset name, it always asks for items.
   * Read the answer with `itemsOf` or `valuesOf`, which read both forms. `schema`
   * names one of the card's `conformsTo` schemas (`schema:<iri>@<version>` in `accepts`).
   *
   * A typed answer is checked by default (srad/a2ui-remix.md §6.8, Phase C decision 2) with `SchemaCards.check`
   * (`checked`): the result entry's verified writer against the card's issuer, the schema against the card's
   * `conformsTo`, the digest against a verified schema card, and each item against the schema (an aggregate's
   * items are not checked as records). A result with an `issuer`, `not-declared` or `digest` finding is refused:
   * no items, `errorCode` `untrusted-result`. An item that fails its schema is left out. `findings` holds what was
   * found; `unresolved` (no schema card can be read) leaves the result standing. Given an asset name there is no
   * data card, so only the digest and the items are checked. `{ check: false }` (or the client's
   * `checkSchemas: false`) opts out and returns the result as it came.
   */
  async items(asset: string | Dict, parameters: StringMap, timeout: number | string = "30s",
              schema: SchemaRef | null = null, options: ItemsOptions = {}): Promise<Fetched | null> {
    const card = typeof asset === "string" ? null : asset;
    let fetched: Fetched | null;
    if (schema !== null) {
      // srad/a2ui-remix.md §6.3.6 L4: name one of the data card's schemas; the provider answers in it
      // or refuses with the errorCode unknown-schema
      const accepts = [ITEMS, acceptSchema(schema)];
      fetched = card === null ? await this.fetch(String(asset), parameters, timeout, accepts)
        : await this.fetch(String(card["asset"]), parameters, timeout, accepts, String(card["issuer"]));
    } else if (card === null) {
      fetched = await this.fetch(String(asset), parameters, timeout, [ITEMS]);
    } else {
      fetched = await this.fetch(String(card["asset"]), parameters, timeout, answersItems(card) ? [ITEMS] : [],
        String(card["issuer"]));
    }
    if (fetched === null || !(options.check ?? this.checkSchemas) || !fetched.result.typed() || fetched.result.error) {
      return fetched;
    }
    const held = await checked(this.schemaCards, fetched.result, card, fetched.writer ?? null, parameters);
    return { result: held.result, fromCache: fetched.fromCache, writer: fetched.writer ?? null, findings: held.findings };
  }

  async fetch(asset: string, parameters: StringMap, timeout: number | string = "30s", accepts: string[] = [],
              cardIssuer: string | null = null): Promise<Fetched | null> {
    const hash = canonicalHash(asset, parameters, accepts);
    const template = new Template<Dict>(DataResult.schema, { queryHash: eq(hash) });
    const trusted = (issuer: string, forAsset: string): boolean =>
      (cardIssuer === null || peerOf(issuer) === cardIssuer) && this.trust(peerOf(issuer), forAsset);
    const live = this.readTrusted(template, trusted);
    if (live !== null) {
      this.cacheHits += 1;
      return { result: live.result, fromCache: true, writer: live.writer };
    }
    // Subscribe before writing the query so the answer cannot slip between the write and the
    // wait; the listener applies the same issuer filter.
    let resolve!: (read: Read) => void;
    const answer = new Promise<Read>((r) => { resolve = r; });
    const subscription = this.space.watch(template, (event) => {
      if (event.kind === WRITTEN && trusted(event.entry.issuer, asset)) {
        resolve({ result: DataResult.from(event.entry.value), writer: event.entry.issuer });
      }
    });
    try {
      this.queriesSent += 1;
      this.space.write(new DataQuery(hash, asset, parameters, this.requester, accepts), this.queryLease);
      const read = await this.await(answer, template, durationMillis(timeout), trusted);
      return read === null ? null : { result: read.result, fromCache: false, writer: read.writer };
    } finally {
      subscription.close();
    }
  }

  /** Waits for the subscription, re-reading the space between checks (pulling it, so a late fold arrives). */
  private async await(answer: Promise<Read>, template: Template<Dict>, timeoutMillis: number,
                      trusted: (issuer: string, asset: string) => boolean): Promise<Read | null> {
    const deadline = Date.now() + timeoutMillis;
    while (true) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        return null;
      }
      const slice = Math.min(remaining, this.readThroughMillis);
      const result = await Promise.race([answer, new Promise<null>((r) => setTimeout(() => r(null), slice))]);
      if (result !== null) {
        return result;
      }
      const read = this.readTrusted(template, trusted);
      if (read !== null) {
        return read;
      }
      this.peer.pullSpace(this.space.name);
    }
  }

  private readTrusted(template: Template<Dict>, trusted: (issuer: string, asset: string) => boolean): Read | null {
    for (const entry of this.space.entries(template, 16, true)) {
      const result = DataResult.from(entry.value);
      if (trusted(entry.issuer, result.asset)) {
        return { result, writer: entry.issuer };
      }
    }
    return null;
  }
}

/** The live AssetCards the ads stream carried, optionally only those of one asset. */
export function assetCards(peer: Peer, asset: string | null = null): Dict[] {
  const now = peer.now();
  return [...peer.ads.values()]
    .filter((e) => e.type === ASSET_CARD_TYPE && e.expires > now && (asset === null || e.ad["asset"] === asset))
    .map((e) => e.ad);
}

export type InvokeOptions = {
  /** How long to wait for the connector's result; default 30 s. */
  timeoutMillis?: number;
  /** The lease on the invocation entry; default 5 minutes. */
  lease?: number | string;
  /** The invocation id; default a fresh UUID. Pass the earlier id to retry an invocation. */
  invocationId?: string;
  /** How often the wait re-reads the space between folds; default 100 ms. */
  readThroughMillis?: number;
};

/**
 * `AssetInvocations.invoke` (JS-C-10): writes an `AssetInvocation` for the
 * card's asset into `space` and resolves with the `AssetInvocationResult`
 * the card's issuer writes for it, or null at the timeout. The invocation
 * id is minted here and carried in the entry, so a retry (`invocationId`
 * in the options) reaches the target under the same id (JS-C-04).
 */
export async function invoke(space: Space, card: Dict, operation: string, params: StringMap,
                             options: InvokeOptions = {}): Promise<AssetInvocationResult | null> {
  const asset = String(card["asset"]);
  const issuer = String(card["issuer"]);
  const invocationId = options.invocationId ?? bytes.randomUuid();
  const template = new Template<Dict>(AssetInvocationResult.schema, { invocationId: eq(invocationId) });
  const readThrough = options.readThroughMillis ?? 100;
  const fromIssuer = (): AssetInvocationResult | null => {
    for (const entry of space.entries(template, 16, true)) {
      if (peerOf(entry.issuer) === issuer) {
        return AssetInvocationResult.from(entry.value);
      }
    }
    return null;
  };
  let resolve!: (result: AssetInvocationResult) => void;
  const answer = new Promise<AssetInvocationResult>((r) => { resolve = r; });
  const subscription = space.watch(template, (event) => {
    if (event.kind === WRITTEN && peerOf(event.entry.issuer) === issuer) {
      resolve(AssetInvocationResult.from(event.entry.value));
    }
  });
  try {
    space.write(new AssetInvocation(asset, operation, params, invocationId), options.lease ?? "5m");
    const deadline = Date.now() + (options.timeoutMillis ?? 30_000);
    while (true) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        return null;
      }
      const result = await Promise.race([answer,
        new Promise<null>((r) => setTimeout(() => r(null), Math.min(remaining, readThrough)))]);
      if (result !== null) {
        return result;
      }
      const read = fromIssuer();
      if (read !== null) {
        return read;
      }
      space.peer.pullSpace(space.name);
    }
  } finally {
    subscription.close();
  }
}
