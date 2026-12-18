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
 * Schema cards (SPEC §6.1a; srad/a2ui-remix.md §6.3.5 and §6.3.6 L5), the twin of
 * agentspaces-connect-core's `SchemaCard`, `SchemaCards`, `SchemaCards.Server` and
 * `SchemaRenderings`, and of a connector host's schema runtime:
 *
 * - `SchemaCard`, the view and builder of a schema card, whose id and asset are
 *   `schema.<name>@<version>~<issuer>` and whose digest is `sha256:` over the canonical
 *   document's canonical bytes (RFC 8785 canonical JSON here);
 * - `SchemaCards`, the resolver: local first across trusted publishers, the card's document
 *   read by query from its issuer (or from a bundle), its digest checked, cached by digest;
 *   the `conflict`, `digest`, `unresolved`, `issuer`, `not-declared` and `schema` findings,
 *   and an aggregate's items not checked as records;
 * - `SchemaServer`, the provider that publishes and answers a source's schema cards (the
 *   canonical JSON Schema, and the JSON-LD and Malli renderings it derives), `TypedProvider`
 *   and `ConnectorHost`, which runs a provider and its schema cards side by side.
 *
 * A TypeScript peer holds the canonical forms JSON Schema, Malli (canonical EDN), Avro (the
 * Parsing Canonical Form with logical types kept), Iceberg and CSVW (canonical JSON), with Java's
 * digests and Java's JSON Schema mappings (`forms.ts`, srad/a2ui-remix.md §6.8): it verifies a card
 * in any of them and checks items through the JSON Schema it maps to, and a host publishes a
 * `Schema` in any of them. A card whose canonical form is Parquet or Turtle is `unresolved` here,
 * as on a Java peer whose classpath lacks the form, and its data stands unchecked. Portable: no
 * Node module is imported.
 */

import { Peer, bytes, cbor, cryptoPort, instantIso } from "@agentspaces/client";
import type { wire } from "@agentspaces/client";
import type { Fetched } from "./client.js";
import { CANONICAL_SCHEMA, DataCard, canonicalJson, formatConformsTo, schemaDigest } from "./datacards.js";
import { DATA_QUERY_CAPABILITY, DataResult, ITEMS, Item, RESULTS, SchemaRef, UNKNOWN_SCHEMA,
  canonicalStrings } from "./entries.js";
import type { StringMap } from "./entries.js";
import type { AssetProvider, ItemsResult, QueryResult } from "./provider.js";
import { itemsFailed, queryFailed, queryResult } from "./provider.js";
import { ASSET_CARD_TYPE, ConnectorRuntime } from "./runtime.js";
import { EdnDouble, EdnMap, EdnSymbol, Keyword, formDigest, formJsonSchema, holds, isDouble, parseJson } from "./forms.js";
import type { ConnectorOptions } from "./runtime.js";

type Dict = wire.Dict;

/** The prefix of a schema card's shape, `schema:<iri>@<version>`. */
export const SHAPE_PREFIX = "schema:";
/** The `access.kind` of a schema card. */
export const KIND = "schema";
/** The canonical form's media type, JSON Schema 2020-12. */
export const CANONICAL = CANONICAL_SCHEMA;
/** The JSON-LD rendering's media type. */
export const JSON_LD = "application/ld+json";
/** The Malli form's media type (D24). */
export const MALLI = "application/edn;profile=malli";
/** EDN data's media type. */
export const EDN = "application/edn";
/** The query parameter that names a rendering; the canonical form when absent. */
export const FORMAT = "format";
/** A schema card's freshness: long, since a version never changes. */
export const FRESHNESS = "P30D";

/** The `access` keys of a schema card (SPEC §6.1a). */
export const ACCESS = { kind: "kind", iri: "iri", version: "version", form: "form", digest: "digest", query: "query",
  parameters: "parameters", root: "root", size: "size", renderings: "renderings", identity: "identity",
  extends: "extends", supersedes: "supersedes" } as const;

function list(text: unknown): string[] {
  return String(text ?? "").split(",").map((s) => s.trim()).filter((s) => s.length > 0);
}

function hex(data: Uint8Array): string {
  return bytes.toHex(data);
}

/** The digest of a rendering's text: `sha256:` and the hex SHA-256 of its UTF-8 bytes. */
export function textDigest(text: string): string {
  return `sha256:${hex(cryptoPort().sha256(bytes.utf8(text)))}`;
}

/** A version from a digest, for a schema that names none: the first 12 hex digits. */
export function versionOf(digest: string): string {
  return (digest.startsWith("sha256:") ? digest.slice(7) : digest).slice(0, 12);
}

/** Whether a query's parameters ask for an aggregate (`groupBy` or `metrics`): its items are groups, not records. */
export function aggregate(parameters: StringMap | null | undefined): boolean {
  return parameters !== null && parameters !== undefined && ("groupBy" in parameters || "metrics" in parameters);
}

/** A whole number of seconds as java.time.Duration prints it (`PT1H`, `PT15M`, `PT90S`). */
function ttlIso(seconds: number): string {
  const s = Math.floor(seconds);
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  return `PT${h ? `${h}H` : ""}${m ? `${m}M` : ""}${r || s === 0 ? `${r}S` : ""}`;
}

// ------------------------------------------------------------------ the view

/** The view of a schema asset's AssetCard (`SchemaCard`), shape `schema:<iri>@<version>`. */
export class SchemaCard {
  constructor(readonly card: Dict, readonly iri: string, readonly version: string, readonly digest: string,
              readonly form: string, readonly renderings: string[], readonly query: string,
              readonly parameters: string[], readonly root: string, readonly size: number,
              readonly identity: string[]) {}

  /** The view of a card whose `access.kind` is `schema` and whose shape is `schema:...`; null otherwise. */
  static of(card: Dict | null | undefined): SchemaCard | null {
    if (!card) {
      return null;
    }
    const a = (card["access"] ?? {}) as StringMap;
    if (a[ACCESS.kind] !== KIND || !String(card["shape"] ?? "").startsWith(SHAPE_PREFIX)) {
      return null;
    }
    const size = Number.parseInt(String(a[ACCESS.size] ?? "0").trim(), 10);
    return new SchemaCard(card, a[ACCESS.iri] ?? "", a[ACCESS.version] ?? "", a[ACCESS.digest] ?? "",
      a[ACCESS.form] ?? CANONICAL, list(a[ACCESS.renderings]), a[ACCESS.query] ?? "", list(a[ACCESS.parameters]),
      a[ACCESS.root] ?? "", Number.isFinite(size) ? size : 0, list(a[ACCESS.identity]));
  }

  get ref(): SchemaRef {
    return new SchemaRef(this.iri, this.version, this.digest);
  }

  get servedByQuery(): boolean {
    return this.query.trim().length > 0;
  }

  get bundled(): boolean {
    return this.root.trim().length > 0;
  }

  /** A schema card's asset name, `schema.<name>@<version>~<issuer>`. */
  static asset(name: string, version: string, issuer: string): string {
    return `schema.${name}@${version}~${issuer}`;
  }

  /**
   * A schema card (`SchemaCard.build`): id `aspace://<group>/asset/schema.<name>@<version>~<issuer>`.
   * Throws when it would name neither a query nor a bundle root, since no one could read it.
   */
  static card(options: { group: string; issuer: string; nowMillis: number; ttlSeconds: number; name: string;
                         description?: string; ref: SchemaRef; form?: string; root?: string; size?: number;
                         renderings?: string[]; identity?: string[]; query?: boolean; extras?: StringMap }): Dict {
    const { group, issuer, nowMillis, ttlSeconds, name, ref } = options;
    const form = options.form ?? CANONICAL;
    const query = options.query ?? true;
    const root = options.root ?? "";
    if (!query && !root) {
      throw new Error(`the schema card of ${ref.iri}@${ref.version} names neither a query nor a bundle root: `
        + "a publisher that serves neither publishes no schema card");
    }
    const access: StringMap = { mode: "read-only", [ACCESS.kind]: KIND, [ACCESS.iri]: ref.iri,
      [ACCESS.version]: ref.version, [ACCESS.form]: form, [ACCESS.digest]: ref.digest };
    if (query) {
      Object.assign(access, { [ACCESS.query]: DATA_QUERY_CAPABILITY, [ACCESS.parameters]: FORMAT, [RESULTS]: ITEMS });
    }
    if (root) {
      Object.assign(access, { [ACCESS.root]: root, [ACCESS.size]: String(options.size ?? 0) });
    }
    const forms = [form, ...[...new Set(options.renderings ?? [])].filter((f) => f !== form)];
    access[ACCESS.renderings] = forms.join(",");
    if (options.identity && options.identity.length > 0) {
      access[ACCESS.identity] = options.identity.join(",");
    }
    for (const [k, v] of Object.entries(options.extras ?? {})) {
      if (!(k in access)) {
        access[k] = v;
      }
    }
    const asset = SchemaCard.asset(name, ref.version, issuer);
    return { id: `aspace://${group}/asset/${asset}`, issuer, group, issued: instantIso(nowMillis - (nowMillis % 1000)),
      ttl: ttlIso(ttlSeconds), asset, uri: ref.iri, description: options.description ?? "", shape: ref.shape(),
      freshness: FRESHNESS, costHints: cbor.canonicalMap({}), access: cbor.canonicalMap(canonicalStrings(access)) };
  }
}

/** What a reader found wrong (`SchemaCards.Finding`). */
export type Finding = { kind: "conflict" | "digest" | "issuer" | "not-declared" | "schema" | "unresolved"; iri: string;
  version: string; detail: string; digests: string[]; key: string };

/** A resolved and verified schema card: the JSON Schema its items are checked against, and the renderings at hand. */
export class Resolved {
  constructor(readonly card: SchemaCard, readonly ref: SchemaRef, readonly schema: Dict,
              readonly renderings: Map<string, string>) {}

  get checks(): boolean {
    return Object.keys(this.schema).length > 0;
  }
}

/** The document an answer holds: its one item whose `format` (or key) is the one asked for. */
export function documentOf(items: readonly Item[], format: string | null): string | null {
  const wanted = format || CANONICAL;
  for (const item of items) {
    const text = item.value["text"];
    if (typeof text === "string" && (item.value["format"] === wanted || item.key === wanted)) {
      return text;
    }
  }
  return null;
}

/** What a querier needs of a data query client: `DataQueryClient.items` through a card. */
export type DataClientLike = { items(card: Dict, parameters: StringMap, timeout?: number | string, schema?: SchemaRef | null,
                                     options?: { check?: boolean }): Promise<Fetched | null> };

/** A card's document by query: the card, and the format wanted (the card's canonical form for the canonical document). */
export type Querier = (card: Dict, format: string | null) => Promise<string | null>;

/**
 * `SchemaCards.Querier.of`: a card's document by a `DataQuery` to it through `client`, from the card's
 * issuer only, one answer per query hash for every reader. The canonical form is asked for with no `format`.
 */
export function querierOf(client: DataClientLike, timeout: number | string = "5s"): Querier {
  return async (card, format) => {
    const canonical = String(((card["access"] ?? {}) as StringMap)[ACCESS.form] ?? CANONICAL);
    const parameters: StringMap = !format || format === canonical ? {} : { [FORMAT]: format };
    // unchecked: a schema card's answer names the schema it serves, which no data card declares, and checking
    // it would resolve the very card being read
    const fetched = await client.items(card, parameters, timeout, null, { check: false });
    if (fetched === null || fetched.result.error) {
      return null;
    }
    return documentOf(fetched.result.items, format);
  };
}

/** Where cards are found: the cache first, then the group. */
export type Cards = { local(shape: string): Dict[]; remote(shape: string): Promise<Dict[]> };

/**
 * A TypeScript peer's cards: the AssetCards its ads stream carried. The peer holds the group's ads by
 * gossip, so `remote` pulls the ads and reads them again.
 */
export function peerCards(peer: Peer): Cards {
  const local = (shape: string): Dict[] => {
    const now = peer.now();
    return [...peer.ads.values()].filter((e) => e.type === ASSET_CARD_TYPE && e.expires > now && e.ad["shape"] === shape)
      .map((e) => e.ad);
  };
  return { local, remote: async (shape) => { peer.pullAds(); return local(shape); } };
}

/** The verified cards' cache key: IRI, version and digest (Java's T5). */
function cacheKey(iri: string, version: string, digest: string): string {
  return `${iri}@${version}#${digest}`;
}

function digestOf(card: Dict): string {
  return String(((card["access"] ?? {}) as StringMap)[ACCESS.digest] ?? "");
}

export type SchemaCardsOptions = {
  /** A bundle's bytes by its content root, or null; none by default. */
  fetcher?: (root: string) => Promise<Uint8Array | null>;
  /** A card's document by query; none by default. */
  querier?: Querier;
  /** Receives each finding. */
  findings?: (finding: Finding) => void;
  /** Whose cards count; every admitted peer's by default. */
  trustedIssuer?: (peer: string) => boolean;
};

/** The resolver and checker (`SchemaCards`). */
export class SchemaCards {
  private readonly fetcher: (root: string) => Promise<Uint8Array | null>;
  private readonly querier: Querier;
  private readonly sink: (finding: Finding) => void;
  private readonly trustedIssuer: (peer: string) => boolean;
  private readonly byDigest = new Map<string, Resolved>();
  private readonly renderingsByDigest = new Map<string, string>();
  private readonly reported = new Set<string>();
  private readonly seen: Finding[] = [];

  constructor(private readonly cards: Cards, options: SchemaCardsOptions = {}) {
    this.fetcher = options.fetcher ?? (async () => null);
    this.querier = options.querier ?? (async () => null);
    this.sink = options.findings ?? (() => undefined);
    this.trustedIssuer = options.trustedIssuer ?? (() => true);
  }

  /** Every finding so far, in order. */
  findings(): Finding[] {
    return [...this.seen];
  }

  private report(kind: Finding["kind"], iri: string, version: string, detail: string, digests: string[] = [],
                 key = ""): Finding {
    const finding: Finding = { kind, iri, version, detail, digests, key };
    this.seen.push(finding);
    this.sink(finding);
    return finding;
  }

  /** A reference's verified card, or null (with a finding) when none answers or none verifies. */
  async resolve(ref: SchemaRef): Promise<Resolved | null> {
    if (!ref.digest) {
      return this.resolveBy(ref.iri, ref.version, null);
    }
    const cached = this.byDigest.get(cacheKey(ref.iri, ref.version, ref.digest));
    if (cached !== undefined) {
      return cached;
    }
    return this.resolveBy(ref.iri, ref.version, ref.digest);
  }

  private async resolveBy(iri: string, version: string, digest: string | null): Promise<Resolved | null> {
    const shape = `${SHAPE_PREFIX}${iri}@${version}`;
    const id = `${iri}@${version}`;
    let listed = this.cards.local(shape);
    let untrusted = this.untrusted(listed, iri, version);
    let found = this.candidates(listed, iri, version);
    let askedRemote = false;
    if (found.length === 0 || (digest !== null && !found.some((c) => digestOf(c) === digest))) {
      listed = await this.cards.remote(shape);
      untrusted = this.untrusted(listed, iri, version);
      found = this.candidates(listed, iri, version);
      askedRemote = true;
    }
    let chosen = await this.choose(found, iri, version, digest);
    if (chosen === null) {
      return null;
    }
    const tried = new Map<string, string>();
    let verified = await this.firstVerified(chosen, tried);
    if (verified !== null) {
      return verified;
    }
    if (!askedRemote) {
      // the cache held a card that cannot be read: ask the group before giving up
      listed = await this.cards.remote(shape);
      untrusted = Math.max(untrusted, this.untrusted(listed, iri, version));
      chosen = await this.choose(this.candidates(listed, iri, version).filter((c) => !tried.has(String(c["id"]))), iri,
        version, digest);
      if (chosen === null) {
        return null;
      }
      verified = await this.firstVerified(chosen, tried);
      if (verified !== null) {
        return verified;
      }
    }
    let detail = tried.size === 0
      ? `no schema card answers for ${id}${digest === null ? "" : ` with digest ${digest}`}`
      : `no schema card of ${id} could be read; tried ${tried.size} (${[...tried.values()].join(", ")})`;
    if (untrusted > 0) {
      detail += `; ${untrusted} card(s) from issuers this reader does not trust were left out`;
    }
    const key = `unresolved:${id}:${digest ?? ""}:${[...tried.keys()].sort().join(",")}:${untrusted}`;
    if (!this.reported.has(key)) {
      this.reported.add(key);
      this.report("unresolved", iri, version, detail, digest === null ? [] : [digest]);
    }
    return null;
  }

  /**
   * The cards to try: those of the reference's digest, or, with no digest named, all of them unless the group
   * publishes the IRI and version under two digests (a conflict, reported once; then null).
   *
   * Java's T2 (srad/a2ui-remix.md §10.38): the digests counted are those of the cards live now (the ones `cards`
   * lists, which lapse with their leases), and only those whose card verifies, judged again on each resolve. A
   * conflict clears once the stale card lapses (and is reported again if it returns), and an unreadable or forged
   * card of a trusted issuer raises no conflict of its own.
   */
  private async choose(found: Dict[], iri: string, version: string, digest: string | null): Promise<Dict[] | null> {
    const id = `${iri}@${version}`;
    if (digest !== null) {
      return found.filter((c) => digestOf(c) === digest);
    }
    const byDigestOf = new Map<string, Dict[]>();
    for (const card of found) {
      const list = byDigestOf.get(digestOf(card)) ?? [];
      list.push(card);
      byDigestOf.set(digestOf(card), list);
    }
    if (byDigestOf.size <= 1) {
      this.clearConflict(id);
      return found;
    }
    const tried = new Map<string, string>();
    const verified: string[] = [];
    let chosen: Dict[] | null = null;
    for (const [d, cards] of byDigestOf) {
      if (await this.firstVerified(cards, tried) !== null) {
        verified.push(d);
        chosen = cards;
      }
    }
    if (verified.length > 1) {
      const sorted = verified.sort();
      const key = `conflict:${id}:${sorted.join(",")}`;
      if (!this.reported.has(key)) {
        this.reported.add(key);
        this.report("conflict", iri, version, `the schema ${id} is published with ${sorted.length} digests`, sorted);
      }
      return null;
    }
    this.clearConflict(id);
    return chosen ?? found;
  }

  /** A conflict that cleared is reported again if it comes back. */
  private clearConflict(id: string): void {
    for (const key of [...this.reported]) {
      if (key.startsWith(`conflict:${id}:`)) {
        this.reported.delete(key);
      }
    }
  }

  /**
   * The digests of the IRI and version that a trusted card live now publishes and verifies (T2): what a result's
   * digest is judged against when it resolves to none of them.
   */
  private async verifiedDigests(iri: string, version: string): Promise<Set<string>> {
    const byDigestOf = new Map<string, Dict[]>();
    for (const card of this.candidates(this.cards.local(`${SHAPE_PREFIX}${iri}@${version}`), iri, version)) {
      const list = byDigestOf.get(digestOf(card)) ?? [];
      list.push(card);
      byDigestOf.set(digestOf(card), list);
    }
    const out = new Set<string>();
    const tried = new Map<string, string>();
    for (const [d, cards] of byDigestOf) {
      if (await this.firstVerified(cards, tried) !== null) {
        out.add(d);
      }
    }
    return out;
  }

  private async firstVerified(chosen: Dict[], tried: Map<string, string>): Promise<Resolved | null> {
    for (const card of chosen) {
      const id = String(card["id"]);
      if (tried.has(id)) {
        continue;
      }
      tried.set(id, String(card["issuer"]));
      const verified = await this.verify(card);
      if (verified !== null) {
        return verified;
      }
    }
    return null;
  }

  private matching(cards: Dict[], iri: string, version: string): Dict[] {
    return cards.filter((c) => {
      const a = (c["access"] ?? {}) as StringMap;
      return a[ACCESS.kind] === KIND && a[ACCESS.iri] === iri && a[ACCESS.version] === version;
    });
  }

  private untrusted(cards: Dict[], iri: string, version: string): number {
    return this.matching(cards, iri, version).filter((c) => !this.trustedIssuer(String(c["issuer"]))).length;
  }

  private candidates(cards: Dict[], iri: string, version: string): Dict[] {
    return this.matching(cards, iri, version).filter((c) => this.trustedIssuer(String(c["issuer"])) && digestOf(c) !== "");
  }

  /**
   * Reads a schema card's canonical document, by query when it names `access.query` (else, or when
   * unanswered, from its bundle), and checks it against the card's digest.
   */
  async verify(card: Dict): Promise<Resolved | null> {
    const view = SchemaCard.of(card);
    if (view === null) {
      this.report("unresolved", String(card["uri"] ?? ""), "", `the card ${String(card["id"])} is no schema card`);
      return null;
    }
    const { digest, iri, version } = view;
    // Java's T5: a digest verified for one IRI, version and form is never reused for another
    const cached = this.byDigest.get(cacheKey(iri, version, digest));
    if (cached !== undefined && (cached.card.form || CANONICAL) === (view.form || CANONICAL)) {
      return new Resolved(view, cached.ref, cached.schema, cached.renderings);
    }
    if (!view.servedByQuery && !view.bundled) {
      this.report("unresolved", iri, version, "the schema card names neither a query nor a bundle root", [digest]);
      return null;
    }
    const form = view.form || CANONICAL;
    if (!holds(form)) {
      // Parquet and Turtle are Java's (§6.3.6 L1, §6.8): the data stands unchecked
      this.report("unresolved", iri, version, `the schema card's canonical form ${form} is not a canonical form `
        + "this reader holds", [digest]);
      return null;
    }
    if (form !== CANONICAL) {
      if (!view.servedByQuery) {
        this.report("unresolved", iri, version, `a schema card whose canonical form is ${form} is read by query; a `
          + "bundle carries a JSON Schema canonical form only", [digest]);
        return null;
      }
      return this.verifyForm(card, view, form);
    }
    if (view.servedByQuery) {
      const text = await this.querier(card, CANONICAL);
      if (text !== null) {
        let schema: Dict;
        try {
          schema = parseSchema(text);
        } catch (e) {
          this.report("digest", iri, version, `the schema card's answer is not a JSON Schema document: ${message(e)}`,
            [digest]);
          return null;
        }
        const actual = schemaDigest(schema);
        if (actual !== digest) {
          this.report("digest", iri, version, `the queried canonical document has digest ${actual} where the card `
            + `names ${digest}`, [digest, actual]);
          return null;
        }
        return this.remember(new Resolved(view, view.ref, schema, new Map([[CANONICAL, canonicalJson(schema)]])));
      }
      if (!view.bundled) {
        this.report("unresolved", iri, version, `the issuer of ${String(card["asset"])} did not answer its query`,
          [digest]);
        return null;
      }
    }
    const raw = await this.fetcher(view.root);
    if (raw === null) {
      this.report("unresolved", iri, version, `nobody served the bundle ${view.root}`, [digest]);
      return null;
    }
    let files: Dict;
    let schema: Dict;
    try {
      const manifest = JSON.parse(new TextDecoder().decode(raw)) as Dict;
      files = (manifest["renderings"] ?? null) as Dict;
      const canonical = files === null || typeof files !== "object" ? null : files[CANONICAL] as Dict | undefined;
      if (!canonical || typeof canonical["text"] !== "string") {
        throw new Error("no canonical rendering");
      }
      schema = parseSchema(String(canonical["text"]));
    } catch (e) {
      this.report("digest", iri, version, `the bundle ${view.root} is not a schema bundle: ${message(e)}`, [digest]);
      return null;
    }
    const actual = schemaDigest(schema);
    if (actual !== digest) {
      this.report("digest", iri, version, `the bundle's canonical document has digest ${actual} where the card `
        + `names ${digest}`, [digest, actual]);
      return null;
    }
    const renderings = new Map<string, string>([[CANONICAL, canonicalJson(schema)]]);
    for (const [name, r] of Object.entries(files)) {
      const rendering = r as Dict;
      if (name === CANONICAL || rendering === null || typeof rendering !== "object" || typeof rendering["text"] !== "string") {
        continue;
      }
      const held = textDigest(String(rendering["text"]));
      if (held === rendering["digest"]) {
        renderings.set(name, String(rendering["text"]));
      } else {
        this.report("digest", iri, version, `the rendering ${name} has digest ${held} where the manifest names `
          + `${String(rendering["digest"])}`, [String(rendering["digest"]), held]);
      }
    }
    return this.remember(new Resolved(view, view.ref, schema, renderings));
  }

  /**
   * A card whose canonical form is not JSON Schema (`SchemaCards.verifyForm`): read by query, its digest taken
   * over the form's canonical bytes, its items checked through the JSON Schema it maps to.
   */
  private async verifyForm(card: Dict, view: SchemaCard, form: string): Promise<Resolved | null> {
    const { digest, iri, version } = view;
    const text = await this.querier(card, form);
    if (text === null) {
      this.report("unresolved", iri, version, `the issuer of ${String(card["asset"])} did not answer its query`, [digest]);
      return null;
    }
    let actual: string;
    try {
      actual = formDigest(form, text);
    } catch (e) {
      this.report("digest", iri, version, `the schema card's answer is not a ${form} document: ${message(e)}`, [digest]);
      return null;
    }
    if (actual !== digest) {
      this.report("digest", iri, version, `the queried canonical ${form} document has digest ${actual} where the card `
        + `names ${digest}`, [digest, actual]);
      return null;
    }
    let schema: Dict;
    try {
      schema = formJsonSchema(form, text);
    } catch (e) {
      // the digest holds, but the document says what JSON Schema cannot: the data stands unchecked
      this.report("unresolved", iri, version, `the canonical ${form} document maps to no JSON Schema, so its items `
        + `stand unchecked: ${message(e)}`, [digest]);
      return null;
    }
    const renderings = new Map<string, string>([[form, text]]);
    if (Object.keys(schema).length > 0) {
      renderings.set(CANONICAL, canonicalJson(schema));
    }
    return this.remember(new Resolved(view, view.ref, schema, renderings));
  }

  private remember(resolved: Resolved): Resolved {
    this.byDigest.set(cacheKey(resolved.ref.iri, resolved.ref.version, resolved.ref.digest), resolved);
    return resolved;
  }

  /** One rendering of a verified card: one at hand, else by query to the card's issuer, kept by digest. */
  async rendering(resolved: Resolved, format: string | null = null): Promise<string | null> {
    const wanted = format || resolved.card.form || CANONICAL;
    const held = resolved.renderings.get(wanted);
    if (held !== undefined) {
      return held;
    }
    const key = `${resolved.ref.digest}|${wanted}`;
    const kept = this.renderingsByDigest.get(key);
    if (kept !== undefined) {
      return kept;
    }
    if (!resolved.card.servedByQuery || !resolved.card.renderings.includes(wanted)) {
      return null;
    }
    const text = await this.querier(resolved.card.card, wanted);
    if (text !== null) {
      this.renderingsByDigest.set(key, text);
    }
    return text;
  }

  /**
   * Checks a typed result against the schema it names (`SchemaCards.check`): the issuer is the data
   * card's; the schema one the card lists in `conformsTo` (`not-declared`); the digest one a trusted
   * card publishes (`digest`); each failing item a `schema` finding. With no trusted card the result
   * stands unchecked (`unresolved`). An aggregate's items are not checked as records.
   */
  async check(result: DataResult, dataCard: DataCard | Dict | null = null, issuer: string | null = null,
              isAggregate = false): Promise<Finding[]> {
    const out: Finding[] = [];
    const ref = result.schema;
    if (ref === null) {
      return out;
    }
    const card = dataCard === null ? null : dataCard instanceof DataCard ? dataCard : DataCard.of(dataCard);
    if (card !== null && issuer !== null && peerOf(String(card.card["issuer"])) !== peerOf(issuer)) {
      out.push(this.report("issuer", ref.iri, ref.version, `the result came from ${issuer}, not the card's issuer `
        + `${String(card.card["issuer"])}`, [ref.digest]));
      return out;
    }
    if (card !== null && card.declared(ref) === null) {
      out.push(this.report("not-declared", ref.iri, ref.version, `the result names ${ref.iri}@${ref.version} `
        + `(${ref.digest}), which the data card ${String(card.card["asset"])} does not list in conformsTo `
        + `${formatConformsTo(card.conformsTo)}`, [ref.digest]));
      return out;
    }
    const resolved = await this.resolve(ref);
    if (resolved === null) {
      const published = await this.verifiedDigests(ref.iri, ref.version);
      if (published.size > 0 && !published.has(ref.digest)) {
        out.push({ kind: "digest", iri: ref.iri, version: ref.version, detail: `no verified schema card has the `
          + `result's digest ${ref.digest}; the schema is published with [${[...published].sort().join(", ")}]`,
          digests: [ref.digest], key: "" });
      } else {
        out.push({ kind: "unresolved", iri: ref.iri, version: ref.version, detail: `no schema card for `
          + `${ref.iri}@${ref.version} could be resolved; the result's items stand unchecked against their schema`,
          digests: [ref.digest], key: "" });
      }
      return out;
    }
    if (!isAggregate) {
      out.push(...this.checkItems(resolved, result.items));
    }
    return out;
  }

  /** A finding per item that fails a verified schema. */
  checkItems(resolved: Resolved, items: readonly Item[]): Finding[] {
    const out: Finding[] = [];
    if (!resolved.checks) {
      return out;
    }
    for (const item of items) {
      if (item.deleted) {
        continue;
      }
      const problems: string[] = [];
      checkValue(resolved.schema, item.value, "", problems);
      if (problems.length > 0) {
        out.push(this.report("schema", resolved.ref.iri, resolved.ref.version, problems.join("; "),
          [resolved.ref.digest], item.key));
      }
    }
    return out;
  }
}

/** The finding kinds that make a whole result untrusted (the feed's `AssetBindings.UNTRUSTED`). */
export const UNTRUSTED: ReadonlySet<string> = new Set(["issuer", "not-declared", "digest"]);
/** The `errorCode` of a result a reader refused (never written to the space). */
export const UNTRUSTED_RESULT = "untrusted-result";

/**
 * A typed result as a reader's default check leaves it (srad/a2ui-remix.md §6.8, Phase C decision 2), the rule of the
 * feed's `AssetBindings.checked`: `SchemaCards.check` with the result entry's verified writer as the issuer, the queried
 * card as the data card, and an aggregate's items not checked as records. A result with an `issuer`, `not-declared` or
 * `digest` finding is refused whole (no items, `errorCode` `untrusted-result`); an item with a `schema` finding is left
 * out and the others stand; `unresolved` stands. A text-row or failed result passes as it came.
 */
export async function checked(resolver: SchemaCards, result: DataResult, card: Dict | null, writer: string | null,
                              parameters: StringMap | null = null): Promise<{ result: DataResult; findings: Finding[] }> {
  if (!result.typed() || result.error) {
    return { result, findings: [] };
  }
  const findings = await resolver.check(result, card, writer, aggregate(parameters));
  const untrusted = findings.find((f) => UNTRUSTED.has(f.kind));
  if (untrusted !== undefined) {
    return { result: new DataResult(result.queryHash, result.asset, [], `the result of ${result.asset} does not hold: `
      + untrusted.detail, result.servedBy, result.schema, [], null, result.asOf, UNTRUSTED_RESULT), findings };
  }
  const bad = new Set(findings.filter((f) => f.kind === "schema").map((f) => f.key));
  if (bad.size === 0) {
    return { result, findings };
  }
  return { result: new DataResult(result.queryHash, result.asset, result.rows, result.error, result.servedBy, result.schema,
    result.items.filter((i) => !bad.has(i.key)), result.page, result.asOf, result.errorCode), findings };
}

function message(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function peerOf(issuer: string): string {
  const slash = issuer.indexOf("/");
  return slash < 0 ? issuer : issuer.slice(0, slash);
}

/**
 * A schema document from its JSON text; throws when it is not a JSON object. A number written with a fraction
 * or an exponent is remembered as a double (`isDouble`), so a whole double bound renders in Malli as Java
 * renders it (`1.0`).
 */
export function parseSchema(text: string): Dict {
  let value: unknown;
  try {
    value = parseJson(text);
  } catch (e) {
    throw new Error(`not JSON: ${message(e)}`);
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("a schema is a JSON object");
  }
  return value as Dict;
}

// ------------------------------------------------------------------ item checks

const TIME = /^\d{2}:\d{2}(:\d{2}(\.\d+)?)?([zZ]|[+-]\d{2}:\d{2})?$/;
const DATE = /^(\d{4})-(\d{2})-(\d{2})$/;
const DATE_TIME = /^(\d{4}-\d{2}-\d{2})[Tt](\d{2}):(\d{2})(:(\d{2})(\.\d+)?)?([zZ]|[+-](\d{2}):(\d{2}))$/;
const DECIMAL = /^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$/;

function validDate(text: string): boolean {
  const m = DATE.exec(text);
  if (!m) {
    return false;
  }
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const date = new Date(Date.UTC(y, mo - 1, d));
  return date.getUTCFullYear() === y && date.getUTCMonth() === mo - 1 && date.getUTCDate() === d;
}

function validClock(h: number, m: number, s: number): boolean {
  return h < 24 && m < 60 && s < 60;
}

function typeHolds(type: unknown, value: unknown): boolean {
  if (Array.isArray(type)) {
    return type.some((t) => typeHolds(t, value));
  }
  switch (String(type)) {
    case "string": return typeof value === "string";
    case "integer": return (typeof value === "number" && Number.isInteger(value)) || typeof value === "bigint";
    case "number": return typeof value === "number" || typeof value === "bigint";
    case "boolean": return typeof value === "boolean";
    case "object": return value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof Uint8Array);
    case "array": return Array.isArray(value);
    case "null": return value === null || value === undefined;
    default: return true;
  }
}

function sameValue(a: unknown, b: unknown): boolean {
  if ((typeof a === "number" || typeof a === "bigint") && (typeof b === "number" || typeof b === "bigint")) {
    return Number(a) === Number(b);
  }
  return a === b;
}

function formatHolds(format: string, text: string): boolean {
  switch (format) {
    case "date": return validDate(text);
    case "date-time": {
      const m = DATE_TIME.exec(text);
      return m !== null && validDate(m[1]!) && validClock(Number(m[2]), Number(m[3]), Number(m[5] ?? 0))
        && (m[8] === undefined || (Number(m[8]) < 24 && Number(m[9]) < 60));
    }
    case "time": {
      if (!TIME.test(text)) {
        return false;
      }
      const [h, m, s] = text.replace(/([zZ]|[+-]\d{2}:\d{2})$/, "").split(":").map((p) => Number.parseFloat(p));
      return validClock(h!, m!, s ?? 0);
    }
    case "decimal": return DECIMAL.test(text);
    default: return true;
  }
}

function javaText(v: unknown): string {
  if (Array.isArray(v)) {
    return `[${v.map(javaText).join(", ")}]`;
  }
  return v === null || v === undefined ? "null" : String(v);
}

function join(path: string, name: string): string {
  return path ? `${path}.${name}` : name;
}

/**
 * The JSON Schema subset a reader checks an item against (`SchemaCards.Schemas`): `type`, `required`,
 * `properties`, `items`, `enum`, and the formats of the value rules. Anything else is not checked.
 */
export function checkValue(schema: Dict, value: unknown, path: string, problems: string[]): void {
  const type = schema["type"];
  if (type !== undefined && type !== null && !typeHolds(type, value)) {
    problems.push(`${path || "the item"} is not ${javaText(type)}`);
    return;
  }
  const choices = schema["enum"];
  if (Array.isArray(choices) && !choices.some((c) => sameValue(c, value))) {
    problems.push(`${path || "the item"} is not one of ${javaText(choices)}`);
  }
  const format = schema["format"];
  if (typeof value === "string" && typeof format === "string" && !formatHolds(format, value)) {
    problems.push(`${path} is not a ${format}: ${value}`);
  }
  if (value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof Uint8Array)) {
    const map = value as { [key: string]: unknown };
    if (Array.isArray(schema["required"])) {
      for (const name of schema["required"] as unknown[]) {
        if (!(String(name) in map)) {
          problems.push(`${join(path, String(name))} is required`);
        }
      }
    }
    const properties = schema["properties"];
    if (properties !== null && typeof properties === "object" && !Array.isArray(properties)) {
      for (const [name, sub] of Object.entries(properties as Dict)) {
        const field = map[name];
        if (field !== null && field !== undefined && sub !== null && typeof sub === "object" && !Array.isArray(sub)) {
          checkValue(sub as Dict, field, join(path, name), problems);
        }
      }
    }
  }
  const items = schema["items"];
  if (Array.isArray(value) && items !== null && typeof items === "object" && !Array.isArray(items)) {
    value.forEach((element, i) => checkValue(items as Dict, element, `${path}[${i}]`, problems));
  }
}

// ------------------------------------------------------------------ renderings

const ANNOTATIONS = new Set(["$schema", "$id", "$comment", "title", "description", "default", "examples", "readOnly",
  "writeOnly", "deprecated", "contentMediaType", "contentEncoding"]);
const MAPPED = new Set(["type", "properties", "required", "additionalProperties", "items", "enum", "const", "format",
  "minLength", "maxLength", "pattern", "minimum", "maximum", "minItems", "maxItems"]);
const KEYWORD = /^[A-Za-z*+!_'?<>=\-][A-Za-z0-9*+!_'?<>=.\-]*(\/[A-Za-z0-9*+!_'?<>=.\-]+)?$/;

export { EdnSymbol, Keyword };

/** A number of a JSON Schema document as Java's EDN writer sees it: a double stays one, however whole (`1.0`). */
function ednNumber(holder: object, key: string | number, value: unknown): unknown {
  return typeof value === "number" && Number.isInteger(value) && isDouble(holder, key) ? new EdnDouble(value) : value;
}

/**
 * The Malli rendering of a JSON Schema document (`SchemaRenderings.malli`, D24), as EDN text.
 * Throws, naming the path, for a keyword it does not map.
 */
export function malli(schema: Dict): string {
  return edn(toMalli(schema, "#"));
}

function toMalli(s: Dict, path: string): unknown {
  for (const k of Object.keys(s)) {
    if (!MAPPED.has(k) && !ANNOTATIONS.has(k) && !k.startsWith("x-") && k !== "$defs") {
      throw new Error(`Malli: ${path} uses ${k}, which this rendering does not map`);
    }
  }
  if ("const" in s) {
    return [new Keyword("="), ednNumber(s, "const", s["const"])];
  }
  if (Array.isArray(s["enum"])) {
    const values = s["enum"] as unknown[];
    return [new Keyword("enum"), ...values.map((v, i) => ednNumber(values, i, v))];
  }
  let type = s["type"] as unknown;
  if (Array.isArray(type)) {
    const named = type.filter((t) => t !== "null").map(String);
    if (named.length === 1 && type.length === 2) {
      return [new Keyword("maybe"), toMalli({ ...s, type: named[0]! }, path)];
    }
    throw new Error(`Malli: ${path} has the types ${javaText(type)}, which this rendering does not map`);
  }
  if (type === undefined || type === null) {
    if ("properties" in s) {
      type = "object";
    } else if ("items" in s) {
      type = "array";
    } else {
      return new Keyword("any");
    }
  }
  switch (String(type)) {
    case "object": return malliObject(s, path);
    case "array": {
      const items = s["items"];
      const item = items !== null && typeof items === "object" && !Array.isArray(items)
        ? toMalli(items as Dict, `${path}/items`) : new Keyword("any");
      const props = bounds(s, "minItems", "maxItems");
      return [new Keyword("vector"), ...(props.entries.length > 0 ? [props] : []), item];
    }
    case "string": {
      const props = bounds(s, "minLength", "maxLength");
      if (typeof s["format"] === "string") {
        props.entries.push([new Keyword("json-schema/format"), s["format"]]);
      }
      const base = props.entries.length > 0 ? [new Keyword("string"), props] : new Keyword("string");
      if (typeof s["pattern"] === "string") {
        return [new Keyword("and"), base, [new Keyword("re"), s["pattern"]]];
      }
      return base;
    }
    case "integer": return bounded(new Keyword("int"), s);
    case "number": return bounded(new EdnSymbol("number?"), s);
    case "boolean": return new Keyword("boolean");
    case "null": return new Keyword("nil");
    default: throw new Error(`Malli: ${path} has the type ${String(type)}, which this rendering does not map`);
  }
}

function malliObject(s: Dict, path: string): unknown {
  const out: unknown[] = [new Keyword("map")];
  const additional = s["additionalProperties"];
  if (additional === false) {
    out.push(new EdnMap([[new Keyword("closed"), true]]));
  } else if (additional !== undefined && additional !== null && additional !== true) {
    throw new Error(`Malli: ${path} has a schema for additionalProperties, which this rendering does not map`);
  }
  const required = Array.isArray(s["required"]) ? (s["required"] as unknown[]).map(String) : [];
  const properties = s["properties"] !== null && typeof s["properties"] === "object" && !Array.isArray(s["properties"])
    ? s["properties"] as Dict : {};
  for (const [name, sub] of Object.entries(properties)) {
    const schema = sub !== null && typeof sub === "object" && !Array.isArray(sub)
      ? toMalli(sub as Dict, `${path}/properties/${name}`) : new Keyword("any");
    const key = KEYWORD.test(name) ? new Keyword(name) : name;
    out.push(required.includes(name) ? [key, schema] : [key, new EdnMap([[new Keyword("optional"), true]]), schema]);
  }
  for (const r of required) {
    if (!(r in properties)) {
      out.push([KEYWORD.test(r) ? new Keyword(r) : r, new Keyword("any")]);
    }
  }
  return out;
}

function bounded(base: unknown, s: Dict): unknown {
  const props = bounds(s, "minimum", "maximum");
  return props.entries.length > 0 ? [base, props] : base;
}

function bounds(s: Dict, low: string, high: string): EdnMap {
  const out = new EdnMap([]);
  if (typeof s[low] === "number") {
    out.entries.push([new Keyword("min"), ednNumber(s, low, s[low])]);
  }
  if (typeof s[high] === "number") {
    out.entries.push([new Keyword("max"), ednNumber(s, high, s[high])]);
  }
  return out;
}

/**
 * A double as Java's `Double.toString` prints it: the shortest digits; plain between 10^-3 and 10^7
 * (at least one fraction digit), `d.dddE±n` otherwise.
 */
export function javaDouble(d: number): string {
  if (Number.isNaN(d)) {
    return "NaN";
  }
  if (!Number.isFinite(d)) {
    return d > 0 ? "Infinity" : "-Infinity";
  }
  if (d === 0) {
    return Object.is(d, -0) ? "-0.0" : "0.0";
  }
  const sign = d < 0 ? "-" : "";
  const [mantissa, exp] = Math.abs(d).toExponential().split("e") as [string, string];
  const digits = mantissa.replace(".", "").replace(/0+$/, "") || "0";
  const point = Number(exp) + 1;
  const magnitude = Math.abs(d);
  if (magnitude >= 1e-3 && magnitude < 1e7) {
    if (point <= 0) {
      return `${sign}0.${"0".repeat(-point)}${digits}`;
    }
    if (point >= digits.length) {
      return `${sign}${digits}${"0".repeat(point - digits.length)}.0`;
    }
    return `${sign}${digits.slice(0, point)}.${digits.slice(point)}`;
  }
  return `${sign}${digits[0]}.${digits.slice(1) || "0"}E${point - 1}`;
}

/**
 * EDN text as `SchemaRenderings.edn` writes it: maps `{k v, k v}` (text keys that read as keywords
 * become keywords), arrays as vectors, strings with `\"`, `\\`, `\n`, `\r`, `\t` and `\uXXXX`
 * escapes, integral numbers as integers, others as Java prints doubles (`e` for the exponent),
 * booleans, `nil`, keywords and symbols.
 */
export function edn(value: unknown): string {
  const out: string[] = [];
  writeEdn(value, out);
  return out.join("");
}

function writeEdn(v: unknown, out: string[]): void {
  if (v === null || v === undefined) {
    out.push("nil");
  } else if (typeof v === "boolean") {
    out.push(v ? "true" : "false");
  } else if (v instanceof Keyword) {
    out.push(`:${v.name}`);
  } else if (v instanceof EdnSymbol) {
    out.push(v.name);
  } else if (typeof v === "string") {
    ednString(v, out);
  } else if (typeof v === "bigint") {
    out.push(String(v) + (v >= -(2n ** 63n) && v < 2n ** 63n ? "" : "N"));
  } else if (v instanceof EdnDouble) {
    out.push(javaDouble(v.value).replace("E", "e"));
  } else if (typeof v === "number") {
    if (Number.isNaN(v) || !Number.isFinite(v)) {
      out.push(Number.isNaN(v) ? "##NaN" : v > 0 ? "##Inf" : "##-Inf");
    } else if (Number.isInteger(v)) {
      out.push(Number.isSafeInteger(v) ? String(v) : BigInt(v).toString());
    } else {
      out.push(javaDouble(v).replace("E", "e"));
    }
  } else if (v instanceof EdnMap) {
    writeEntries(v.entries, out);
  } else if (Array.isArray(v)) {
    out.push("[");
    v.forEach((x, i) => {
      if (i > 0) {
        out.push(" ");
      }
      writeEdn(x, out);
    });
    out.push("]");
  } else if (typeof v === "object") {
    writeEntries(Object.entries(v as Dict).map(([k, x]) => [KEYWORD.test(k) ? new Keyword(k) : k, x]), out);
  } else {
    ednString(String(v), out);
  }
}

function writeEntries(entries: [unknown, unknown][], out: string[]): void {
  out.push("{");
  entries.forEach(([k, x], i) => {
    if (i > 0) {
      out.push(", ");
    }
    writeEdn(typeof k === "string" && KEYWORD.test(k) ? new Keyword(k) : k, out);
    out.push(" ");
    writeEdn(x, out);
  });
  out.push("}");
}

function ednString(s: string, out: string[]): void {
  out.push('"');
  for (const c of s) {
    const code = c.codePointAt(0)!;
    if (c === '"') {
      out.push('\\"');
    } else if (c === "\\") {
      out.push("\\\\");
    } else if (c === "\n") {
      out.push("\\n");
    } else if (c === "\r") {
      out.push("\\r");
    } else if (c === "\t") {
      out.push("\\t");
    } else if (code < 0x20) {
      out.push(`\\u${code.toString(16).padStart(4, "0")}`);
    } else {
      out.push(c);
    }
  }
  out.push('"');
}

function utf16Order(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * The JSON-LD rendering (`SchemaRenderings.jsonLd`): an OWL class for the document's `$id`, a datatype or
 * object property per property, and a SHACL node shape, as canonical JSON. Throws when it names no `$id`.
 */
export function jsonLd(schema: Dict): string {
  const iri = schema["$id"];
  if (typeof iri !== "string" || iri.trim().length === 0) {
    throw new Error("JSON-LD: the schema names no $id");
  }
  const slashOrHash = iri.endsWith("#") || iri.endsWith("/");
  const base = slashOrHash ? iri : `${iri}#`;
  const nodes: Dict[] = [{ "@id": iri, "@type": "owl:Class",
    "rdfs:label": typeof schema["title"] === "string" ? schema["title"] : iri }];
  const required = Array.isArray(schema["required"]) ? (schema["required"] as unknown[]).map(String) : [];
  const properties = schema["properties"] !== null && typeof schema["properties"] === "object"
    && !Array.isArray(schema["properties"]) ? schema["properties"] as Dict : {};
  const shapeProps: Dict[] = [];
  for (const name of Object.keys(properties).sort(utf16Order)) {
    const def = properties[name];
    const range = xsd(def !== null && typeof def === "object" && !Array.isArray(def) ? def as Dict : {});
    const prop: Dict = { "@id": base + name, "@type": range ? "owl:DatatypeProperty" : "owl:ObjectProperty",
      "rdfs:domain": { "@id": iri } };
    if (range) {
      prop["rdfs:range"] = { "@id": range };
    }
    nodes.push(prop);
    const sp: Dict = { "sh:path": { "@id": base + name } };
    if (range) {
      sp["sh:datatype"] = { "@id": range };
    }
    if (required.includes(name)) {
      sp["sh:minCount"] = 1;
    }
    shapeProps.push(sp);
  }
  nodes.push({ "@id": iri + (slashOrHash ? "Shape" : "#Shape"), "@type": "sh:NodeShape",
    "sh:targetClass": { "@id": iri }, "sh:property": shapeProps });
  return canonicalJson({ "@context": { owl: "http://www.w3.org/2002/07/owl#",
    rdfs: "http://www.w3.org/2000/01/rdf-schema#", sh: "http://www.w3.org/ns/shacl#",
    xsd: "http://www.w3.org/2001/XMLSchema#" }, "@graph": nodes });
}

function xsd(def: Dict): string {
  let type = def["type"] as unknown;
  if (Array.isArray(type)) {
    type = type.map(String).find((t) => t !== "null") ?? "string";
  }
  const format = typeof def["format"] === "string" ? def["format"] : "";
  switch (String(type)) {
    case "integer": return "xsd:integer";
    case "number": return "xsd:double";
    case "boolean": return "xsd:boolean";
    case "object":
    case "array": return "";
    default:
      return ({ date: "xsd:date", "date-time": "xsd:dateTime", time: "xsd:time", decimal: "xsd:decimal" } as
        { [k: string]: string })[format] ?? "xsd:string";
  }
}

/** The renderings a TypeScript host derives from JSON Schema, in the order a card lists them. */
export const STANDARD_RENDERINGS: ReadonlyMap<string, (schema: Dict) => string> = new Map([[JSON_LD, jsonLd], [MALLI, malli]]);

// ------------------------------------------------------------------ serving

/**
 * One schema a provider types its assets with (`SchemaCards.Schema`): the canonical document a host serves on
 * its schema card, JSON Schema by default. An empty digest is computed from the document, and an empty version
 * is then the digest's first 12 hex digits. A schema of another canonical form this peer holds (Malli, Avro,
 * Iceberg, CSVW) gives its form and its text (`Schema.of`): its digest is taken over the form's canonical bytes,
 * and its `document` is the JSON Schema it maps to, from which the renderings derive.
 */
export class Schema {
  readonly ref: SchemaRef;
  readonly text: string;
  readonly document: Dict;
  readonly form: string;

  constructor(readonly name: string, ref: SchemaRef, document: Dict | null, readonly identity: string[] = [],
              readonly description = "", form: string = CANONICAL, source: string | null = null) {
    this.form = (form || CANONICAL).trim();
    let held: string;
    if (this.form === CANONICAL) {
      if (document === null) {
        throw new Error(`the schema ${ref.iri} has no document`);
      }
      held = schemaDigest(document);
      this.document = document;
      this.text = canonicalJson(document);
    } else {
      if (!holds(this.form)) {
        throw new Error(`${this.form} is not a canonical form a TypeScript peer holds; publish JSON Schema, Malli, `
          + "Avro, Iceberg or CSVW and serve the others as renderings");
      }
      if (source === null) {
        throw new Error(`the schema ${ref.iri} in ${this.form} has no text`);
      }
      held = formDigest(this.form, source);
      this.document = document ?? formJsonSchema(this.form, source);
      this.text = source;
    }
    if (!ref.digest) {
      this.ref = new SchemaRef(ref.iri, ref.version || versionOf(held), held);
    } else if (ref.digest !== held) {
      throw new Error(`the schema ${ref.iri}@${ref.version} names the digest ${ref.digest} where its document has ${held}`);
    } else {
      this.ref = ref;
    }
  }

  /** A schema whose canonical form is any form this peer holds (`SchemaCards.Schema.of`). */
  static of(name: string, iri: string, version: string, form: string, text: string, identity: string[] = [],
            description = ""): Schema {
    return new Schema(name, new SchemaRef(iri, version ?? "", ""), null, identity, description, form, text);
  }
}

/** A provider whose typed assets a host publishes schema cards for (`SchemaCards.Source`). */
export interface SchemaSource {
  schemas(): Schema[];
}

/** One item answer: the format's document, its text and digest. */
function documentItem(format: string, text: string, digest: string): Item {
  return new Item(format, "", null, false, { format, text, digest });
}

function rowsOf(items: readonly Item[]): QueryResult {
  return queryResult(items.filter((i) => !i.deleted).map((i) => {
    const row: StringMap = {};
    for (const [k, v] of Object.entries(i.value)) {
      row[k] = typeof v === "string" ? v : typeof v === "object" ? canonicalJson(v) : String(v);
    }
    return row;
  }));
}

/**
 * `SchemaCards.Server`: a provider that publishes one schema card per distinct schema of a source and
 * answers a `DataQuery` to it with one item keyed by the format (`format`, `text`, `digest`). No `format`,
 * or the canonical media type, answers the canonical document; another, the rendering derived from it,
 * or `invalid`; any other parameter is `unknown-parameter`. Run it in a `ConnectorRuntime` of its own.
 */
export class SchemaServer implements AssetProvider {
  private byAsset = new Map<string, Schema>();
  private readonly derived = new Map<string, string | null>();
  private readonly renderers: ReadonlyMap<string, (schema: Dict) => string>;

  constructor(private readonly source: () => Schema[], private readonly ttlSeconds = 3600,
              renderers: ReadonlyMap<string, (schema: Dict) => string> = STANDARD_RENDERINGS) {
    this.renderers = renderers;
  }

  private distinct(): Schema[] {
    let given: Schema[];
    try {
      given = this.source() ?? [];
    } catch {
      return []; // a source that cannot say now keeps its cards until they lapse
    }
    const out = new Map<string, Schema>();
    for (const s of given) {
      const key = `${s.ref.iri}@${s.ref.version}#${s.ref.digest}`;
      if (!out.has(key)) {
        out.set(key, s);
      }
    }
    return [...out.values()];
  }

  describeAssets(group: string, issuer: string, nowMillis: number): Dict[] {
    const cards: Dict[] = [];
    const next = new Map<string, Schema>();
    for (const s of this.distinct()) {
      const asset = SchemaCard.asset(s.name, s.ref.version, issuer);
      if (next.has(asset)) {
        continue; // one name and version with two digests: the first one stands
      }
      next.set(asset, s);
      cards.push(SchemaCard.card({ group, issuer, nowMillis, ttlSeconds: this.ttlSeconds, name: s.name,
        description: s.description || `The schema ${s.ref.iri}@${s.ref.version}`, ref: s.ref, form: s.form,
        renderings: this.forms(s), identity: s.identity, query: true }));
    }
    this.byAsset = next;
    return cards;
  }

  /**
   * The forms a schema's card serves beside its canonical one: JSON Schema first when the canonical form is
   * another one that maps to it, then every rendering derived from the JSON Schema, in the renderers' order.
   */
  forms(s: Schema): string[] {
    const first = s.form !== CANONICAL && Object.keys(s.document).length > 0 ? [CANONICAL] : [];
    return [...first, ...[...this.renderers.keys()].filter((f) => f !== s.form && f !== CANONICAL
      && this.render(s, f) !== null)];
  }

  private render(s: Schema, form: string): string | null {
    if (Object.keys(s.document).length === 0) {
      return null;
    }
    if (form === CANONICAL) {
      return canonicalJson(s.document);
    }
    const key = `${s.ref.digest}|${form}`;
    if (!this.derived.has(key)) {
      const renderer = this.renderers.get(form);
      let text: string | null = null;
      try {
        text = renderer === undefined ? null : renderer(s.document);
      } catch {
        text = null;
      }
      this.derived.set(key, text);
    }
    return this.derived.get(key) ?? null;
  }

  query(asset: string, parameters: StringMap): QueryResult {
    const typed = this.queryItems(asset, parameters);
    if (typed === null) {
      return queryFailed(`no schema card ${asset} is served here`);
    }
    return typed.error ? queryFailed(typed.error) : rowsOf(typed.items);
  }

  queryItems(asset: string, parameters: StringMap): ItemsResult | null {
    const s = this.byAsset.get(asset);
    if (s === undefined) {
      return null;
    }
    for (const name of Object.keys(parameters ?? {})) {
      if (name !== FORMAT) {
        return itemsFailed(s.ref, "unknown-parameter", `a schema card takes only ${FORMAT}, not ${name}`);
      }
    }
    const format = String((parameters ?? {})[FORMAT] ?? "").trim();
    if (!format || format === s.form) {
      return { schema: s.ref, items: [documentItem(s.form, s.text, s.ref.digest)] };
    }
    const text = this.render(s, format);
    if (text === null) {
      return itemsFailed(s.ref, "invalid", `the schema card serves no ${format}; it serves `
        + javaText([s.form, ...this.forms(s)]));
    }
    return { schema: s.ref, items: [documentItem(format, text, textDigest(text))] };
  }
}

/** One typed asset of a `TypedProvider`. */
export type TypedAsset = {
  asset: string;
  conformsTo: SchemaRef[];
  /** The items in a schema, or null when the asset cannot answer in it (then `unknown-schema`). */
  items: (parameters: StringMap, schema: SchemaRef) => Item[] | null | Promise<Item[] | null>;
  description?: string;
  uri?: string;
  shape?: string;
  freshness?: string;
};

/**
 * A provider of typed assets over plain functions: each card lists `results=items` and its `conformsTo`;
 * an asker that names a schema gets the answer in it, or `unknown-schema` when the function answers null;
 * with none, the first of `conformsTo`. `schemas` are the typing documents a `ConnectorHost` publishes.
 */
export class TypedProvider implements AssetProvider, SchemaSource {
  private readonly assets: Map<string, TypedAsset>;

  constructor(assets: TypedAsset[], private readonly typing: Schema[] = [], private readonly ttl = "PT15M") {
    this.assets = new Map(assets.map((a) => [a.asset, a]));
  }

  schemas(): Schema[] {
    return [...this.typing];
  }

  describeAssets(group: string, issuer: string, nowMillis: number): Dict[] {
    return [...this.assets.values()].map((a) => {
      const access = DataCard.declare({ mode: "read-only", query: DATA_QUERY_CAPABILITY }, a.conformsTo);
      return { id: `aspace://${group}/asset/${a.asset}`, issuer, group,
        issued: instantIso(nowMillis - (nowMillis % 1000)), ttl: this.ttl, asset: a.asset,
        uri: a.uri ?? `ts:${a.asset}`, description: a.description ?? "", shape: a.shape ?? a.asset,
        freshness: a.freshness ?? "PT1M", costHints: cbor.canonicalMap({}),
        access: cbor.canonicalMap(canonicalStrings(access)) };
    });
  }

  async query(asset: string, parameters: StringMap): Promise<QueryResult> {
    const typed = await this.queryItems(asset, parameters);
    if (typed === null) {
      return queryFailed(`no typed asset ${asset}`);
    }
    return typed.error ? queryFailed(typed.error) : rowsOf(typed.items);
  }

  async queryItems(asset: string, parameters: StringMap, schema: SchemaRef | null = null): Promise<ItemsResult | null> {
    const a = this.assets.get(asset);
    if (a === undefined || a.conformsTo.length === 0) {
      return schema === null ? null : itemsFailed(schema, UNKNOWN_SCHEMA, `no asset ${asset}`);
    }
    const wanted = schema ?? a.conformsTo[0]!;
    const found = a.conformsTo.find((r) => r.iri === wanted.iri && r.version === wanted.version) ?? null;
    const items = found === null ? null : await a.items({ ...parameters }, found);
    if (items === null || found === null) {
      return itemsFailed(wanted, UNKNOWN_SCHEMA, `the asset ${asset} answers no items in ${wanted.iri}@${wanted.version}`);
    }
    // the answer names the schema with its digest: the pin, else the typing document's own
    const named = found.digest ? found
      : this.typing.find((s) => s.ref.iri === found.iri && s.ref.version === found.version)?.ref ?? found;
    return { schema: named, items };
  }
}

function hasSchemas(provider: AssetProvider): provider is AssetProvider & SchemaSource {
  return typeof (provider as Partial<SchemaSource>).schemas === "function";
}

/**
 * A TypeScript connector host: one `ConnectorRuntime` for the provider, and, when the provider has
 * `schemas()`, a second one named `<connectorName>-schemas` on the same peer and data space over a
 * `SchemaServer`, which publishes and answers the schema cards of its typed assets.
 */
export class ConnectorHost {
  readonly runtime: ConnectorRuntime;
  readonly schemaServer: SchemaServer | null;
  readonly schemaRuntime: ConnectorRuntime | null;

  constructor(peer: Peer, provider: AssetProvider, options: ConnectorOptions & { schemaTtlSeconds?: number;
    renderers?: ReadonlyMap<string, (schema: Dict) => string> }) {
    this.runtime = new ConnectorRuntime(peer, provider, options);
    if (hasSchemas(provider)) {
      this.schemaServer = new SchemaServer(() => provider.schemas(), options.schemaTtlSeconds ?? 3600,
        options.renderers ?? STANDARD_RENDERINGS);
      this.schemaRuntime = new ConnectorRuntime(peer, this.schemaServer,
        { ...options, connectorName: `${options.connectorName}-schemas` });
    } else {
      this.schemaServer = null;
      this.schemaRuntime = null;
    }
  }

  start(): this {
    this.runtime.start();
    this.schemaRuntime?.start();
    return this;
  }

  /** Publishes both runtimes' cards again (the provider's schemas changed). */
  refresh(): void {
    this.runtime.refreshCards();
    this.schemaRuntime?.refreshCards();
  }

  async close(): Promise<void> {
    await this.runtime.close();
    await this.schemaRuntime?.close();
  }
}

