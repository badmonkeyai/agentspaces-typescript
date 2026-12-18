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
 * Data cards and the schema digest (SPEC §6.1a, D23). A data card is the
 * AssetCard of a data asset: `DataCard` reads the schemas it names in
 * `conformsTo`, the twin of Java's `DataCard`. A schema card is an AssetCard
 * of shape `schema:<iri>@<version>` that names a schema by the digest of its
 * canonical document; `SchemaCard` and `SchemaCards` in `schemas.ts` read,
 * resolve and verify it, the twins of Java's `SchemaCard` and `SchemaCards`.
 * Here `canonicalJson` writes RFC 8785 canonical JSON, `schemaDigest` the
 * digest a schema card names, and `verifyBundle` checks a schema card's
 * optional bundle against it.
 */

import { bytes, cryptoPort } from "@agentspaces/client";
import type { wire } from "@agentspaces/client";
import { ITEMS, RESULTS, SchemaRef } from "./entries.js";
import type { StringMap } from "./entries.js";

type Dict = wire.Dict;

/** The canonical rendering's media type, JSON Schema 2020-12. */
export const CANONICAL_SCHEMA = "application/schema+json";

/** Whether a card's `results` access key lists typed items. */
export function answersItems(card: Dict): boolean {
  const listed = String(((card["access"] ?? {}) as Dict)[RESULTS] ?? "");
  return listed.split(",").map((f) => f.trim()).includes(ITEMS);
}

/** UTF-16 code unit order, the order JavaScript's default sort gives. */
function byCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Canonical JSON (RFC 8785), as `DataCards.canonicalJson` writes it: members
 * sorted by the UTF-16 code units of their names, no whitespace, strings as
 * `JSON.stringify` escapes them, numbers as ECMAScript prints them.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) {
    return "null";
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("JSON holds no NaN or infinity");
    }
    return Object.is(value, -0) ? "0" : String(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(",")}]`;
  }
  if (typeof value === "object") {
    const keys = Object.keys(value as object).sort(byCodeUnits);
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson((value as Dict)[k])}`).join(",")}}`;
  }
  throw new Error(`no JSON form for ${typeof value}`);
}

/** The digest a schema card names: `sha256:` and the hex SHA-256 of the canonical document's canonical-JSON bytes. */
export function schemaDigest(schema: unknown): string {
  return `sha256:${bytes.toHex(cryptoPort().sha256(bytes.utf8(canonicalJson(schema))))}`;
}

/**
 * A schema card's bundle checked against the card (SPEC §6.1a): the canonical
 * document's digest must equal `access.digest`. Returns the schema document;
 * throws otherwise. The helper for a reader that fetches the optional bundle a
 * schema card names in `access.root` from the content swarm; a schema card
 * served by query is checked by `SchemaCards` instead.
 */
export function verifyBundle(card: Dict, bundle: Uint8Array): Dict {
  const manifest = JSON.parse(new TextDecoder().decode(bundle)) as Dict;
  const canonical = ((manifest["renderings"] ?? {}) as Dict)[CANONICAL_SCHEMA] as Dict | undefined;
  const schema = JSON.parse(String(canonical?.["text"] ?? "null")) as unknown;
  if (schema === null || typeof schema !== "object" || Array.isArray(schema)) {
    throw new Error("the bundle holds no canonical schema");
  }
  const actual = schemaDigest(schema);
  const expected = String(((card["access"] ?? {}) as Dict)["digest"] ?? "");
  if (actual !== expected) {
    throw new Error(`the bundle's canonical document has digest ${actual} where the card names ${expected}`);
  }
  return schema as Dict;
}

// ------------------------------------------------------------------ data cards (D23)

/** The `access` key of a data card that names its schemas: DCAT's `dct:conformsTo` (`DataQueryEntries.CONFORMS_TO`). */
export const CONFORMS_TO = "conformsTo";

const PIN = /^[a-z0-9-]+:[0-9a-fA-F]+$/;

/**
 * Parses a `conformsTo` list (`DataCard.parse`): comma separated `<iri>@<version>[#<digest>]`, blanks
 * skipped. A pin is the last `#` followed by `<alg>:<hex>`, so an IRI may hold `#`; an entry without a
 * version keeps an empty one.
 */
export function parseConformsTo(text: string): SchemaRef[] {
  const out: SchemaRef[] = [];
  for (const raw of String(text ?? "").split(",")) {
    let entry = raw.trim();
    if (entry.length === 0) {
      continue;
    }
    let digest = "";
    const hash = entry.lastIndexOf("#");
    if (hash > 0 && PIN.test(entry.slice(hash + 1))) {
      digest = entry.slice(hash + 1);
      entry = entry.slice(0, hash);
    }
    let iri = entry;
    let version = "";
    const at = entry.lastIndexOf("@");
    if (at > 0 && at < entry.length - 1 && !entry.slice(at).includes("/") && !entry.slice(at).includes(":")) {
      iri = entry.slice(0, at);
      version = entry.slice(at + 1);
    }
    out.push(new SchemaRef(iri, version, digest));
  }
  return out;
}

/** References as a `conformsTo` list, each pinned when it carries a digest (`DataCard.format`). */
export function formatConformsTo(refs: readonly SchemaRef[]): string {
  return refs.map((r) => r.iri + (r.version ? `@${r.version}` : "") + (r.digest ? `#${r.digest}` : "")).join(",");
}

/**
 * The view of a data asset's AssetCard (`DataCard`, SPEC §6.1a, D23): the schemas its data conforms to,
 * in order, and whether its provider answers typed items. A card that names no schema is a data card
 * with none.
 */
export class DataCard {
  constructor(readonly card: Dict, readonly conformsTo: SchemaRef[], readonly typed: boolean) {}

  static of(card: Dict): DataCard {
    const access = (card["access"] ?? {}) as StringMap;
    return new DataCard(card, parseConformsTo(String(access[CONFORMS_TO] ?? "")), answersItems(card));
  }

  /**
   * Writes a typed asset's keys into the access map of the card a provider builds: `results=items`, and
   * `conformsTo` when it names any schema. Returns the map.
   */
  static declare(access: StringMap, conformsTo: readonly SchemaRef[] = []): StringMap {
    access[RESULTS] = ITEMS;
    const named = conformsTo.filter((r) => r.iri.length > 0);
    if (named.length > 0) {
      access[CONFORMS_TO] = formatConformsTo(named);
    }
    return access;
  }

  /** The reference this card declares for a schema: same IRI and version, and the pinned digest when it pins one. */
  declared(ref: SchemaRef): SchemaRef | null {
    return this.conformsTo.find((r) => r.iri === ref.iri && r.version === ref.version
      && (r.digest === "" || r.digest === ref.digest)) ?? null;
  }

  /** Whether the card names a schema by its shape, `<iri>@<version>`. */
  conforms(shape: string): boolean {
    return this.conformsTo.some((r) => `${r.iri}@${r.version}` === shape);
  }
}
