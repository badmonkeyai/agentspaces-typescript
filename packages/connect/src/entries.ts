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
 * The connector entry types (srad/agentspaces-js.md JS-C-01, JS-C-03,
 * JS-F-06): the `aspace:cap/data-query` entries of `DataQueryEntries.java`
 * (`DataQuery` at line 45, `DataResult` at 58, `AssetChange` at 74) and the
 * `aspace:cap/asset-invoke` entries of appendix F, each a class whose fields
 * sit in the Java record's component order so `toPayload` encodes the bytes
 * the Java codec writes, with every map-valued field in canonical order
 * (wire v3). The golden vectors `data_query_cbor`, `data_result_cbor`,
 * `asset_change_cbor`, `asset_invocation_cbor`, and
 * `asset_invocation_result_cbor` pin the encodings.
 *
 * A receiver ignores fields it does not know (JS-F-06): the `from` readers
 * pick the declared fields and drop the rest, so later operation metadata
 * needs no migration.
 */

import { bytes, cbor, deriveId } from "@agentspaces/client";
import type { wire } from "@agentspaces/client";

type Dict = wire.Dict;

/** A string-to-string map, the shape of parameters, rows, and results. */
export type StringMap = { [key: string]: string };

/** The schema names the Java `SimpleSchemaRegistry` gives the records: the binary class name plus `#v1`. */
export const DATA_QUERY_TYPE = "ai.badmonkey.agentspaces.connect.DataQueryEntries$DataQuery#v1";
export const DATA_RESULT_TYPE = "ai.badmonkey.agentspaces.connect.DataQueryEntries$DataResult#v1";
export const ASSET_CHANGE_TYPE = "ai.badmonkey.agentspaces.connect.DataQueryEntries$AssetChange#v1";
export const ASSET_INVOCATION_TYPE = "ai.badmonkey.agentspaces.connect.AssetInvocations$AssetInvocation#v1";
export const ASSET_INVOCATION_RESULT_TYPE =
  "ai.badmonkey.agentspaces.connect.AssetInvocations$AssetInvocationResult#v1";

/** The capability types the cards name in their `access` map. */
export const DATA_QUERY_CAPABILITY = "aspace:cap/data-query";
export const ASSET_INVOKE_CAPABILITY = "aspace:cap/asset-invoke";

/** The protocol version the asset-invoke entries carry (appendix F, JS-F-06). */
export const ASSET_INVOKE_VERSION = 1;

/** The error codes an `AssetInvocationResult` carries when `ok` is false (appendix F). */
export type InvokeError = "unknown-operation" | "bad-params" | "refused-scope" | "target-error" | "timeout"
  // the source gate's rules (SPEC §6.1a conventions, v0.1.38; `hitl.ts`)
  | "approval-required" | "approval-used" | "approval-desk" | "approval-pending" | "approval-refused"
  | "approval-mismatch" | "approval-expired"
  // the provider cannot answer now and the asker may try again (SPEC §6.1a), such as a replica still catching up
  | "unavailable";

/** The result form of typed items, the value an asker names in `accepts` (SPEC §6.1a). */
export const ITEMS = "items";
/** The AssetCard `access` key listing the result forms a provider answers beyond text rows. */
export const RESULTS = "results";
/**
 * The prefix of an `accepts` entry that names the schema an asker wants its items in (SPEC §6.1a,
 * "Schema cards and data cards"): `schema:<iri>@<version>`, one of the data card's `conformsTo`.
 */
export const SCHEMA_ACCEPT = "schema:";
/** The `errorCode` of a provider that cannot answer in the schema the asker named in `accepts`. */
export const UNKNOWN_SCHEMA = "unknown-schema";
/** The `op` of a typed `AssetChange`. */
export const UPSERT = "upsert";
export const DELETE = "delete";

/** A typed value: text, a number, a boolean, bytes, or nested lists and maps of them. */
export type TypedValue = string | number | boolean | Uint8Array | TypedValue[] | { [key: string]: TypedValue };
/** An item's fields. */
export type TypedMap = { [key: string]: TypedValue };

/**
 * One value under the value rules of typed results (SPEC §6.1a, `TypedValues.java`): a `Date` as RFC
 * 3339 UTC text, maps in canonical order with null fields left out, lists with null elements left
 * out, and the rest as is. Decimals travel as text: pass them as strings.
 */
export function typedValue(value: unknown): TypedValue | null {
  if (value === null || value === undefined) {
    return null;
  }
  if (value instanceof Date) {
    return instantText(value);
  }
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean" || value instanceof Uint8Array) {
    return value;
  }
  if (typeof value === "bigint") {
    return Number(value);
  }
  if (Array.isArray(value)) {
    return value.map(typedValue).filter((v): v is TypedValue => v !== null);
  }
  if (typeof value === "object") {
    const out: Dict = {};
    for (const [key, item] of Object.entries(value as object)) {
      const normal = typedValue(item);
      if (normal !== null) {
        out[key] = normal as Dict[string];
      }
    }
    return cbor.canonicalMap(out) as TypedMap;
  }
  return String(value);
}

/** An instant as Java's `Instant.toString` writes it: UTC, `Z`, a fraction only when it is not zero. */
export function instantText(value: Date | string | null | undefined): string | null {
  if (value === null || value === undefined) {
    return null;
  }
  if (typeof value === "string") {
    return value;
  }
  return value.toISOString().replace(".000Z", "Z");
}

/** The part of `accepts` the hash covers: the distinct non-blank forms, trimmed, in sorted order. */
export function canonicalAccepts(accepts: readonly string[] | null | undefined): string[] {
  return [...new Set((accepts ?? []).map((f) => String(f).trim()).filter((f) => f.length > 0))].sort();
}

/** A copy of a string map with its entries in the canonical (wire v3) order and every value a string. */
export function canonicalStrings(value: StringMap | null | undefined): StringMap {
  const out: Dict = {};
  for (const [key, item] of Object.entries(value ?? {})) {
    out[key] = String(item);
  }
  return cbor.canonicalMap(out) as StringMap;
}

/** `rows` as canonical maps, one per row. */
function canonicalRows(rows: StringMap[] | null | undefined): StringMap[] {
  return (rows ?? []).map(canonicalStrings);
}

/**
 * `DataQueryEntries.canonicalHash`: multibase(sha-256) over the asset name and
 * the parameters in sorted key order, so parameter ordering never splits the
 * pull-once cache. Keys sort as Java's `TreeMap<String>` sorts them (UTF-16
 * code units), which is the default string order here.
 */
export function canonicalHash(asset: string, parameters: StringMap, accepts: readonly string[] = []): string {
  let canonical = asset;
  for (const key of Object.keys(parameters).sort()) {
    canonical += `|${key}=${parameters[key]}`;
  }
  // SPEC §6.1a: with result forms, a line feed, `accepts=` and the sorted forms; with none, today's hash
  const forms = canonicalAccepts(accepts);
  if (forms.length > 0) {
    canonical += `\naccepts=${forms.join(",")}`;
  }
  return deriveId(bytes.utf8(canonical));
}

/** The schema card a typed value follows (`DataQueryEntries.SchemaRef`). */
export class SchemaRef {
  readonly iri: string;
  readonly version: string;
  readonly digest: string;

  constructor(iri: string, version: string, digest: string) {
    this.iri = iri ?? "";
    this.version = version ?? "";
    this.digest = digest ?? "";
  }

  /** The schema card's shape, `schema:<iri>@<version>`. */
  shape(): string {
    return `schema:${this.iri}@${this.version}`;
  }

  static from(value: unknown): SchemaRef | null {
    if (value === null || value === undefined) {
      return null;
    }
    const d = value as Dict;
    return new SchemaRef(String(d["iri"] ?? ""), String(d["version"] ?? ""), String(d["digest"] ?? ""));
  }
}

/** The `accepts` entry that names a schema: `schema:<iri>@<version>` (its digest is not part of it). */
export function acceptSchema(schema: SchemaRef): string {
  return `${SCHEMA_ACCEPT}${schema.iri}@${schema.version}`;
}

/** `DataQuery.acceptedSchema` over an `accepts` list. */
export function acceptedSchema(accepts: readonly string[]): SchemaRef | null {
  let found: SchemaRef | null = null;
  for (const raw of accepts ?? []) {
    const entry = raw === null || raw === undefined ? "" : String(raw).trim();
    if (!entry.startsWith(SCHEMA_ACCEPT)) {
      continue;
    }
    const named = entry.slice(SCHEMA_ACCEPT.length);
    const at = named.lastIndexOf("@");
    if (at <= 0 || at === named.length - 1) {
      throw new Error(`accepts names ${entry}, which is not schema:<iri>@<version>`);
    }
    if (found !== null) {
      throw new Error("accepts names two schemas; an asker names at most one");
    }
    found = new SchemaRef(named.slice(0, at), named.slice(at + 1), "");
  }
  return found;
}

/** One typed item (`DataQueryEntries.Item`): key, revision, source time, tombstone flag, and value. */
export class Item {
  readonly key: string;
  readonly rev: string;
  readonly at: string | null;
  readonly deleted: boolean;
  readonly value: TypedMap;

  constructor(key: string, rev: string, at: Date | string | null, deleted: boolean, value: { [key: string]: unknown }) {
    this.key = key ?? "";
    this.rev = rev ?? "";
    this.at = instantText(at);
    this.deleted = deleted === true;
    this.value = (typedValue(value ?? {}) ?? {}) as TypedMap;
  }

  static from(value: unknown): Item {
    const d = value as Dict;
    return new Item(String(d["key"] ?? ""), String(d["rev"] ?? ""), d["at"] == null ? null : String(d["at"]),
      d["deleted"] === true, plainValue(d["value"] ?? {}) as { [key: string]: unknown });
  }
}

/** The keyset paging of a typed result (`DataQueryEntries.Page`). */
export class Page {
  readonly after: string;
  readonly more: boolean;
  readonly total: number | null;

  constructor(after: string, more: boolean, total: number | null) {
    this.after = after ?? "";
    this.more = more === true;
    this.total = total ?? null;
  }

  static from(value: unknown): Page | null {
    if (value === null || value === undefined) {
      return null;
    }
    const d = value as Dict;
    return new Page(String(d["after"] ?? ""), d["more"] === true, d["total"] == null ? null : Number(d["total"]));
  }
}

/** A decoded CBOR value with each 64-bit float unwrapped to a number. */
function plainValue(value: unknown): unknown {
  if (value instanceof cbor.CborDouble) {
    return value.value;
  }
  if (Array.isArray(value)) {
    return value.map(plainValue);
  }
  if (value !== null && typeof value === "object" && !(value instanceof Uint8Array)) {
    return Object.fromEntries(Object.entries(value as object).map(([k, v]) => [k, plainValue(v)]));
  }
  return value;
}

/** One query awaiting a connector (`DataQueryEntries.DataQuery`). */
export class DataQuery {
  static schema = DATA_QUERY_TYPE;
  /** The canonical hash of (asset, parameters). */
  readonly queryHash: string;
  /** The asset name from the card. */
  readonly asset: string;
  /** The query parameters. */
  readonly parameters: StringMap;
  /** The asking agent, for the audit trail. */
  readonly requester: string;
  /** The result forms the asker reads beyond text rows, such as `["items"]`; empty for text rows. */
  readonly accepts: string[];

  constructor(queryHash: string, asset: string, parameters: StringMap, requester: string, accepts: readonly string[] = []) {
    this.queryHash = queryHash;
    this.asset = asset;
    this.parameters = canonicalStrings(parameters);
    this.requester = requester;
    this.accepts = (accepts ?? []).map(String);
  }

  /** Whether the asker reads typed items. */
  acceptsItems(): boolean {
    return this.accepts.includes(ITEMS);
  }

  /**
   * The schema the asker named in `accepts` as `schema:<iri>@<version>` (L4), with no digest; null
   * when it named none. The IRI may hold `@`: the version follows the last one. Throws when
   * `accepts` names two schemas, or one with no version.
   */
  acceptedSchema(): SchemaRef | null {
    return acceptedSchema(this.accepts);
  }

  /** The declared fields of a decoded payload; anything else is dropped. */
  static from(value: Dict): DataQuery {
    return new DataQuery(String(value["queryHash"]), String(value["asset"]),
      (value["parameters"] as StringMap | undefined) ?? {}, String(value["requester"]),
      (value["accepts"] as string[] | undefined) ?? []);
  }
}

/** One answered query, leased for its freshness window (`DataQueryEntries.DataResult`). */
export class DataResult {
  static schema = DATA_RESULT_TYPE;
  /** The canonical hash the result answers. */
  readonly queryHash: string;
  /** The asset name. */
  readonly asset: string;
  /** Result rows; column name to value. */
  readonly rows: StringMap[];
  /** An error message when the query failed; null on success. */
  readonly error: string | null;
  /** The connector that executed against the source. */
  readonly servedBy: string;
  /** The schema card the items follow; null with text rows. */
  readonly schema: SchemaRef | null;
  /** The typed items, for an asker that accepts `items`. */
  readonly items: Item[];
  /** The keyset paging of the items, or null. */
  readonly page: Page | null;
  /** The source time the result reflects (RFC 3339), or null. */
  readonly asOf: string | null;
  /** The failure's code, empty when none. */
  readonly errorCode: string;

  constructor(queryHash: string, asset: string, rows: StringMap[], error: string | null, servedBy: string,
              schema: SchemaRef | null = null, items: Item[] = [], page: Page | null = null,
              asOf: Date | string | null = null, errorCode = "") {
    this.queryHash = queryHash;
    this.asset = asset;
    this.rows = canonicalRows(rows);
    this.error = error;
    this.servedBy = servedBy;
    this.schema = schema;
    this.items = [...(items ?? [])];
    this.page = page;
    this.asOf = instantText(asOf);
    this.errorCode = errorCode ?? "";
  }

  /** Whether the provider answered with typed items. */
  typed(): boolean {
    return this.schema !== null;
  }

  static from(value: Dict): DataResult {
    const error = value["error"];
    return new DataResult(String(value["queryHash"]), String(value["asset"]),
      (value["rows"] as StringMap[] | undefined) ?? [], error == null ? null : String(error),
      String(value["servedBy"]), SchemaRef.from(value["schema"]),
      ((value["items"] as unknown[] | undefined) ?? []).map(Item.from), Page.from(value["page"]),
      value["asOf"] == null ? null : String(value["asOf"]), String(value["errorCode"] ?? ""));
  }
}

/**
 * One change a materializing provider pushed (`DataQueryEntries.AssetChange`),
 * leased for the asset's freshness window so the lease is the retention
 * policy. Subscribe with `new Template(AssetChange, { asset: eq(name) })`.
 */
export class AssetChange {
  static schema = ASSET_CHANGE_TYPE;
  /** The asset name from its card. */
  readonly asset: string;
  /** The changed record's key within the asset. */
  readonly key: string;
  /** The changed record; column name to value. */
  readonly row: StringMap;
  /** The connector that materialized the change. */
  readonly servedBy: string;
  /** The schema card the item follows; null for a text-only change. */
  readonly schema: SchemaRef | null;
  /** The changed record as a typed item, a tombstone for a delete; null for a text-only change. */
  readonly item: Item | null;
  /** `upsert` or `delete`; empty for a text-only change. */
  readonly op: string;

  constructor(asset: string, key: string, row: StringMap, servedBy: string, schema: SchemaRef | null = null,
              item: Item | null = null, op = "") {
    this.asset = asset;
    this.key = key;
    this.row = canonicalStrings(row);
    this.servedBy = servedBy;
    this.schema = schema;
    this.item = item;
    this.op = op ?? "";
  }

  static from(value: Dict): AssetChange {
    return new AssetChange(String(value["asset"]), String(value["key"]),
      (value["row"] as StringMap | undefined) ?? {}, String(value["servedBy"]), SchemaRef.from(value["schema"]),
      value["item"] == null ? null : Item.from(value["item"]), String(value["op"] ?? ""));
  }
}

/**
 * One operation an agent asks a connector to run (appendix F,
 * `AssetInvocations.AssetInvocation`): the `aspace:cap/asset-invoke` request.
 * `invocationId` is the invocation's id, minted once by the client and
 * constant across retries and takers, so a target deduplicates on it.
 */
export class AssetInvocation {
  static schema = ASSET_INVOCATION_TYPE;
  /** The protocol version; receivers ignore fields they do not know (JS-F-06). */
  readonly v: number;
  /** The asset name from the card. */
  readonly asset: string;
  /** The operation, one of the card's `invoke-ops`. */
  readonly operation: string;
  /** The operation's parameters, by declared name. */
  readonly params: StringMap;
  /** The invocation's id, constant across retries and takers. */
  readonly invocationId: string;

  constructor(asset: string, operation: string, params: StringMap, invocationId: string, v = ASSET_INVOKE_VERSION) {
    this.v = v;
    this.asset = asset;
    this.operation = operation;
    this.params = canonicalStrings(params);
    this.invocationId = invocationId;
  }

  static from(value: Dict): AssetInvocation {
    return new AssetInvocation(String(value["asset"]), String(value["operation"]),
      (value["params"] as StringMap | undefined) ?? {}, String(value["invocationId"]),
      Number(value["v"] ?? ASSET_INVOKE_VERSION));
  }
}

/**
 * The connector's answer to an `AssetInvocation` (appendix F,
 * `AssetInvocations.AssetInvocationResult`), correlated by `invocationId`.
 * When `ok` is false, `error` is one of the appendix F codes and `result`
 * carries `rule` (the rule that refused) and `detail`.
 */
export class AssetInvocationResult {
  static schema = ASSET_INVOCATION_RESULT_TYPE;
  readonly v: number;
  readonly invocationId: string;
  readonly asset: string;
  readonly operation: string;
  /** Whether the operation ran and succeeded. */
  readonly ok: boolean;
  /** The operation's result on success; `rule` and `detail` on an error. */
  readonly result: StringMap;
  /** The error code when `ok` is false; null otherwise. */
  readonly error: string | null;
  /** The schema card the written item follows; null when the operation wrote no typed record. */
  readonly schema: SchemaRef | null;
  /** The record as written, with its new revision; null when none. */
  readonly item: Item | null;

  constructor(invocationId: string, asset: string, operation: string, ok: boolean, result: StringMap,
              error: string | null, v = ASSET_INVOKE_VERSION, schema: SchemaRef | null = null, item: Item | null = null) {
    this.v = v;
    this.invocationId = invocationId;
    this.asset = asset;
    this.operation = operation;
    this.ok = ok;
    this.result = canonicalStrings(result);
    this.error = error;
    this.schema = schema;
    this.item = item;
  }

  static from(value: Dict): AssetInvocationResult {
    const error = value["error"];
    return new AssetInvocationResult(String(value["invocationId"]), String(value["asset"]),
      String(value["operation"]), value["ok"] === true, (value["result"] as StringMap | undefined) ?? {},
      error == null ? null : String(error), Number(value["v"] ?? ASSET_INVOKE_VERSION),
      SchemaRef.from(value["schema"]), value["item"] == null ? null : Item.from(value["item"]));
  }

  /** An error result naming the rule that refused the invocation. */
  static refused(invocation: AssetInvocation, error: InvokeError, rule: string, detail: string): AssetInvocationResult {
    return new AssetInvocationResult(invocation.invocationId, invocation.asset, invocation.operation, false,
      { rule, detail }, error);
  }
}
