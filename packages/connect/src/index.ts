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

// The connector runtime of the AgentSpaces JavaScript client
// (srad/agentspaces-js.md §4.7): the port of agentspaces-connect-core plus
// the aspace:cap/asset-invoke capability. Portable: no Node module is
// imported here, so the package loads in browsers, Workers, Deno, and Bun.
export { ASSET_CHANGE_TYPE, ASSET_INVOCATION_RESULT_TYPE, ASSET_INVOCATION_TYPE, ASSET_INVOKE_CAPABILITY,
  ASSET_INVOKE_VERSION, AssetChange, AssetInvocation, AssetInvocationResult, DATA_QUERY_CAPABILITY, DATA_QUERY_TYPE,
  DATA_RESULT_TYPE, DELETE, DataQuery, DataResult, ITEMS, Item, Page, RESULTS, SCHEMA_ACCEPT, SchemaRef, UNKNOWN_SCHEMA,
  UPSERT, acceptSchema, acceptedSchema, canonicalAccepts, canonicalHash, canonicalStrings, instantText,
  typedValue } from "./entries.js";
export type { InvokeError, StringMap, TypedMap, TypedValue } from "./entries.js";
export { CANONICAL_SCHEMA, CONFORMS_TO, DataCard, answersItems, canonicalJson,
  formatConformsTo, parseConformsTo, schemaDigest, verifyBundle } from "./datacards.js";
export { ACCESS, CANONICAL, ConnectorHost, EDN, EdnSymbol, FORMAT, FRESHNESS, JSON_LD, KIND, Keyword, MALLI, Resolved,
  SHAPE_PREFIX, STANDARD_RENDERINGS, Schema, SchemaCard, SchemaCards, SchemaServer, TypedProvider, UNTRUSTED, UNTRUSTED_RESULT,
  aggregate, checkValue, checked, documentOf, edn, javaDouble, jsonLd, malli, parseSchema, peerCards, querierOf, textDigest, versionOf } from "./schemas.js";
export type { Cards, DataClientLike, Finding, Querier, SchemaCardsOptions, SchemaSource, TypedAsset } from "./schemas.js";
export { AVRO, CSVW, EdnChar, EdnDecimal, EdnDouble, EdnList, EdnMap, EdnSet, EdnTagged, FORMS, ICEBERG,
  avroCanonical, avroJsonSchema, canonicalEdn, canonicalText, csvwCanonical, csvwJsonSchema, formDigest, formJsonSchema,
  holds, icebergCanonical, icebergJsonSchema, isDouble, jsonSchemaOfMalli, markDouble, parseJson, MAX_BYTES as EDN_MAX_BYTES,
  MAX_DEPTH as EDN_MAX_DEPTH,
  readEdn } from "./forms.js";
export { TableAssetProvider, accessList, assetCard, invokeFailed, invokeResult, isMaterializing, itemsFailed,
  queryFailed, queryResult } from "./provider.js";
export type { AssetProvider, Change, InvokeResult, ItemsResult, MaterializingAssetProvider, QueryResult } from "./provider.js";
export { invokeScope, scopeAuthorizer, scopeName } from "./authorizer.js";
export type { Authorizer, Operation } from "./authorizer.js";
export { ANSWER_RETRIES, ASSET_CARD_TYPE, CAPPED_ANSWER_LEASE_MS, ConnectorRuntime, DEFAULT_DATA_SPACE,
  INLINE_PAYLOAD_LIMIT, NOT_FINAL_RESULT_LEASE_MS, notFinal } from "./runtime.js";
export * as hitl from "./hitl.js";
export { ApprovalGate } from "./hitl.js";
export type { ConnectorOptions } from "./runtime.js";
export { DataQueryClient, assetCards, invoke, itemsOf, valuesOf } from "./client.js";
export type { DataQueryClientOptions, Fetched, InvokeOptions, ItemsOptions } from "./client.js";
