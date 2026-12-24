# @agentspaces/connect

The connector runtime of the AgentSpaces JavaScript client (SPEC annex F, asset operations): the port of `agentspaces-connect-core` to the portable TypeScript core, plus the
`aspace:cap/asset-invoke` capability in both languages. A provider describes the assets it holds as
AssetCards, answers queries for them through the data space, pushes source changes in as leased
entries, and runs the operations its cards allowlist; agents query and invoke an asset in one call.
No Node module is imported under `src/`, so the package loads in browsers, Workers, Deno, and Bun.

**Architecture position.** Gateways and served interfaces. SPEC §6.1a, §6.3; TECH-SPEC §6.

## Key files

| File | What it is |
| --- | --- |
| `src/entries.ts` | `DataQuery`, `DataResult`, `AssetChange` (byte-identical to `DataQueryEntries.java:45`, `:58`, `:74`), `AssetInvocation`, `AssetInvocationResult` (appendix F, with `v`; readers drop unknown fields), `canonicalHash`. |
| `src/provider.ts` | The SPI: `AssetProvider` (`describeAssets`, `query`, optional `invoke`), `MaterializingAssetProvider` (`materialize(sink)`, `Change`), `assetCard` in Java field order, `TableAssetProvider` as the in-memory reference. |
| `src/runtime.ts` | `ConnectorRuntime`: leased cards on the `ads` stream refreshed at half their TTL; `aspace:cap/data-query` served from the data space pull-once, its live results withdrawn by `withdrawResults(asset)` (CC-L-09) and an answer whose asset changed while it was read answered again, at most 3 times, the last standing for at most 2 s, so a burst of changes leaves no stale answer standing long; `AssetChange` leased for the asset's freshness; `aspace:cap/asset-invoke` taken under the claim lattice, refused by the `invoke-ops` rule, the invoke scope or the source gate (`approvalGate`), run once, the result written, the take completed. |
| `src/client.ts` | `DataQueryClient` (fetch by asset and parameters, pull-once by canonical hash, trusted issuers), `invoke(space, card, operation, params)` resolving with the connector's result, `assetCards(peer)`. |
| `src/datacards.ts` | Typed results and data cards (SPEC §6.1a, v0.1.39): `answersItems(card)`, `canonicalJson` (RFC 8785), `schemaDigest`, `verifyBundle`. The entries carry `accepts`, `SchemaRef`, `Item`, `Page`, `asOf`, `errorCode`, the changed or written `item`; `DataQueryClient.items(card, params)` asks for items only through a card that lists them, `itemsOf` and `valuesOf` read both forms, and a provider's optional `queryItems` answers typed (golden `data_result_items_cbor` and its siblings). |
| `src/schemas.ts` | Schema cards (SPEC §6.1a, "Schema cards and data cards"), the port of `SchemaCard`, `SchemaCards` and `SchemaCards.Server`: `SchemaCard` (the view and builder; id and asset `schema.<name>@<version>~<issuer>`), `SchemaCards` (resolve local first across trusted issuers, read by query through `querierOf(client)` or from a bundle, the digest checked, cached by digest; `check` with the `issuer`, `not-declared`, `digest`, `conflict`, `schema` and `unresolved` findings, aggregates not checked as records), `malli` and `jsonLd` (the bytes `SchemaRenderings` writes), `SchemaServer`, `TypedProvider` and `ConnectorHost` (a provider's runtime and its `<name>-schemas` runtime side by side). `datacards.ts` adds `DataCard` (`conformsTo`, `declare`, `declared`). |
| `src/forms.ts` | The canonical forms a TypeScript peer holds (SPEC §6.1a, "Canonical forms"; `REGISTRY.md` §5), with Java's digests and Java's JSON Schema mappings: JSON Schema, Malli (canonical EDN: `readEdn`, `canonicalEdn`, `jsonSchemaOfMalli`), Avro (the Parsing Canonical Form with each `logicalType`, and a decimal's `precision` and `scale`, kept), Iceberg and CSVW (canonical JSON); `formDigest`, `formJsonSchema`, `holds`. A host publishes one with `Schema.of(name, iri, version, form, text)`. Parquet and Turtle stay Java's: such a card is `unresolved` here. `parseJson`/`parseSchema` remember numbers written as doubles, so a whole double bound renders in Malli as Java renders it (`1.0`). |
| `test/workers/schema-worker.ts` | The Node worker the Java `SchemaCardsCrossLanguageTest` drives: a reader of a Java host's schema cards, and a host whose schema cards a Java reader verifies. |
| `src/hitl.ts` | The source gate of a desk of people (SPEC §6.1a conventions, v0.1.38), the port of Java's `hitl.ApprovalGate`, `HitlClient.resolve`/`ask`/`decided` and `Hitl.argsHash`/`argumentsOf`, and of Python's `capabilities/hitl.py`: `ApprovalGate` (`refusal(card, call)`), `resolve`, `ask`, `decided`, `Decision`, `Trust`, `callHash`. Exported whole as `hitl`. |
| `src/authorizer.ts` | The `Authorizer` seam with the two operations the Java runtime asks about, `scopeAuthorizer` over `aspace:connector-serve:<asset>` and `aspace:connector-invoke:<asset>:<operation>` scope strings. |
| `test/workers/connector-worker.ts` | The Node worker the Java `TypeScriptConnectorTest` drives: a TypeScript connector serving a Java agent over tcp. |

## Key dependencies

`@agentspaces/client` (the portable core: `Peer`, `Space`, `Template`, the CBOR codec, `publishAd`).

## Requirements and the tests that prove them

| What it asks | Proof |
| --- | --- |
| `AssetProvider`, `MaterializingAssetProvider`, `ConnectorRuntime`, `DataQueryClient` ported; the three data-query entries byte-identical to Java and pinned by golden vectors | `test/connect.test.ts` (cards refreshed at half TTL; a query answered and the identical one served from the space; materialized changes leased for the freshness); `test/golden.test.ts` (`data_query_cbor`, `data_result_cbor`, `asset_change_cbor`, `data_query_canonical_hash`); Java `TypeScriptConnectorTest` (a Java agent queries the TypeScript connector) |
| Serve only under `aspace:connector-serve:<asset>`, invoke only under `aspace:connector-invoke:<asset>:<operation>` when an authorizer is configured | `test/connect.test.ts` "under an authorizer ..." (an asset the connector may not serve is never advertised; a requester without the scope gets `refused-scope` naming the scope and the target never runs); Java `AssetInvocationsClusterTest.underAnAuthorizerOnlyARequesterHoldingTheInvokeScopeIsServed` |
| `AssetInvocation(asset, operation, params, invocationId)` and `AssetInvocationResult(...)` in both languages with golden vectors; taken under the claim lattice with a lease, result written, take completed; an operation absent from `invoke-ops` answered with an error and never run | `test/connect.test.ts` "an invocation is taken once ..." and "an operation absent from the card's invoke-ops ..."; `test/golden.test.ts` (`asset_invocation_cbor`, `asset_invocation_result_cbor`); Java `AssetInvocationsClusterTest` |
| No operation the card does not list runs; a refused request is answered with an error naming the rule | `test/connect.test.ts` "an operation absent from the card's invoke-ops ..." (`error: unknown-operation`, `result.rule: invoke-ops`); Java `AssetInvocationsClusterTest.anOperationAbsentFromTheCardsInvokeOpsIsRefusedNamingTheRuleAndNeverRun` |
| `invoke(space, card, operation, params)` and `DataQueryClient` in TypeScript; `AssetInvocations.invoke` in Java | `test/connect.test.ts` (both clients); Java `TypeScriptConnectorTest` (`AssetInvocations.invoke` against the TypeScript connector, exactly once under a forced retry) |
| The asset-invoke entries carry `v` and receivers ignore unknown fields | `test/connect.test.ts` "a receiver ignores fields it does not know ..."; Java `AssetInvocationsClusterTest.readersIgnoreUnknownFields` |
| Schema cards from TypeScript (RMX-T-16 L5): resolve and verify by query, the findings, a host publishing and answering its schema cards, renderings byte-equal to Java's | `test/schemas.test.ts` (vectors in `test/vectors/` written by Java's `SchemaRenderings` and `SchemaCards.digest`); Java `SchemaCardsCrossLanguageTest` (a Java host read here, and a TypeScript host read by Java) |
| A typed answer read through a card is checked by default, with an opt-out (SPEC §6.1a, "Resolving and trust"): `items(card, ...)` runs `SchemaCards.check` with the result entry's verified writer (`checked`); a result with an `issuer`, `not-declared` or `digest` finding is refused (no items, `errorCode` `untrusted-result`), an item that fails its schema is left out, and `Fetched.findings` says why. The resolver is one over the client's peer unless `schemaCards` is given; `items(card, params, timeout, schema, { check: false })` or the client option `checkSchemas: false` opts out. The conflict state comes from the cards live now whose documents verify (Java's T2), and a verified digest is reused only for its own IRI, version and form (T5) | `test/default-check.test.ts` |
| `accepts` names `schema:<iri>@<version>`; the runtime refuses a schema the data card does not list with `unknown-schema` before the provider runs, and holds a provider of one schema to it | `test/schemas.test.ts` "a TypeScript host serves ..."; Java `SchemaCardsCrossLanguageTest` |
| The source gate (SPEC §6.1a conventions, v0.1.38; review r3 P1): with `approvalGate` set, an operation whose card names a desk in `hitl.<op>` (a full card id, or `#name` resolved as `HitlClient.resolve` does) runs only with `approval=<invocationId>` of an ask the desk's own issuer approved (`approved` or `amended`) for this call's arguments' hash, while valid, once. Refusals name the rule as the error (`approval-required`, `approval-used`, `approval-desk`, `approval-pending`, `approval-refused`, `approval-mismatch`, `approval-expired`) with `result.rule` `hitl.<op>`, and every refusal's trace line (the `log` option) says the rule and how long the judgement took (MNT-03). A used approval is remembered until five minutes past its validity; a ticketed decision is used up in this process, as Java's gate without ticket spaces. `hitl.ask(desk, ...)` builds the desk's `ask` with the arguments' hash, its wait capped by the desk's `decide-within` | `test/hitl.test.ts` (3: the runtime over in-memory peers with every refusal and one paid call; resolution and the hash against Java's rules; the gate's memory against a clock) |
| Cached answers are withdrawn (CC-L-09) and the answer race is closed (a change that lands while an answer is read never leaves that answer standing): `withdrawResults(asset)` bumps the asset's change count and cancels this connector's live results for it; an answer notes the count before it reads the source and, once its result is written and registered, withdraws it and answers again if the count moved, at most `ANSWER_RETRIES` (3) times, after which the last answer stands for at most `CAPPED_ANSWER_LEASE_MS` (2 s) with one warning. A live result this connector issued still answers an identical query with no source read | `test/answer-race.test.ts` (5: the race over the text, `items` and `schema:` paths with the provider held on a promise; withdrawal; the retry cap) |
| Existing golden vectors byte-identical; the new bodies gain vectors | `tools/golden/GoldenVectors.java` `connectVectors` (additions only; compared before and after regeneration) |

## Notes

- Run `npm run build` at the client root first (the package resolves `@agentspaces/client` to the
  built core), then `npm run build && npm test` here. The Java cross-language test
  (`agentspaces-connect-core` `TypeScriptConnectorTest`) spawns `build/test/workers/connector-worker.js`
  and skips when it is absent unless `-Dtsclient.required=true`.
- A result over `maxInlineResultBytes` (default the Java 64 KiB inline limit) is answered with an
  error naming the limit: the connector runtime does not yet hand large results to the core's block
  exchange or content swarm (`@agentspaces/client` speaks both since v0.1.23), so the content-addressed
  path of SPEC §6.1a is pending here; an all-TypeScript fleet may raise the option up to the frame cap.
- Every bound is an option: `pollTimeout`, `queryLease`, `invokeLease`, `errorLease`,
  `maxInlineResultBytes`, `invocationRetention` (how long an answered invocation is remembered so a
  retry under the same id never re-runs the target here; the target's own `once()` remains
  the exactly-once rule across takers).
- The claim on an invocation is renewed only when the runtime takes as an agent identity; size
  `invokeLease` to the slowest operation otherwise.
- On an error result, `result` carries `rule` (the rule that refused: `invoke-ops`, the invoke scope
  string, `hitl.<op>`, `provider`, `target`) and `detail`; `error` is one of the appendix F codes.
