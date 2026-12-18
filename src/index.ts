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

// Namespaces are re-exported as import-then-export rather than `export * as`, which
// Closure (shadow-cljs, the portal page) cannot parse.
// The portable core (srad/agentspaces-js.md §3.1): this entry imports no Node
// module, so it loads in browsers, Workers, Deno, and Bun. Node adapters live
// at "@agentspaces/client/node".
import * as cbor from "./cbor.js";
export { cbor };
import * as bytes from "./bytes.js";
export { bytes };
// spiral 6 (ISSUE-A2uiAppComponents FR-11, FR-12): the open A2UI records and component builders
import * as a2ui from "./a2ui.js";
export { a2ui };
import * as geo from "./geo.js";
export { geo };
export { CryptoPort, cryptoPort, installCrypto, nobleCrypto } from "./crypto.js";
export * from "./platform.js";
export * from "./time.js";
export * from "./ttl.js";
export * from "./redial.js";
export * from "./transport.js";
export { parseSeed, schemeOf, seedAddress, seedUrl } from "./seed.js";
export { Emitter, ContextStore, contextStore, installContextStores } from "./emitter.js";
import * as session from "./session.js";
export { session };
export { WsDialer, WsChannel, SUBPROTOCOL } from "./transport/ws.js";
export type { WebSocketLike } from "./transport/ws.js";
export { MemoryChannel, MemoryNetwork, settle } from "./transport/mem.js";
import * as serving from "./serving.js";
export { serving };
export { HttpDialer, HttpChannel, encodeBatch, decodeBatch } from "./transport/http.js";
import "./transport/defaults.js";
export * from "./identity.js";
import * as revocation from "./revocation.js";
export { revocation };
import * as wire from "./wire.js";
export { wire };
import * as records from "./records.js";
export { records };
export { AD_CACHE_MAX_BYTES, AD_CACHE_MAX_ENTRIES, APPCARD_HINT, APPCARD_LEVEL, BootstrapTimeoutError, Peer,
  SpillRefusedError, appCardLevelOf } from "./peer.js";
export type { InviteJoined, SpillStore } from "./peer.js";
// Replication by entry (SPEC annex I.6, §5.2, §7.2, §7.3, v0.1.35): the hints, the settings a host reads, the trie, the
// audit, and the horizon rules.
export { AE_HINT, AE_LEVEL, COLLECTED_ACK_HOLD_MILLIS, HASHES_HINT, HORIZON_HINT, HORIZON_LEVEL, PROBE_HASH_STREAMS,
  collectable, horizonKindOf } from "./peer.js";
export type { Form, ReplicationOptions } from "./peer.js";
// The warrants of a warranted group (SPEC §7.5a, srad/authorization.md phase 2): roles, postures, permissions, the
// role book and grants, the roles hint, and the judge a replica asks per entry.
export { SpaceAdmissionError } from "./peer.js";
import * as warrants from "./warrants.js";
export { warrants };
import * as trie from "./trie.js";
export { trie };
import * as audit from "./audit.js";
export { audit };
import * as horizon from "./horizon.js";
export { horizon };
// The caught-up signal (SPEC §7.3, srad/replica-caught-up.md): the pure rule and its states; the API is on Space.
import * as catchup from "./catchup.js";
export { catchup };
export { CATCH_UP_TASK } from "./peer.js";
export type { CaughtUpSettings, CoverKind, ReplicaReason, ReplicaState, ReplicaStatus } from "./catchup.js";
import * as social from "./social.js";
export { social };
import * as beacon from "./beacon.js";
export { beacon };
import * as vote from "./vote.js";
export { vote };
export * from "./space.js";
export * from "./agents.js";
export { JOIN_TICKET_TYPE, JOIN_TAG, KEY_TAG, JoinBinding, JoinTicket, KeyTickets } from "./join.js";
export type { JoinConfig, ResolvedPart } from "./join.js";
export { GLOBAL_KEY, REDUCE_KEY_TAG, REDUCE_TAG, STEPS_TAG, ReduceBinding, current as currentAccumulator,
  reductionTemplate, steps as accumulatorSteps } from "./reduce.js";
export type { ReduceConfig } from "./reduce.js";
import * as capabilities from "./capabilities/index.js";
export { capabilities };
// The fleet model service and session log (srad/model-wire-clients.md MW-01 to MW-07).
import * as models from "./models/index.js";
export { models };
import * as pdt from "./pdt/index.js";
export { pdt };
export { Pdt } from "./pdt/index.js";
export type { PdtOptions } from "./pdt/index.js";
