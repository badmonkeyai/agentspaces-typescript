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
 * The fleet model service and session log (srad/model-wire-clients.md): the model-wire records, the model client
 * (`Models`: chat, stream, cancel), the model server (`ModelServer`), and the session log (`Sessions`).
 */

export * from "./records.js";
export { MODEL_SPACE, ModelError, ModelStream, ModelStreamCancelled, Models, Reply, StreamAssembler, assistant,
  lastUserText, reasoningOf, system, toWire, toolResult, user } from "./client.js";
export type { ChatOptions, Loose, Message, ModelsOptions, StreamDelta, ToolSpec, Trust } from "./client.js";
export { ModelServer, answerMessage } from "./server.js";
export type { Answer, Delta, ModelCall, ModelFunction, ModelServerOptions, UsageInput } from "./server.js";
export { SESSION_SPACE, Sessions, activeView, eventIds, messageType } from "./sessions.js";
export type { SessionsOptions, Turn } from "./sessions.js";
