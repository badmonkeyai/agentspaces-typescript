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
 * A model server in TypeScript (srad/model-wire-clients.md MW-05): it serves named models with functions the
 * host gives, for any fleet client (Spring AI's and LangChain4j's `FleetChatModel`, the Groovy and Clojure
 * wrappers, this client's {@link Models}). The protocol is the Java `ModelServer`'s:
 *
 * - take a `ModelRequest` whose `model` it serves (a blank model goes to the first one), the take lease renewed at
 *   a third while the model works;
 * - write a `ModelAttempt` with the next attempt number, so a caller of a stream starts over when a server died
 *   and another took the request;
 * - complete the take with the `ModelResponse` (lease 2 min), or an error response naming the failure;
 * - for `stream: true`, write `ModelChunk`s (lease 1 min, `seq` from 0, batched by an interval and a size, the
 *   last with `last: true` and the usage), stop on a `ModelCancel`, and still complete with the whole response.
 *
 *     const server = new ModelServer(peer, {
 *       models: {
 *         thinker: ({ messages }) => ({ text: "Take the ICE 578", usage: [3, 5, 8] }),
 *         storyteller: async function* () { yield "Once "; yield { text: "upon a time", finishReason: "STOP" }; },
 *       },
 *     });
 *     server.start();
 *
 * A function answers with text, an {@link Answer}, or an async iterable of {@link Delta}s (text, reasoning
 * deltas, whole parts with their payloads, tool calls, usage). A server never runs tools: the tool calls go back to
 * the caller. The call's `signal` aborts when the caller cancels or the server stops.
 */

import type { AgentIdentity } from "../identity.js";
import type { Peer } from "../peer.js";
import type { Repeating } from "../platform.js";
import { Space, Taken, WRITTEN, durationMillis, oneOf } from "../space.js";
import { MODEL_SPACE, toWire } from "./client.js";
import type { Loose } from "./client.js";
import { REASONING, RecordTemplate, decodeRecord, entryOf, takeRecord, writeRecord } from "./records.js";
import type { ModelRequest, ModelResponse, WireGeneration, WireMessage, WireOptions, WirePart, WireToolCall,
  WireToolDefinition, WireUsage } from "./records.js";

/** Usage as `[prompt, completion, total]` or the record's fields. */
export type UsageInput = readonly [number, number, number] | Loose<WireUsage>;

/** A whole answer. `reasoning` parts get the kind `reasoning`; `parts`, when given, are written as they are. */
export type Answer = {
  text?: string;
  toolCalls?: Array<Loose<WireToolCall>>;
  reasoning?: Array<Loose<WirePart>>;
  parts?: Array<Loose<WirePart>>;
  usage?: UsageInput | null;
  finishReason?: string | null;
};

/**
 * One streamed delta: text, a reasoning delta (`reasoning`, written as a reasoning part with `partial=true`),
 * whole parts (a reasoning part with its payload), tool calls, usage, and the finish reason.
 */
export type Delta = {
  text?: string;
  reasoning?: string;
  parts?: Array<Loose<WirePart>>;
  toolCalls?: Array<Loose<WireToolCall>>;
  usage?: UsageInput | null;
  finishReason?: string | null;
};

/** What a model function is called with. */
export type ModelCall = {
  model: string;
  messages: WireMessage[];
  options: WireOptions | null;
  tools: WireToolDefinition[];
  stream: boolean;
  request: ModelRequest;
  /** Aborts when the caller cancels the stream or the server stops. */
  signal: AbortSignal;
};

/** A served model: text, an answer, or a stream of deltas, now or later. */
export type ModelFunction = (call: ModelCall) =>
  string | Answer | Promise<string | Answer> | AsyncIterable<string | Delta>;

/** How a {@link ModelServer} is set up. */
export type ModelServerOptions = {
  /** The served models by name; the first is the default for a request that names none. */
  models: { [name: string]: ModelFunction } | Map<string, ModelFunction>;
  /** The model space, `model-requests` by default. */
  space?: string;
  /** Stamped on every answer; this peer's id by default. */
  servedBy?: string;
  /** The take lease, renewed at a third while a model works; 2 min by default. */
  lease?: number | string;
  /** A chunk's lease, 1 min by default. */
  chunkLease?: number | string;
  /** A response's lease, 2 min by default. */
  responseLease?: number | string;
  /** Stream batching: the longest a chunk waits (100 ms) and the most deltas it carries (32). */
  chunkInterval?: number | string;
  chunkMaxDeltas?: number;
  /** How many requests it works at once, 1 by default; each worker takes as its own agent. */
  concurrency?: number;
  /** The space's settle window for takes, 600 ms by default. */
  settleMillis?: number;
  agent?: AgentIdentity | null;
  agentName?: string;
  /** Where a failure the server survives is reported; `console.warn` by default, null for none. */
  log?: ((message: string, error?: unknown) => void) | null;
};

const ATTEMPT_LEASE = 10 * 60_000;

function usageOf(usage: UsageInput | null | undefined): WireUsage | null {
  if (usage == null) {
    return null;
  }
  if (Array.isArray(usage)) {
    const [promptTokens, completionTokens, totalTokens] = usage as readonly number[];
    return { promptTokens: promptTokens ?? null, completionTokens: completionTokens ?? null,
      totalTokens: totalTokens ?? null };
  }
  return decodeRecord("WireUsage", usage);
}

function callsOf(calls: Array<Loose<WireToolCall>> | undefined): WireToolCall[] {
  return (calls ?? []).map((c) => decodeRecord("WireToolCall", { type: "function", arguments: "{}", ...c }));
}

/** The assistant message of a whole answer. */
export function answerMessage(answer: string | Answer): { message: WireMessage; usage: WireUsage | null;
  finishReason: string | null } {
  const a: Answer = typeof answer === "string" ? { text: answer } : answer;
  const parts = a.parts ?? (a.reasoning ?? []).map((p) => ({ ...p, kind: p.kind ?? REASONING }));
  return {
    message: toWire({ role: "assistant", text: a.text ?? "", toolCalls: callsOf(a.toolCalls), parts }),
    usage: usageOf(a.usage),
    finishReason: a.finishReason === undefined ? "STOP" : a.finishReason,
  };
}

function deltaGeneration(delta: string | Delta): WireGeneration {
  const d: Delta = typeof delta === "string" ? { text: delta } : delta;
  const parts: Array<Loose<WirePart>> = [];
  if (d.reasoning) {
    parts.push({ kind: REASONING, text: d.reasoning, attributes: { partial: "true" } });
  }
  parts.push(...(d.parts ?? []));
  return { output: toWire({ role: "assistant", text: d.text ?? "", toolCalls: callsOf(d.toolCalls), parts }),
    finishReason: d.finishReason ?? null };
}

/** A delta with no text, tool call, media, part, or finish reason: nothing a caller can use. */
function empty(generation: WireGeneration): boolean {
  if (generation.finishReason !== null) {
    return false;
  }
  const o = generation.output;
  return o === null || (!o.text && o.toolCalls.length === 0 && o.media.length === 0 && o.parts.length === 0);
}

/** Resolves when the signal aborts. */
function abortion(signal: AbortSignal): Promise<"abort"> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve("abort");
    } else {
      signal.addEventListener("abort", () => resolve("abort"), { once: true });
    }
  });
}

function isIterable(value: unknown): value is AsyncIterable<string | Delta> {
  return value !== null && typeof value === "object" && Symbol.asyncIterator in (value as object);
}

/** Serves the fleet's model requests for the models it names. */
export class ModelServer {
  readonly servedBy: string;
  readonly names: string[];
  private readonly functions: Map<string, ModelFunction>;
  private readonly spaces: Space[] = [];
  private readonly leaseMillis: number;
  private readonly chunkLeaseMillis: number;
  private readonly responseLeaseMillis: number;
  private readonly intervalMillis: number;
  private readonly maxDeltas: number;
  private readonly settleMillis: number;
  private readonly log: ((message: string, error?: unknown) => void) | null;
  private readonly inFlight = new Set<AbortController>();
  private loops: Promise<void>[] = [];
  private running = false;
  private count = 0;

  constructor(readonly peer: Peer, options: ModelServerOptions) {
    this.functions = options.models instanceof Map ? new Map(options.models) : new Map(Object.entries(options.models));
    this.names = [...this.functions.keys()];
    if (this.names.length === 0) {
      throw new Error("a model server serves at least one model");
    }
    this.servedBy = options.servedBy ?? peer.identity.peerId;
    this.leaseMillis = durationMillis(options.lease ?? "2m");
    this.chunkLeaseMillis = durationMillis(options.chunkLease ?? "1m");
    this.responseLeaseMillis = durationMillis(options.responseLease ?? "2m");
    this.intervalMillis = durationMillis(options.chunkInterval ?? "100ms");
    this.maxDeltas = Math.max(1, options.chunkMaxDeltas ?? 32);
    this.settleMillis = options.settleMillis ?? 600;
    this.log = options.log === undefined ? (m, e) => console.warn(`model-server: ${m}`, e ?? "") : options.log;
    const concurrency = Math.max(1, options.concurrency ?? 1);
    const name = options.agentName ?? "model-server";
    for (let i = 0; i < concurrency; i++) {
      this.spaces.push(new Space(peer, options.space ?? MODEL_SPACE, options.agent ?? null,
        concurrency === 1 ? name : `${name}-${i}`));
    }
  }

  /** How many requests this server has answered. */
  get served(): number {
    return this.count;
  }

  get isRunning(): boolean {
    return this.running;
  }

  /** Starts the workers; each takes the requests for the served models. */
  start(): this {
    if (this.running) {
      return this;
    }
    this.running = true;
    const template = new RecordTemplate("ModelRequest", { model: oneOf(...this.names, "") });
    this.loops = this.spaces.map((space) => this.loop(space, template));
    return this;
  }

  /**
   * Stops taking and aborts the calls in flight; their takes are left to lapse, so another server takes the
   * requests with the next attempt number. Resolves when the workers have ended.
   */
  async stop(): Promise<void> {
    this.running = false;
    for (const controller of this.inFlight) {
      controller.abort(new Error("the model server stopped"));
    }
    await Promise.allSettled(this.loops);
    this.loops = [];
  }

  // ------------------------------------------------------------------------ the loop

  private async loop(space: Space, template: RecordTemplate<"ModelRequest">): Promise<void> {
    while (this.running) {
      let taken: Taken<ModelRequest> | null;
      try {
        taken = await takeRecord(space, template, this.leaseMillis, 1_000, this.settleMillis);
      } catch (e) {
        if (!this.running) {
          return;
        }
        this.log?.("take failed", e);
        await this.sleep(500);
        continue;
      }
      if (taken === null) {
        continue;
      }
      if (!this.running) {
        taken.release(); // stopping: the take lapses to another server
        return;
      }
      try {
        await this.serve(space, taken);
      } catch (e) {
        this.log?.("serving failed", e);
      }
    }
  }

  private async serve(space: Space, taken: Taken<ModelRequest>): Promise<void> {
    const request = taken.value;
    const id = request.requestId ?? "";
    const attempt = this.nextAttempt(space, id);
    writeRecord(space, "ModelAttempt", { requestId: id, attempt, servedBy: this.servedBy }, ATTEMPT_LEASE);
    const model = request.model === "" ? this.names[0]! : request.model;
    const renewer: Repeating = this.peer.timers.every(Math.max(1, Math.floor(this.leaseMillis / 3)), () => {
      try {
        taken.renew(this.leaseMillis);
      } catch {
        // lost or lapsed: the answer will find out
      }
    });
    const controller = new AbortController();
    this.inFlight.add(controller);
    try {
      const fn = this.functions.get(model);
      if (fn === undefined) {
        this.answer(taken, this.failure(request, model, attempt, `model '${model}' is not served by ${this.servedBy}`));
        return;
      }
      let response: ModelResponse | null;
      try {
        const result = fn({ model, messages: request.messages, options: request.options, tools: request.tools,
          stream: request.stream, request, signal: controller.signal });
        if (request.stream) {
          response = await this.stream(space, request, model, attempt, result, controller);
        } else {
          response = await this.whole(request, model, attempt, result, controller.signal);
        }
      } catch (e) {
        response = this.running ? this.failure(request, model, attempt, String(e)) : null;
      }
      if (response !== null && this.running) {
        this.answer(taken, response);
      } else {
        taken.release(); // shutting down: the take lapses, the caller sees the restart
      }
    } finally {
      renewer.stop();
      this.inFlight.delete(controller);
    }
  }

  /** A whole answer; a function that streams is drained. */
  private async whole(request: ModelRequest, model: string, attempt: number, result: ReturnType<ModelFunction>,
                      signal: AbortSignal): Promise<ModelResponse | null> {
    const aborted = abortion(signal);
    if (isIterable(result)) {
      const assembled = new Assembled();
      const iterator = result[Symbol.asyncIterator]();
      for (;;) {
        const outcome = await Promise.race([iterator.next(), aborted]);
        if (outcome === "abort") {
          void iterator.return?.()?.catch(() => {});
          return null;
        }
        if (outcome.done) {
          break;
        }
        const delta = outcome.value;
        assembled.add(deltaGeneration(delta), usageOf(typeof delta === "string" ? null : delta.usage));
      }
      return this.response(request, model, attempt, assembled.message(), assembled.usage, assembled.finishReason,
        null);
    }
    const outcome = await Promise.race([Promise.resolve(result), aborted]);
    if (outcome === "abort") {
      return null;
    }
    const { message, usage, finishReason } = answerMessage(outcome);
    return this.response(request, model, attempt, message, usage, finishReason, null);
  }

  /** Writes the chunks of a streamed answer; answers the whole response, or null when the server stopped. */
  private async stream(space: Space, request: ModelRequest, model: string, attempt: number,
                       result: ReturnType<ModelFunction>, controller: AbortController): Promise<ModelResponse | null> {
    const id = request.requestId ?? "";
    let cancelled = false;
    const abortedNow = abortion(controller.signal);
    const cancel = (): void => {
      if (!cancelled) {
        cancelled = true;
        controller.abort(new Error("the caller cancelled the stream"));
      }
    };
    const cancels = new RecordTemplate("ModelCancel", { requestId: id });
    const subscription = space.notify(cancels, (event) => {
      if (event.kind === WRITTEN) {
        cancel();
      }
    }, this.leaseMillis + 60_000);
    const assembled = new Assembled();
    const buffer: WireGeneration[] = [];
    let seq = 0;
    let lastFlush = this.peer.monotonic();
    let error: string | null = null;
    const write = (last: boolean): void => {
      writeRecord(space, "ModelChunk", { requestId: id, attempt, seq: seq++, deltas: buffer.splice(0), last,
        usage: last ? assembled.usage : null, error: last ? error : null, servedBy: this.servedBy },
      this.chunkLeaseMillis);
      lastFlush = this.peer.monotonic();
    };
    try {
      if (isIterable(result)) {
        const iterator = result[Symbol.asyncIterator]();
        let next: Promise<IteratorResult<string | Delta>> | null = null;
        for (;;) {
          if (!this.running) {
            void iterator.return?.()?.catch(() => {});
            return null;
          }
          if (cancelled || space.entries(cancels, 1).length > 0) {
            cancel();
            void iterator.return?.()?.catch(() => {});
            break;
          }
          next ??= iterator.next();
          const wait = buffer.length === 0 ? null
            : Math.max(0, this.intervalMillis - (this.peer.monotonic() - lastFlush));
          const outcome = await Promise.race([next, abortedNow,
            ...(wait === null ? [] : [this.sleep(wait).then(() => "flush" as const)])]);
          if (outcome === "abort") {
            continue; // cancelled or stopping: judged at the top
          }
          if (outcome === "flush") {
            if (buffer.length > 0) {
              write(false);
            }
            continue;
          }
          next = null;
          if (outcome.done) {
            break;
          }
          const delta = outcome.value;
          const generation = deltaGeneration(delta);
          assembled.add(generation, usageOf(typeof delta === "string" ? null : delta.usage));
          if (!empty(generation)) {
            buffer.push(generation);
          }
          if (buffer.length >= this.maxDeltas) {
            write(false);
          }
        }
      } else {
        const outcome = await Promise.race([Promise.resolve(result), abortedNow]);
        if (outcome !== "abort") {
          const { message, usage, finishReason } = answerMessage(outcome);
          assembled.add({ output: message, finishReason }, usage);
          buffer.push({ output: message, finishReason });
        }
      }
    } catch (e) {
      if (!this.running) {
        return null;
      }
      if (!cancelled) {
        error = String(e);
      }
    } finally {
      subscription.close();
    }
    if (!this.running) {
      return null; // shutting down mid-stream: the take lapses, the caller sees the restart
    }
    write(true);
    return this.response(request, model, attempt, assembled.message(cancelled || error !== null),
      assembled.usage, assembled.finishReason, error);
  }

  private response(request: ModelRequest, model: string, attempt: number, message: WireMessage,
                   usage: WireUsage | null, finishReason: string | null, error: string | null): ModelResponse {
    return decodeRecord("ModelResponse", { requestId: request.requestId, model,
      generations: [{ output: message, finishReason }], usage, error, servedBy: this.servedBy, attempt });
  }

  private failure(request: ModelRequest, model: string, attempt: number, error: string): ModelResponse {
    return decodeRecord("ModelResponse", { requestId: request.requestId, model, generations: [], usage: null, error,
      servedBy: this.servedBy, attempt });
  }

  private answer(taken: Taken<ModelRequest>, response: ModelResponse): void {
    try {
      taken.complete(entryOf("ModelResponse", response), this.responseLeaseMillis);
      this.count += 1;
    } catch (e) {
      this.log?.(`the take of request ${response.requestId} was lost before its answer`, e);
    }
  }

  private nextAttempt(space: Space, requestId: string): number {
    let max = 0;
    for (const a of space.readAll(new RecordTemplate("ModelAttempt", { requestId }), 100)) {
      max = Math.max(max, a.attempt);
    }
    return max + 1;
  }

  private sleep(millis: number): Promise<void> {
    return new Promise((resolve) => { this.peer.timers.setTimeout(resolve, millis); });
  }
}

/** A streamed answer gathered whole: the text, the tool calls, the whole parts, the thinking deltas, the usage. */
class Assembled {
  private readonly text: string[] = [];
  private readonly calls: WireToolCall[] = [];
  private readonly parts: WirePart[] = [];
  private readonly thinking: string[] = [];
  usage: WireUsage | null = null;
  finishReason: string | null = null;

  add(generation: WireGeneration, usage: WireUsage | null): void {
    const output = generation.output;
    if (output !== null) {
      if (output.text) {
        this.text.push(output.text);
      }
      this.calls.push(...output.toolCalls);
      for (const part of output.parts) {
        if (part.kind === REASONING && part.attributes["partial"] === "true") {
          this.thinking.push(part.text);
        } else {
          this.parts.push(part);
        }
      }
    }
    if (generation.finishReason !== null) {
      this.finishReason = generation.finishReason;
    }
    if (usage !== null) {
      this.usage = usage;
    }
  }

  /** The whole message; a cancelled or failed stream keeps its text and tool calls only, as the Java server does. */
  message(flat = false): WireMessage {
    const parts: WirePart[] = [];
    if (!flat) {
      const thinking = this.thinking.join("");
      if (thinking !== "" && !this.parts.some((p) => p.kind === REASONING)) {
        parts.push(decodeRecord("WirePart", { kind: REASONING, text: thinking }));
      }
      parts.push(...this.parts);
    }
    return toWire({ role: "assistant", text: this.text.join(""), toolCalls: this.calls, parts });
  }
}
