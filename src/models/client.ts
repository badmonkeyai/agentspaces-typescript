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
 * The fleet model service from TypeScript (srad/model-wire-clients.md MW-03, MW-04, MW-07): a call writes a
 * `ModelRequest` into the model space and takes the `ModelResponse` a model server writes, the records and the
 * protocol of the Spring AI and LangChain4j clients, so any of their model servers (or this client's
 * {@link ModelServer}) answers, and no key lives on the calling peer.
 *
 *     const models = new Models(peer, { model: "thinker" });
 *     const reply = await models.chat(["Which way to Basel?"]);
 *     reply.text;        // "Take the ICE 578"
 *     reply.reasoning;   // [{ kind: "reasoning", text: "...", payload: { provider, kind, data }, ... }]
 *     await models.chat(["Which way to Basel?", reply, "And after that?"]);   // the reasoning goes back unchanged
 *
 *     const stream = models.stream(["Tell me a story"]);
 *     for await (const delta of stream) { if (delta.kind === "text") process.stdout.write(delta.text); }
 *     const whole = await stream.reply;
 *
 * A message is a string (a user line) or an object of `WireMessage` fields, every one optional; a {@link Reply} is a
 * message too, so it goes into the next call as it came, parts and provider payloads included. Only an answer from
 * an issuer the `trust` callback accepts is taken (by default any member of the group, the Java dev-profile
 * `Authorizer`). The caller runs the tools a reply asks for; a server never runs them.
 */

import { randomUuid } from "../bytes.js";
import type { AgentIdentity } from "../identity.js";
import type { Peer } from "../peer.js";
import type { Repeating } from "../platform.js";
import { Space, WRITTEN, durationMillis } from "../space.js";
import { REASONING, RecordTemplate, decodeRecord, retireAll, writeRecord } from "./records.js";
import type { ModelChunk, ModelRequest, ModelResponse, WireMessage, WireOptions, WirePart,
  WireToolCall, WireToolDefinition, WireToolResponse, WireUsage } from "./records.js";

/** The model service's space unless told otherwise, as in the Spring and LangChain4j clients. */
export const MODEL_SPACE = "model-requests";

/** A record whose fields are all optional, nested records and lists of them too: what a caller builds. */
export type Loose<T> = {
  [K in keyof T]?: T[K] extends Array<infer U> ? Array<Loose<U>> : T[K] extends object | null
    ? Loose<NonNullable<T[K]>> | null : T[K];
};

/** A message: a user line, or the fields of a `WireMessage` (role `user` when none is given). */
export type Message = string | Loose<WireMessage>;

/** A tool the call offers: its name, a description, and a JSON schema (text or an object). */
export type ToolSpec = { name: string; description?: string; inputSchema?: string | object };

/** What one call names beside its messages. */
export type ChatOptions = {
  /** The model; the service's default model when omitted. */
  model?: string;
  /** The portable options (`temperature`, `maxTokens`, `extra`, ...). */
  options?: Loose<WireOptions>;
  tools?: Array<ToolSpec | WireToolDefinition>;
  /** How long to wait for a trusted answer; the service's timeout when omitted. */
  timeout?: number | string;
};

/** Whether an entry's issuer (`<peer id>/<agent>`) may serve a model. */
export type Trust = (issuer: string, model: string) => boolean;

/** How a {@link Models} service is set up. */
export type ModelsOptions = {
  /** The model space, `model-requests` by default. */
  space?: string;
  /** The default model. */
  model?: string;
  /** How long a call waits for an answer, 60 s by default. */
  timeout?: number | string;
  /** Which issuers may answer; by default any member of the group (the Java dev-profile `Authorizer`). */
  trust?: Trust;
  /** Who the requests are for, written as `requester`; this peer's id by default. */
  requester?: string;
  /** The agent that writes the requests (its own attested records), or the peer-signed agent `agentName`. */
  agent?: AgentIdentity | null;
  agentName?: string;
  /** The space's settle window for takes, 600 ms by default (the `Space.take` window). */
  settleMillis?: number;
};

/** A model call that failed: no trusted answer in time, or the server's error. */
export class ModelError extends Error {
  override name = "ModelError";
}

/** A stream the caller cancelled. */
export class ModelStreamCancelled extends ModelError {
  override name = "ModelStreamCancelled";
}

// --------------------------------------------------------------------------- messages

/** A message as the wire carries it: a string is a user line; an object keeps every field it has. */
export function toWire(message: Message | WireMessage): WireMessage {
  if (typeof message === "string") {
    return decodeRecord("WireMessage", { role: "user", text: message });
  }
  return decodeRecord("WireMessage", { ...message, role: message.role ?? "user" });
}

/** A user line. */
export const user = (text: string): WireMessage => toWire({ role: "user", text });
/** A system instruction. */
export const system = (text: string): WireMessage => toWire({ role: "system", text });
/** An assistant line. */
export const assistant = (text: string): WireMessage => toWire({ role: "assistant", text });

/** A tool's result, the message a caller sends back for a tool call. */
export function toolResult(id: string, name: string, text: string, isError = false): WireMessage {
  return toWire({ role: "tool", toolResponses: [{ id, name, responseData: text, isError,
    content: [{ kind: "text", text }] }] });
}

/** The reasoning parts of a message, in order. */
export function reasoningOf(message: { parts?: Array<Loose<WirePart>> | null }): WirePart[] {
  return (message.parts ?? []).map((p) => decodeRecord("WirePart", p)).filter((p) => p.kind === REASONING);
}

/**
 * A model's answer: an assistant `WireMessage` (hand it back as the next turn's message, parts and payloads
 * unchanged) with why it stopped, the model, the serving peer, the usage, and the attempt that answered.
 */
export class Reply implements WireMessage {
  role: string | null;
  text: string | null;
  toolCalls: WireToolCall[];
  toolResponses: WireToolResponse[];
  media: WireMessage["media"];
  metadata: { [key: string]: string };
  parts: WirePart[];

  constructor(message: WireMessage, readonly finishReason: string | null, readonly model: string | null,
              readonly servedBy: string | null, readonly usage: WireUsage | null, readonly attempt = 0) {
    this.role = message.role ?? "assistant";
    this.text = message.text;
    this.toolCalls = message.toolCalls;
    this.toolResponses = message.toolResponses;
    this.media = message.media;
    this.metadata = message.metadata;
    this.parts = message.parts;
  }

  /** The reply of a whole response: its first generation with an output. */
  static of(response: ModelResponse): Reply {
    const generation = response.generations.find((g) => g.output !== null);
    const output = generation?.output ?? toWire({ role: "assistant", text: "" });
    return new Reply(output, generation?.finishReason ?? null, response.model, response.servedBy, response.usage,
      response.attempt);
  }

  /** The reasoning parts, each with its provider payload; empty for a model that does not reason. */
  get reasoning(): WirePart[] {
    return this.parts.filter((p) => p.kind === REASONING);
  }

  /** The reasoning's text, the parts joined by blank lines. */
  get thinking(): string {
    return this.reasoning.map((p) => p.text).filter((t) => t !== "").join("\n\n");
  }

  /** The assistant message alone, as the wire carries it. */
  get message(): WireMessage {
    return toWire(this);
  }

  toString(): string {
    return this.text ?? "";
  }
}

// --------------------------------------------------------------------------- streams

/** What a stream delivers: a text delta, a reasoning delta, or a restart (drop what came before). */
export type StreamDelta =
  | { kind: "text"; text: string }
  | { kind: "reasoning"; text: string }
  | { kind: "restart"; fromAttempt: number; toAttempt: number };

/**
 * Reorders a stream's chunks by `seq`, starts over when a higher attempt appears (the server died and another
 * took the request), and ends on the last chunk: the automaton of the Java `ModelStreamAssembler`, always
 * restarting.
 */
export class StreamAssembler {
  private readonly pending = new Map<number, ModelChunk>();
  private current = 0;
  private nextSeq = 0;
  private finished = false;

  constructor(private readonly requestId: string, private readonly listener: {
    chunk(chunk: ModelChunk): void; restart(from: number, to: number): void;
    complete(last: ModelChunk): void; error(error: Error): void;
  }) {}

  get done(): boolean {
    return this.finished;
  }

  get attempt(): number {
    return this.current;
  }

  accept(chunk: ModelChunk): void {
    if (this.finished || chunk.requestId !== this.requestId || chunk.attempt < this.current) {
      return;
    }
    if (chunk.attempt > this.current) {
      if (this.current !== 0 && this.nextSeq > 0) {
        this.listener.restart(this.current, chunk.attempt);
      }
      this.current = chunk.attempt;
      this.nextSeq = 0;
      this.pending.clear();
    }
    if (chunk.seq < this.nextSeq) {
      return;
    }
    if (!this.pending.has(chunk.seq)) {
      this.pending.set(chunk.seq, chunk);
    }
    while (!this.finished && this.pending.has(this.nextSeq)) {
      const next = this.pending.get(this.nextSeq)!;
      this.pending.delete(this.nextSeq++);
      this.listener.chunk(next);
      if (next.last) {
        this.finished = true;
        if (next.error !== null) {
          this.listener.error(new ModelError(`model stream ${this.requestId} failed: ${next.error}`));
        } else {
          this.listener.complete(next);
        }
      }
    }
  }

  fail(error: Error): void {
    if (!this.finished) {
      this.finished = true;
      this.listener.error(error);
    }
  }
}

/**
 * A streamed call: iterate it for the deltas, await `reply` for the whole answer, `cancel()` to stop it (a
 * `ModelCancel` goes to the server, and `reply` rejects with {@link ModelStreamCancelled}).
 */
export class ModelStream implements AsyncIterable<StreamDelta> {
  /** The whole answer, assembled from the chunks of the attempt that finished. */
  readonly reply: Promise<Reply>;
  /** Every delta delivered so far, restarts included. */
  readonly deltas: StreamDelta[] = [];
  private readonly queue: StreamDelta[] = [];
  private wake: (() => void) | null = null;
  private ended = false;
  private failure: Error | null = null;
  private settle!: { resolve: (reply: Reply) => void; reject: (error: Error) => void };
  private readonly assembler: StreamAssembler;
  private readonly text: string[] = [];
  private readonly calls: WireToolCall[] = [];
  private readonly thinking: string[] = [];
  private readonly whole: WirePart[] = [];
  private cleanup: () => void = () => {};

  constructor(readonly requestId: string, private readonly model: string,
              private readonly onCancel: () => void) {
    this.reply = new Promise<Reply>((resolve, reject) => { this.settle = { resolve, reject }; });
    this.reply.catch(() => {}); // a caller who only iterates sees the failure there
    this.assembler = new StreamAssembler(requestId, {
      chunk: (chunk) => this.onChunk(chunk),
      restart: (fromAttempt, toAttempt) => {
        this.text.length = 0;
        this.calls.length = 0;
        this.thinking.length = 0;
        this.whole.length = 0;
        this.push({ kind: "restart", fromAttempt, toAttempt });
      },
      complete: (last) => this.finish(null, this.assembled(last)),
      error: (error) => this.finish(error, null),
    });
  }

  /** @internal Hands a chunk from a trusted issuer to the assembler. */
  accept(chunk: ModelChunk): void {
    this.assembler.accept(chunk);
  }

  /** @internal Ends the stream with an error (the timeout). */
  fail(error: Error): void {
    this.assembler.fail(error);
  }

  /** @internal What to stop when the stream ends. */
  onEnd(cleanup: () => void): void {
    this.cleanup = cleanup;
    if (this.ended) {
      cleanup();
    }
  }

  /** Whether the stream has ended (complete, failed, or cancelled). */
  get done(): boolean {
    return this.assembler.done;
  }

  /** Stops the stream: writes a `ModelCancel` for the server and ends `reply` with {@link ModelStreamCancelled}. */
  cancel(): void {
    if (this.assembler.done) {
      return;
    }
    this.onCancel();
    this.assembler.fail(new ModelStreamCancelled(`model stream ${this.requestId} was cancelled`));
  }

  async *[Symbol.asyncIterator](): AsyncIterator<StreamDelta> {
    for (;;) {
      if (this.queue.length > 0) {
        yield this.queue.shift()!;
        continue;
      }
      if (this.ended) {
        if (this.failure !== null && !(this.failure instanceof ModelStreamCancelled)) {
          throw this.failure;
        }
        return;
      }
      await new Promise<void>((resolve) => { this.wake = resolve; });
      this.wake = null;
    }
  }

  private push(delta: StreamDelta): void {
    this.deltas.push(delta);
    this.queue.push(delta);
    this.wake?.();
  }

  private onChunk(chunk: ModelChunk): void {
    for (const delta of chunk.deltas) {
      const output = delta.output;
      if (output === null) {
        continue;
      }
      if (output.text) {
        this.text.push(output.text);
        this.push({ kind: "text", text: output.text });
      }
      this.calls.push(...output.toolCalls);
      for (const part of output.parts) {
        if (part.kind !== REASONING) {
          continue;
        }
        if (part.attributes["partial"] === "true") {
          if (part.text !== "") {
            this.thinking.push(part.text);
            this.push({ kind: "reasoning", text: part.text });
          }
        } else {
          this.whole.push(part);
        }
      }
    }
  }

  private assembled(last: ModelChunk): Reply {
    const thinking = this.thinking.join("");
    const parts: WirePart[] = [];
    if (this.whole.length === 0 && thinking !== "") {
      parts.push(decodeRecord("WirePart", { kind: REASONING, text: thinking }));
    }
    for (const part of this.whole) {
      // a whole reasoning part: its text, or the deltas' when it carries none, with its payload
      parts.push(part.text === "" && thinking !== "" ? { ...part, text: thinking } : part);
    }
    let finish = "STOP";
    for (let i = last.deltas.length - 1; i >= 0; i--) {
      if (last.deltas[i]!.finishReason !== null) {
        finish = last.deltas[i]!.finishReason!;
        break;
      }
    }
    const message = toWire({ role: "assistant", text: this.text.join(""), toolCalls: this.calls, parts });
    return new Reply(message, finish, this.model, last.servedBy, last.usage, last.attempt);
  }

  private finish(error: Error | null, reply: Reply | null): void {
    this.ended = true;
    this.failure = error;
    if (error !== null) {
      this.settle.reject(error);
    } else {
      this.settle.resolve(reply!);
    }
    this.wake?.();
    this.cleanup();
  }
}

// --------------------------------------------------------------------------- the service

/**
 * The fleet model service on a peer. `chat` waits for a whole answer; `stream` delivers deltas as a server
 * writes them. `close()` waits for the response retirements still running.
 */
export class Models {
  readonly space: Space;
  readonly model: string;
  readonly timeoutMillis: number;
  readonly requester: string;
  private readonly trust: Trust;
  private readonly settleMillis: number;
  private readonly pending = new Set<Promise<unknown>>();

  constructor(readonly peer: Peer, options: ModelsOptions = {}) {
    this.space = new Space(peer, options.space ?? MODEL_SPACE, options.agent ?? null, options.agentName ?? "models");
    this.model = options.model ?? "";
    this.timeoutMillis = durationMillis(options.timeout ?? "60s");
    this.trust = options.trust ?? (() => true);
    this.requester = options.requester ?? peer.identity.peerId;
    this.settleMillis = options.settleMillis ?? 600;
  }

  /** Calls a model with messages and answers its reply; rejects with {@link ModelError}. */
  async chat(messages: Message | Message[], options: ChatOptions = {}): Promise<Reply> {
    const request = this.request(messages, options, false);
    const timeout = durationMillis(options.timeout ?? this.timeoutMillis);
    const template = new RecordTemplate("ModelResponse", { requestId: request.requestId });
    let answer!: (response: ModelResponse) => void;
    const answered = new Promise<ModelResponse>((resolve) => { answer = resolve; });
    const subscription = this.space.notify(template, (event) => {
      if (event.kind === WRITTEN && this.trusted(event.entry.issuer, event.entry.value.model ?? request.model)) {
        answer(event.entry.value);
      }
    }, timeout + 60_000);
    try {
      writeRecord(this.space, "ModelRequest", request, timeout + 30_000);
      const response = await this.await(answered, template, this.peer.monotonic() + timeout);
      if (response === null) {
        throw new ModelError(`no trusted model server answered request ${request.requestId} (model '${request.model}') `
          + `within ${timeout} ms; a model server serves only the models it names`);
      }
      await this.retire(template);
      if (response.error !== null) {
        throw new ModelError(`model server ${response.servedBy} failed: ${response.error}`);
      }
      return Reply.of(response);
    } finally {
      subscription.close();
    }
  }

  /**
   * Calls a model streaming: the request carries `stream: true`, and the returned stream delivers the text and
   * reasoning deltas of the chunks a trusted server writes, in order, starting over on a higher attempt. At the
   * timeout (or on `cancel()`) a `ModelCancel` goes to the server.
   */
  stream(messages: Message | Message[], options: ChatOptions = {}): ModelStream {
    const request = this.request(messages, options, true);
    const id = request.requestId!;
    const timeout = durationMillis(options.timeout ?? this.timeoutMillis);
    const cancel = (): void => {
      writeRecord(this.space, "ModelCancel", { requestId: id, requester: this.requester }, 60_000);
    };
    const stream = new ModelStream(id, request.model, cancel);
    const chunks = new RecordTemplate("ModelChunk", { requestId: id });
    const subscription = this.space.notify(chunks, (event) => {
      if (event.kind === WRITTEN && this.trusted(event.entry.issuer, request.model)) {
        stream.accept(event.entry.value);
      }
    }, timeout + 60_000);
    let polls = 0;
    const poller: Repeating = this.peer.timers.every(250, () => {
      for (const found of this.space.entries(chunks, 1_000)) {
        if (this.trusted(found.issuer, request.model)) {
          stream.accept(found.value);
        }
      }
      if (polls++ % 3 === 2) {
        this.peer.pullSpace(this.space.name);
      }
    });
    const deadline = this.peer.timers.setTimeout(() => {
      if (!stream.done) {
        cancel();
        stream.fail(new ModelError(`model stream ${id} did not finish within ${timeout} ms`));
      }
    }, timeout);
    stream.onEnd(() => {
      subscription.close();
      poller.stop();
      this.peer.timers.clearTimeout(deadline);
      // the whole response follows the last chunk; retire it as a call does
      this.track(this.retireWhenWritten(new RecordTemplate("ModelResponse", { requestId: id })));
    });
    writeRecord(this.space, "ModelRequest", request, timeout + 30_000);
    return stream;
  }

  /** Waits for the retirements still running. */
  async close(): Promise<void> {
    while (this.pending.size > 0) {
      await Promise.allSettled([...this.pending]);
    }
  }

  // ------------------------------------------------------------------------ internals

  private request(messages: Message | Message[], options: ChatOptions, stream: boolean): ModelRequest {
    const model = options.model ?? this.model;
    const list = Array.isArray(messages) ? messages : [messages];
    const tools = (options.tools ?? []).map((tool) => decodeRecord("WireToolDefinition", {
      name: tool.name, description: tool.description ?? "",
      inputSchema: typeof tool.inputSchema === "string" ? tool.inputSchema
        : tool.inputSchema == null ? "{\"type\":\"object\"}" : JSON.stringify(tool.inputSchema),
    }));
    return decodeRecord("ModelRequest", {
      requestId: randomUuid(), model, messages: list.map(toWire),
      options: { ...(options.options ?? {}), model }, tools, stream, requester: this.requester,
    });
  }

  private trusted(issuer: string | null | undefined, model: string): boolean {
    return issuer != null && issuer !== "" && this.trust(issuer, model);
  }

  /** The notified answer, backed by a read-through poll every 200 ms (and a pull every 600 ms). */
  private async await(answered: Promise<ModelResponse>, template: RecordTemplate<"ModelResponse">,
                      deadline: number): Promise<ModelResponse | null> {
    let got: ModelResponse | null = null;
    void answered.then((response) => { got = response; });
    let polls = 0;
    while (got === null && this.peer.monotonic() < deadline) {
      for (const found of this.space.entries(template, 16)) {
        if (this.trusted(found.issuer, found.value.model ?? "")) {
          return found.value;
        }
      }
      if (polls++ % 3 === 2) {
        this.peer.pullSpace(this.space.name);
      }
      await Promise.race([answered, this.sleep(Math.min(200, Math.max(0, deadline - this.peer.monotonic())))]);
    }
    return got;
  }

  private async retire(template: RecordTemplate<"ModelResponse">): Promise<void> {
    try {
      await retireAll(this.space, template, this.settleMillis);
    } catch {
      // best effort: the response's own lease collects it otherwise
    }
  }

  private async retireWhenWritten(template: RecordTemplate<"ModelResponse">): Promise<void> {
    const deadline = this.peer.monotonic() + 5_000;
    while (this.space.entries(template, 1).length === 0 && this.peer.monotonic() < deadline) {
      await this.sleep(200);
    }
    await this.retire(template);
  }

  private track(work: Promise<unknown>): void {
    this.pending.add(work);
    void work.finally(() => this.pending.delete(work));
  }

  private sleep(millis: number): Promise<void> {
    return new Promise((resolve) => { this.peer.timers.setTimeout(resolve, millis); });
  }
}

/** The text of the last user message, empty when there is none. */
export function lastUserText(messages: WireMessage[]): string {
  for (let i = messages.length - 1; i >= 0; i--) {
    if (messages[i]!.role === "user") {
      return messages[i]!.text ?? "";
    }
  }
  return "";
}
