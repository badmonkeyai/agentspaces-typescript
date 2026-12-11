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
 * The fleet model service and session log in TypeScript (srad/model-wire-clients.md MW-03 to MW-07), on scripted
 * models and in-process fleets over the memory transport: chat, stream (with a server that dies mid-stream and a
 * second that restarts it on the next attempt, and a cancel), servers that refuse, and the session log (append,
 * the active view after a compaction, a turn, delete). Timings are printed as measurements, never asserted tightly.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { Identity } from "../src/identity.js";
import { Peer } from "../src/peer.js";
import { MemoryNetwork } from "../src/transport/mem.js";
import { ModelError, ModelStreamCancelled, Models, StreamAssembler, lastUserText }
  from "../src/models/client.js";
import type { ModelCall } from "../src/models/server.js";
import { ModelServer } from "../src/models/server.js";
import { RecordTemplate, decodeRecord, entryOf, takeRecord, writeRecord } from "../src/models/records.js";
import type { ModelChunk, WireMessage } from "../src/models/records.js";
import { Sessions, activeView } from "../src/models/sessions.js";
import "../src/node/index.js";

const SETTLE = 100;
let groups = 0;

/** A hub on the memory transport and `n` peers dialed to it, each with the model and session spaces open. */
async function fleet(n: number): Promise<{ peers: Peer[]; close: () => void }> {
  const group = `zTsModelWire${groups++}`;
  const net = new MemoryNetwork();
  const hub = new Peer(Identity.generate(), group);
  hub.joinSpace("model-requests");
  hub.joinSpace("conversations");
  const address = `hub${groups}:9`;
  hub.endpoints.push({ transport: "mem", address, priority: 0 });
  const stopListening = await net.listen(address, (channel) => hub.acceptChannel(channel));
  const peers: Peer[] = [];
  for (let i = 0; i < n; i++) {
    const peer = new Peer(Identity.generate(), group);
    peer.registerDialer(net.dialer());
    await peer.connectAny([{ host: `hub${groups}`, port: 9, scheme: "mem" }]);
    peers.push(peer);
  }
  return { peers, close: () => { stopListening(); [hub, ...peers].forEach((p) => p.close()); } };
}

async function until(condition: () => boolean, timeoutMillis = 20_000): Promise<boolean> {
  const deadline = Date.now() + timeoutMillis;
  while (!condition()) {
    if (Date.now() > deadline) {
      return false;
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  return true;
}

const abortion = (signal: AbortSignal): Promise<void> =>
  new Promise((resolve) => signal.aborted ? resolve() : signal.addEventListener("abort", () => resolve()));

const SIGNATURE = { provider: "scripted", kind: "signature", data: "sig-1" };

/** A scripted thinker: echoes the last user line, with one signed reasoning part. */
function thinker(seen: WireMessage[][] = []) {
  return ({ messages }: ModelCall) => {
    seen.push(messages);
    return { text: `heard: ${lastUserText(messages)}`, reasoning: [{ text: "weighed it", payload: SIGNATURE }],
      usage: [3, 5, 8] as const };
  };
}

test("chat: a scripted server answers, the reply keeps its signed reasoning, and goes back unchanged", async () => {
  const { peers: [serving, calling], close } = await fleet(2);
  const seen: WireMessage[][] = [];
  const server = new ModelServer(serving!, { models: { thinker: thinker(seen) }, settleMillis: SETTLE, log: null })
    .start();
  const models = new Models(calling!, { model: "thinker", timeout: "20s", settleMillis: SETTLE });
  try {
    const started = Date.now();
    const reply = await models.chat(["Which way to Basel?"]);
    console.log(`# measured: one chat round-trip in ${Date.now() - started} ms (settle ${SETTLE} ms)`);
    assert.equal(reply.text, "heard: Which way to Basel?");
    assert.equal(reply.servedBy, serving!.identity.peerId);
    assert.equal(reply.attempt, 1);
    assert.equal(reply.finishReason, "STOP");
    assert.deepEqual(reply.usage, { promptTokens: 3, completionTokens: 5, totalTokens: 8 });
    assert.equal(reply.reasoning.length, 1);
    assert.deepEqual(reply.reasoning[0]!.payload, SIGNATURE);
    assert.equal(reply.thinking, "weighed it");

    const second = await models.chat(["Which way to Basel?", reply, "And after that?"]);
    assert.equal(second.text, "heard: And after that?");
    const sent = seen[1]!;
    assert.deepEqual(sent.map((m) => m.role), ["user", "assistant", "user"]);
    assert.deepEqual(sent[1]!.parts, reply.parts, "the reply went back with its parts and payload unchanged");
    assert.equal(server.served, 2);
    // the request was completed with the answer, and the caller retired the response
    assert.ok(await until(() => models.space.readAll(new RecordTemplate("ModelRequest"), 10).length === 0),
      "the requests were completed");
    assert.ok(await until(() => models.space.readAll(new RecordTemplate("ModelResponse"), 10).length === 0),
      "no response left behind");
  } finally {
    await models.close();
    await server.stop();
    close();
  }
});

test("stream: deltas in order, reasoning deltas and a signed part, usage on the last chunk", async () => {
  const { peers: [serving, calling], close } = await fleet(2);
  const server = new ModelServer(serving!, {
    models: {
      storyteller: async function* () {
        yield { reasoning: "planning " };
        yield "Once ";
        await new Promise((resolve) => setTimeout(resolve, 150)); // past the chunk interval: a second chunk
        yield { text: "upon a time", parts: [{ kind: "reasoning", text: "", payload: SIGNATURE }],
          usage: [2, 4, 6], finishReason: "STOP" };
      },
    }, settleMillis: SETTLE, log: null }).start();
  const models = new Models(calling!, { timeout: "20s", settleMillis: SETTLE });
  try {
    const stream = models.stream(["Tell me a story"], { model: "storyteller" });
    const deltas = [];
    for await (const delta of stream) {
      deltas.push(delta);
    }
    assert.deepEqual(deltas, [{ kind: "reasoning", text: "planning " }, { kind: "text", text: "Once " },
      { kind: "text", text: "upon a time" }]);
    const reply = await stream.reply;
    assert.equal(reply.text, "Once upon a time");
    assert.deepEqual(reply.usage, { promptTokens: 2, completionTokens: 4, totalTokens: 6 });
    assert.equal(reply.reasoning.length, 1);
    assert.equal(reply.reasoning[0]!.text, "planning ", "the whole part carries the deltas' text");
    assert.deepEqual(reply.reasoning[0]!.payload, SIGNATURE);
    const chunks = models.space.readAll(new RecordTemplate("ModelChunk", { requestId: stream.requestId }), 100);
    console.log(`# measured: ${chunks.length} chunks for 3 deltas`);
    assert.ok(chunks.length >= 2, "the pause split the stream");
    assert.equal(chunks.filter((c) => c.last).length, 1);
    // the server still completes the take with the whole response
    assert.ok(await until(() => server.served === 1));
  } finally {
    await models.close();
    await server.stop();
    close();
  }
});

test("stream: a server that dies mid-stream is restarted by another on the next attempt", async () => {
  const { peers: [first, second, calling], close } = await fleet(3);
  const dying = new ModelServer(first!, {
    models: { slow: async function* ({ signal }) { yield "first try "; await abortion(signal); } },
    lease: 1_500, chunkInterval: 50, settleMillis: SETTLE, log: null }).start();
  const models = new Models(calling!, { model: "slow", timeout: "30s", settleMillis: SETTLE });
  let rescuer: ModelServer | null = null;
  try {
    const stream = models.stream(["Go"]);
    assert.ok(await until(() => stream.deltas.some((d) => d.kind === "text")), "the first attempt streamed");
    const died = Date.now();
    await dying.stop(); // its take lapses unanswered
    rescuer = new ModelServer(second!, {
      models: { slow: async function* () { yield "second "; yield "answer"; } },
      chunkInterval: 50, settleMillis: SETTLE, log: null }).start();
    const reply = await stream.reply;
    console.log(`# measured: restarted and finished ${Date.now() - died} ms after the first server stopped`);
    assert.equal(reply.text, "second answer");
    assert.equal(reply.attempt, 2);
    assert.equal(reply.servedBy, second!.identity.peerId);
    assert.deepEqual(stream.deltas.map((d) => d.kind === "restart" ? `restart ${d.fromAttempt}->${d.toAttempt}`
      : d.kind === "text" ? d.text : ""), ["first try ", "restart 1->2", "second ", "answer"]);
    assert.equal(dying.served, 0);
  } finally {
    await models.close();
    await rescuer?.stop();
    close();
  }
});

test("stream: a cancel reaches the server, which stops and still completes the take", async () => {
  const { peers: [serving, calling], close } = await fleet(2);
  let aborted = false;
  const server = new ModelServer(serving!, {
    models: {
      endless: async function* ({ signal }) {
        yield "tick ";
        await abortion(signal);
        aborted = true;
      },
    }, chunkInterval: 50, settleMillis: SETTLE, log: null }).start();
  const models = new Models(calling!, { model: "endless", timeout: "20s", settleMillis: SETTLE });
  try {
    const stream = models.stream(["Count"]);
    assert.ok(await until(() => stream.deltas.length > 0));
    stream.cancel();
    await assert.rejects(stream.reply, ModelStreamCancelled);
    const seen = [];
    for await (const delta of stream) {
      seen.push(delta); // the iteration ends quietly after a cancel
    }
    assert.deepEqual(seen, [{ kind: "text", text: "tick " }]);
    assert.ok(await until(() => aborted), "the model saw the cancel");
    assert.ok(await until(() => server.served === 1), "the take completed with the response so far");
    assert.equal(models.space.readAll(new RecordTemplate("ModelCancel", { requestId: stream.requestId })).length, 1);
  } finally {
    await models.close();
    await server.stop();
    close();
  }
});

test("refusals: a model that fails answers an error; an untrusted server's answer is never taken", async () => {
  const { peers: [serving, calling], close } = await fleet(2);
  const server = new ModelServer(serving!, {
    models: { broke: () => { throw new Error("quota exhausted"); }, thinker: thinker() },
    settleMillis: SETTLE, log: null }).start();
  const models = new Models(calling!, { timeout: "20s", settleMillis: SETTLE });
  const wary = new Models(calling!, { timeout: "3s", settleMillis: SETTLE,
    trust: (issuer) => !issuer.startsWith(serving!.identity.peerId) });
  try {
    await assert.rejects(models.chat(["Hi"], { model: "broke" }),
      (e: Error) => e instanceof ModelError && /failed: Error: quota exhausted/.test(e.message)
        && e.message.includes(serving!.identity.peerId));
    await assert.rejects(wary.chat(["Hi"], { model: "thinker" }),
      (e: Error) => e instanceof ModelError && /no trusted model server answered/.test(e.message));
    // a model nobody serves is never taken
    await assert.rejects(models.chat(["Hi"], { model: "nobody", timeout: "1500ms" }), /no trusted model server/);
  } finally {
    await models.close();
    await wary.close();
    await server.stop();
    close();
  }
});

test("sessions: append under the lock, the active view after a compaction, a turn, and delete", async () => {
  const { peers: [serving, writer, reader], close } = await fleet(3);
  const seen: WireMessage[][] = [];
  const server = new ModelServer(serving!, { models: { thinker: thinker(seen) }, settleMillis: SETTLE, log: null })
    .start();
  const log = new Sessions(writer!, { agentName: "desk", settleMillis: SETTLE });
  const other = new Sessions(reader!, { settleMillis: SETTLE,
    models: new Models(reader!, { timeout: "20s", settleMillis: SETTLE }) });
  try {
    assert.deepEqual(await log.append("trip-42", ["Which way to Basel?", { role: "assistant", text: "By train." }]),
      [1, 2]);
    assert.deepEqual(await log.append("trip-42", "And the ferry?"), [3]);
    const events = log.events("trip-42");
    assert.deepEqual(events.map((e) => [e.seq, e.version, e.messageType]),
      [[1, 1, "USER"], [2, 1, "ASSISTANT"], [3, 2, "USER"]]);
    const record = log.space.readAll(new RecordTemplate("SessionRecord", { sessionId: "trip-42" }));
    assert.equal(record.length, 1);
    assert.equal(record[0]!.metadata["agentName"], "\"desk\"");
    const lock = log.space.readAll(new RecordTemplate("SessionLock", { sessionId: "trip-42" }));
    assert.deepEqual(lock.map((l) => [l.seq, l.version]), [[3, 2]], "one lock, at the new head");

    // another peer reads it and takes a turn: the history plus the line to the model, both appended
    assert.ok(await until(() => other.messages("trip-42").length === 3));
    const turn = await other.turn("trip-42", "thinker", ["Which is faster?"]);
    assert.equal(turn.reply.text, "heard: Which is faster?");
    assert.deepEqual(turn.seqs, [4, 5]);
    assert.deepEqual(seen[0]!.map((m) => m.text), ["Which way to Basel?", "By train.", "And the ferry?",
      "Which is faster?"]);
    assert.ok(await until(() => log.messages("trip-42").length === 5));
    const last = log.messages("trip-42")[4]!;
    assert.equal(last.role, "assistant");
    assert.deepEqual(last.parts[0]!.payload, SIGNATURE, "the reply's reasoning is in the log with its payload");

    // a compaction, written under the lock as a Java store writes it, keeps the events it names, then what follows
    const ids = log.events("trip-42").map((e) => e.eventId!);
    const held = await takeRecord(log.space, new RecordTemplate("SessionLock", { sessionId: "trip-42" }), 30_000,
      10_000, SETTLE);
    assert.deepEqual([held!.value.seq, held!.value.version], [5, 3]);
    writeRecord(log.space, "SessionEventRecord", { eventId: "boundary-1", sessionId: "trip-42", seq: 6, version: 4,
      timestamp: "2026-12-06T10:00:00Z", type: "COMPACTION",
      payload: { pinnedEventIds: JSON.stringify([ids[0]]), summaryEventIds: "[]",
        preservedEventIds: JSON.stringify([ids[4], "gone"]), strategy: "\"test\"" } }, "10m");
    held!.complete(entryOf("SessionLock", { sessionId: "trip-42", seq: 6, version: 4 }), "10m");
    assert.deepEqual(log.messages("trip-42").map((m) => m.text), ["Which way to Basel?", "heard: Which is faster?"]);
    assert.deepEqual(await log.append("trip-42", "Thanks"), [7]);
    assert.deepEqual(log.messages("trip-42").map((m) => m.text),
      ["Which way to Basel?", "heard: Which is faster?", "Thanks"]);

    await other.delete("trip-42");
    assert.ok(await until(() => !log.exists("trip-42") && log.events("trip-42").length === 0
      && log.space.readAll(new RecordTemplate("SessionLock", { sessionId: "trip-42" })).length === 0));
  } finally {
    await other.models.close();
    await server.stop();
    close();
  }
});

test("the active view and the stream assembler, alone", () => {
  const event = (seq: number, type = "MESSAGE", payload: { [key: string]: string } = {}) =>
    decodeRecord("SessionEventRecord", { eventId: `e${seq}`, sessionId: "s", seq, type, payload,
      message: type === "MESSAGE" ? { role: "user", text: `m${seq}` } : null });
  const log = [event(1), event(2), event(3, "COMPACTION", { pinnedEventIds: "[\"e2\"]", summaryEventIds: "nonsense" }),
    event(4), event(5, "COMPACTION", { preservedEventIds: "[\"e4\",\"e1\",\"e4\"]" }), event(6, "NOTE"), event(7)];
  assert.deepEqual(activeView(log).map((e) => e.seq), [4, 1, 7], "after the newest boundary, its kept events first");
  assert.deepEqual(activeView(log.slice(0, 2)).map((e) => e.seq), [1, 2]);

  const seen: string[] = [];
  const chunk = (attempt: number, seq: number, text: string, last = false): ModelChunk =>
    decodeRecord("ModelChunk", { requestId: "r", attempt, seq, last, deltas: [{ output: { role: "assistant", text } }] });
  const assembler = new StreamAssembler("r", {
    chunk: (c) => seen.push(c.deltas[0]!.output!.text!), restart: (a, b) => seen.push(`restart ${a}->${b}`),
    complete: () => seen.push("done"), error: (e) => seen.push(e.message),
  });
  assembler.accept(chunk(1, 1, "b"));             // ahead of its turn: held
  assembler.accept(chunk(1, 0, "a"));
  assembler.accept(chunk(1, 0, "a"));             // a repeat: ignored
  assembler.accept(chunk(2, 1, "y"));             // a new attempt starts over
  assembler.accept(chunk(1, 2, "late", true));    // the old attempt: ignored
  assembler.accept(chunk(2, 0, "x"));
  assembler.accept(chunk(2, 2, "z", true));
  assert.deepEqual(seen, ["a", "b", "restart 1->2", "x", "y", "z", "done"]);
  assert.equal(assembler.attempt, 2);
});
