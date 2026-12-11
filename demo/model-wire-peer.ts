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
 * The TypeScript `model-wire-peer` (srad/model-wire-clients.md §4, MW-08): the peer the cross-language test
 * `ModelWireAcrossLanguagesTest` drives against Java. It joins the group (spaces `model-requests` and
 * `conversations`, settle 100 ms), serves the model `typescript-thinker`, and answers one JSON line on stdout for
 * each JSON command line on stdin.
 *
 *   node build/demo/model-wire-peer.js <seed host:port> <founding>
 *   node build/demo/model-wire-peer.js <seed host> <port> <founding>
 *
 * On joining: {"ready":true,"peer":"<peer id>","lang":"typescript"}. Commands: {"cmd":"chat","model":M,"text":T},
 * {"cmd":"stream","model":M,"text":T}, {"cmd":"turn","session":S,"model":M,"text":T}, {"cmd":"read","session":S},
 * {"cmd":"quit"}. A failure answers {"error":"<message>"}.
 */

import * as readline from "node:readline";

import { Identity, groupIdFromFounding } from "../src/identity.js";
import "../src/node/index.js";                       // registers the tcp dialer on Node
import { Peer } from "../src/peer.js";
import { Models, lastUserText } from "../src/models/client.js";
import type { Reply } from "../src/models/client.js";
import { ModelServer } from "../src/models/server.js";
import type { ModelCall } from "../src/models/server.js";
import { MODEL_SPACE } from "../src/models/client.js";
import { REASONING } from "../src/models/records.js";
import type { WirePart } from "../src/models/records.js";
import { SESSION_SPACE, Sessions } from "../src/models/sessions.js";

const LANG = "typescript";
const MODEL = `${LANG}-thinker`;
const SETTLE = 100;
const REASONING_PART = { kind: REASONING, text: `${LANG} weighed it`,
  payload: { provider: LANG, kind: "signature", data: `sig-${LANG}` } };

const say = (fields: object): void => console.log(JSON.stringify(fields));
const sleep = (millis: number) => new Promise((resolve) => setTimeout(resolve, millis));

/** `typescript-thinker`: the contract's answer, whole or in two chunks. */
function thinker(call: ModelCall) {
  const rest = lastUserText(call.messages);
  if (!call.stream) {
    return { text: `${LANG} answers: ${rest}`, reasoning: [REASONING_PART], usage: [3, 5, 8] as const,
      finishReason: "STOP" };
  }
  return (async function* () {
    yield `${LANG} answers: `;
    await sleep(250); // past the server's 100 ms chunk interval, so the first delta is a chunk of its own
    yield { text: rest, parts: [REASONING_PART], usage: [3, 5, 8] as const, finishReason: "STOP" };
  })();
}

const reasoning = (parts: WirePart[]) => parts.filter((p) => p.kind === REASONING).map((p) => ({
  text: p.text, provider: p.payload?.provider ?? null, kind: p.payload?.kind ?? null, data: p.payload?.data ?? null }));

const usage = (reply: Reply) => [reply.usage?.promptTokens ?? null, reply.usage?.completionTokens ?? null,
  reply.usage?.totalTokens ?? null];

/** The seed and founding of either argument shape. */
function parse(args: string[]): { host: string; port: number; founding: string } {
  if (args.length >= 3) {
    return { host: args[0]!, port: Number(args[1]), founding: args[2]! };
  }
  const [seed, founding] = args;
  const at = seed?.lastIndexOf(":") ?? -1;
  if (seed === undefined || founding === undefined || at < 0) {
    throw new Error("usage: model-wire-peer <seed host:port> <founding>");
  }
  return { host: seed.slice(0, at), port: Number(seed.slice(at + 1)), founding };
}

/** Pulls both spaces and waits a little for what the pull brings, before a read of another peer's writes. */
async function catchUp(peer: Peer): Promise<void> {
  peer.pullSpace(SESSION_SPACE);
  peer.pullSpace(MODEL_SPACE);
  const until = Date.now() + 500;
  while (Date.now() < until) {
    await peer.awaitFold(until - Date.now());
  }
}

async function main(): Promise<number> {
  const { host, port, founding } = parse(process.argv.slice(2));
  const identity = Identity.generate();
  const peer = new Peer(identity, groupIdFromFounding(founding));
  peer.joinSpace(MODEL_SPACE);
  peer.joinSpace(SESSION_SPACE);
  const deadline = Date.now() + 60_000;
  for (;;) { // the seed may still be starting
    try {
      await peer.connect(host, port, "tcp");
      break;
    } catch (e) {
      if (Date.now() > deadline) {
        throw e;
      }
      await sleep(1000);
    }
  }
  const server = new ModelServer(peer, { models: { [MODEL]: thinker }, settleMillis: SETTLE,
    log: (message, error) => console.error(`model-server: ${message}`, error ?? "") }).start();
  const models = new Models(peer, { settleMillis: SETTLE, agentName: LANG });
  const sessions = new Sessions(peer, { models, agentName: LANG, writer: LANG, settleMillis: SETTLE });
  await catchUp(peer);
  say({ ready: true, peer: identity.peerId, lang: LANG });

  let running = true;
  const pulling = (async () => { // anti-entropy backs the rumors for entries written before this peer joined
    while (running) {
      peer.pullSpace(MODEL_SPACE);
      peer.pullSpace(SESSION_SPACE);
      await sleep(1000);
    }
  })();
  const lines = readline.createInterface({ input: process.stdin });
  try {
    for await (const line of lines) {
      if (line.trim() === "") {
        continue;
      }
      let command: { cmd?: string; model?: string; text?: string; session?: string };
      try {
        command = JSON.parse(line) as typeof command;
      } catch {
        say({ error: `not a JSON command: ${line}` });
        continue;
      }
      if (command.cmd === "quit") {
        break;
      }
      try {
        switch (command.cmd) {
          case "chat": {
            const reply = await models.chat([command.text ?? ""], { model: command.model ?? MODEL });
            say({ chat: { text: reply.text ?? "", reasoning: reasoning(reply.parts), usage: usage(reply),
              servedBy: reply.servedBy } });
            break;
          }
          case "stream": {
            const stream = models.stream([command.text ?? ""], { model: command.model ?? MODEL });
            for await (const delta of stream) {
              void delta; // drained; the counts come from stream.deltas
            }
            const reply = await stream.reply;
            say({ stream: { text: reply.text ?? "", deltas: stream.deltas.filter((d) => d.kind !== "restart").length,
              reasoning: reasoning(reply.parts) } });
            break;
          }
          case "turn": {
            await catchUp(peer);
            const turn = await sessions.turn(String(command.session), command.model ?? MODEL, [command.text ?? ""]);
            say({ turn: { text: turn.reply.text ?? "", seqs: turn.seqs } });
            break;
          }
          case "read": {
            await catchUp(peer);
            const messages = sessions.messages(String(command.session)).map((m) => ({ role: m.role, text: m.text ?? "",
              reasoning: reasoning(m.parts).map((r) => ({ provider: r.provider, data: r.data })) }));
            say({ read: { messages } });
            break;
          }
          default:
            say({ error: `unknown command: ${String(command.cmd)}` });
        }
      } catch (e) {
        say({ error: e instanceof Error ? e.message : String(e) });
      }
    }
  } finally {
    running = false;
    await pulling;
    await server.stop();
    await models.close();
    peer.close();
  }
  return 0;
}

main().then((code) => process.exit(code), (e) => {
  console.error(e);
  process.exit(1);
});
