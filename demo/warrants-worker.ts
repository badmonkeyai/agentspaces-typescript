/*
 * Copyright 2026 Bad Monkey, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/**
 * The warrants worker of the cross-language warranted-group test (WarrantsCrossLanguageTest in the AgentSpaces
 * repository's agentspaces-spoilers; srad/authorization.md AZ-G-07, AZ-J-08): a TypeScript member of a Java-founded
 * warranted group. It joins through one seed and stays until told to exit or its deadline passes.
 *
 *     node build/demo/warrants-worker.js <host> <port> <group> <founder> <seed-hex> <mode> <hint|-> [max-seconds]
 *
 * Modes:
 * - `honest`: `enableWarrants` with the grant hint (`-` for none); it judges its own writes and, as a replica, every
 *   entry it receives.
 * - `spoiler`: advertises `wire.authz=1` but judges nothing of its own, as a patched peer would: it writes whatever
 *   it is told.
 * - `nohint`: joins without `enableWarrants`, so it does not advertise `wire.authz=1`.
 *
 * One command per line on standard input:
 * - `write <space> <type> <text>`: writes `{text}`; answers `wrote` with the id, or `refused` with the local refusal
 *   (nothing was sent);
 * - `expect <space> <allowed-id> <space> <forbidden-id>`: waits until this replica holds the allowed entry and has
 *   refused at least one entry in the forbidden one's space, then answers `expect` with what it holds and its refusal
 *   counts;
 * - `writebig <space> <type> <bytes> <prefix>`: writes `{text: prefix + "y" * bytes}`, a payload large enough to
 *   travel as a block; answers `wrote` with the id and the `payloadRef`;
 * - `held <space> [<id>,<id>...]`: waits until this replica holds every id named (none: at once), then answers `held`
 *   with the ids of the space it holds, whether or not any agent may read them, and a fingerprint of each state (read
 *   secrecy, SPEC §7.5a, D29);
 * - `read <space> <agent> <type>`: reads every entry of the type as the named agent of this peer and answers `read`
 *   with the count, or the refusal (D29h), and the space's `read` refusal counts;
 * - `attempt <space> <cid|-> <id>,<id>...|-`: tries to draw the space from the seed as a member without read would: a
 *   text pull, a hashed opening, a fetch by ids and a `BLOCK_WANT`; answers `attempted` with the kinds sent;
 * - `withheld [<kind>,<kind>...]`: waits until this peer has withheld at least one request of each kind named (none:
 *   at once), then answers `withheld` with its counts by kind and by stream;
 * - `exit`, or the end of standard input.
 *
 * One JSON line per event on standard output: ready, book, wrote, refused, expect, held, read, attempted, withheld,
 * error, done.
 */

import { createHash } from "node:crypto";
import { createInterface } from "node:readline";

import { fromHex } from "../src/bytes.js";
import { Identity, spaceIdLocal } from "../src/identity.js";
import "../src/node/index.js"; // registers the tcp dialer on Node (the portable core dials ws/http only)
import { Peer, SpaceAdmissionError } from "../src/peer.js";
import { Space, Template } from "../src/space.js";
import * as w from "../src/warrants.js";
import * as wire from "../src/wire.js";

const SPACES = [w.SPACE, "ledger", "results", "chat"];
const AGENT = "typescript";

function emit(event: string, fields: Record<string, unknown> = {}): void {
  console.log(JSON.stringify({ event, lang: "typescript", ...fields }));
}

/** The entries of a space this replica holds, raw (whatever any agent may read), each with a fingerprint of its state. */
function heldIds(peer: Peer, space: string): Record<string, string> {
  const sid = spaceIdLocal(`${peer.group}/${space}`);
  const out: Record<string, string> = {};
  for (const [id, dto] of peer.states) {
    const record = dto["record"] as Record<string, unknown> | undefined;
    if (record?.["spaceId"] === sid) {
      const text = JSON.stringify(dto, (_key, value: unknown) => value instanceof Uint8Array
        ? Buffer.from(value).toString("hex") : typeof value === "bigint" ? value.toString() : value);
      out[id] = createHash("sha256").update(text).digest("hex");
    }
  }
  return out;
}

/** Asks the seed for a stream as a member without read would (D29): each kind on its own body. */
function attempt(peer: Peer, space: string, cid: string, ids: string[]): string[] {
  const seed = peer.seedPeer;
  if (seed === null) {
    throw new Error("the seed is not known yet");
  }
  const stream = `space:${space}`;
  peer.sendAddressed("DIGEST", wire.digestBody({ [stream]: new Uint8Array() }), seed);
  const guess = new Uint8Array(createHash("sha256").update("guess").digest());
  peer.sendAddressed("DIGEST", wire.digestRecord({ hashes: { [stream]: guess } }), seed);
  const kinds = ["pull", "digest"];
  if (ids.length > 0) {
    peer.sendAddressed("DIGEST", wire.digestRecord({ ids: { [stream]: ids }, budget: 65_536 }), seed);
    kinds.push("fetch");
  }
  if (cid !== "-") {
    peer.wantBlock(cid);
    kinds.push("payload");
  }
  return kinds;
}

async function main(): Promise<number> {
  const [host, port, group, founder, seed, mode, hint] = process.argv.slice(2, 9) as string[];
  const maxSeconds = Number(process.argv[9] ?? 120);
  const identity = Identity.fromSeed(fromHex(seed as string));
  const agent = identity.agent(AGENT);
  const peer = new Peer(identity, group as string, Date.now, founder as string);
  let binding: w.Warrants | null = null;
  if (mode === "honest") {
    binding = peer.enableWarrants({ founder: founder as string, grants: hint === "-" ? [] : [hint as string] });
  } else if (mode === "spoiler") {
    // the patched peer: it advertises wire.authz=1, and judges nothing of its own
    peer.resourceHints[w.AUTHZ_HINT] = w.AUTHZ_HINT_VALUE;
  }
  await peer.connect(host as string, Number(port));
  emit("ready", { peer: identity.peerId, agent, mode });

  const lines: (string | null)[] = [];
  let wake: (() => void) | null = null;
  const input = createInterface({ input: process.stdin });
  input.on("line", (line) => {
    lines.push(line.trim());
    wake?.();
  });
  input.on("close", () => {
    lines.push(null); // end of input: exit
    wake?.();
  });
  const next = (millis: number): Promise<string | null | undefined> => new Promise((resolve) => {
    if (lines.length > 0) {
      resolve(lines.shift());
      return;
    }
    const timer = setTimeout(() => {
      wake = null;
      resolve(undefined);
    }, millis);
    wake = () => {
      clearTimeout(timer);
      wake = null;
      resolve(lines.shift());
    };
  });

  const deadline = Date.now() + maxSeconds * 1000;
  let bookTold = false;
  let waiting: { space: string; allowed: string; other: string; forbidden: string; until: number } | null = null;
  let holding: { space: string; ids: string[]; until: number } | null = null;
  let counting: { kinds: string[]; until: number } | null = null;
  const refusalsIn = (space: string): Record<string, number> => {
    const out: Record<string, number> = {};
    for (const [key, n] of binding?.index.refusals.counts ?? []) {
      const [s, verb, reason] = key.split(" ");
      if (s === space) {
        out[`${s}|${verb}|${reason}`] = n;
      }
    }
    return out;
  };
  try {
    while (Date.now() < deadline) {
      for (const space of SPACES) {
        try {
          peer.pullSpace(space);
        } catch (error) {
          // SPEC §7.5a (AZ-E-04): a closed space this peer neither reads nor writes is not attached once the book
          // counts; that is the warrants working, not an error
          if (!(error instanceof SpaceAdmissionError)) {
            throw error;
          }
        }
      }
      const book = binding?.book() ?? null;
      if (binding !== null && !bookTold && book !== null) {
        bookTold = true;
        emit("book", { version: Number(book.version), roles: [...binding.roles(agent)].sort() });
      }
      if (waiting !== null) {
        const refused = refusalsIn(waiting.other);
        const allowedHeld = peer.states.has(waiting.allowed);
        if ((allowedHeld && Object.keys(refused).length > 0) || Date.now() > waiting.until) {
          emit("expect", { allowed: waiting.allowed, allowedHeld, forbidden: waiting.forbidden,
            forbiddenHeld: peer.states.has(waiting.forbidden), refusals: refused });
          waiting = null;
        }
      }
      if (holding !== null) {
        const held = heldIds(peer, holding.space);
        if (holding.ids.every((id) => id in held) || Date.now() > holding.until) {
          emit("held", { space: holding.space, ids: Object.keys(held).sort(), fingerprints: held });
          holding = null;
        }
      }
      if (counting !== null) {
        const withheld = peer.withheld();
        if (counting.kinds.every((kind) => (withheld[kind] ?? 0) > 0) || Date.now() > counting.until) {
          emit("withheld", { withheld, byStream: peer.withheldByStream() });
          counting = null;
        }
      }
      const line = await next(250);
      if (line === undefined) {
        continue; // no command within the tick
      }
      if (line === null || line === "exit") {
        break;
      }
      const words = line.split(" ");
      try {
        if (words[0] === "write" && words.length >= 4) {
          const [space, type, text] = [words[1] as string, words[2] as string, words.slice(3).join(" ")];
          try {
            const id = peer.writeEntry(space, type, { text }, AGENT);
            emit("wrote", { space, type, id });
          } catch (error) {
            if (!(error instanceof SpaceAdmissionError)) {
              throw error;
            }
            emit("refused", { space, type, message: error.message });
          }
        } else if (words[0] === "writebig" && words.length >= 5) {
          const [space, type, size, prefix] = [words[1] as string, words[2] as string, Number(words[3]),
            words.slice(4).join(" ")];
          const id = peer.writeEntry(space, type, { text: prefix + "y".repeat(size) }, AGENT);
          const record = peer.states.get(id)?.["record"] as Record<string, unknown> | undefined;
          emit("wrote", { space, type, id, payloadRef: record?.["payloadRef"] ?? null });
        } else if (words[0] === "held" && words.length >= 2) {
          holding = { space: words[1] as string, ids: (words[2] ?? "").split(",").filter((id) => id !== ""),
            until: Date.now() + 30_000 };
        } else if (words[0] === "read" && words.length === 4) {
          const [space, name, type] = [words[1] as string, words[2] as string, words[3] as string];
          let fields: Record<string, unknown>;
          try {
            fields = { refused: false, count: new Space(peer, space, null, name).readAll(new Template(type), 1000).length };
          } catch (error) {
            if (!(error instanceof SpaceAdmissionError)) {
              throw error;
            }
            fields = { refused: true, count: 0, message: error.message };
          }
          const readRefusals = Object.entries(refusalsIn(space)).filter(([key]) => key.startsWith(`${space}|read|`))
            .reduce((sum, [, n]) => sum + n, 0);
          emit("read", { space, agent: identity.agent(name), readRefusals, ...fields });
        } else if (words[0] === "attempt" && words.length === 4) {
          const [space, cid] = [words[1] as string, words[2] as string];
          const ids = (words[3] as string).split(",").filter((id) => id !== "" && id !== "-");
          emit("attempted", { space, kinds: attempt(peer, space, cid, ids) });
        } else if (words[0] === "withheld") {
          counting = { kinds: (words[1] ?? "").split(",").filter((kind) => kind !== ""), until: Date.now() + 30_000 };
        } else if (words[0] === "expect" && words.length === 5) {
          const [space, allowed, other, forbidden] = words.slice(1) as [string, string, string, string];
          waiting = { space, allowed, other, forbidden, until: Date.now() + 30_000 };
        } else if (line !== "") {
          emit("error", { message: `unknown command: ${line}` });
        }
      } catch (error) {
        emit("error", { message: String(error) }); // report, keep serving
      }
    }
  } finally {
    input.close();
    peer.close();
  }
  emit("done");
  return 0;
}

main().then((code) => process.exit(code), (error) => {
  emit("error", { message: String(error) });
  process.exit(1);
});
