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
 * The TypeScript peer of the Spring AI Agent polyglot desk (agentspaces-springai
 * examples/springai-agent-polyglot): it serves the `ferry` branch the desk's graph asks through a
 * fleet agent, and for each `call <trip> <text...>` line on stdin it calls the desk like any card
 * action, with no Spring AI Agent knowledge.
 *
 *   node build/demo/desk-peer.js <host> <port> <founding>
 *
 * One JSON line per event: {"ready":true}, {"served":"<trip>"} per ferry option, and
 * {"rebooking":{...}} (or {"error":...}) per call. `quit` ends it.
 */

import * as readline from "node:readline";

import { Binder, agent, spaceTake } from "../src/agents.js";
import { actions, invoke } from "../src/capabilities/index.js";
import { Identity, groupIdFromFounding } from "../src/identity.js";
import "../src/node/index.js";                       // registers the tcp dialer on Node
import { Peer } from "../src/peer.js";
import { entry } from "../src/space.js";

const DESK = "ai.badmonkey.agentspaces.examples.springai.desk.DeskFleet$";

@entry(DESK + "TravelerMessage#v1")
class TravelerMessage {
  constructor(public traveler = "", public text = "") {}
}

@entry(DESK + "Disruption#v1")
class Disruption {
  constructor(public trip = "", public cause = "") {}
}

@entry(DESK + "Option#v1")
class DeskOption {
  constructor(public trip = "", public carrier = "", public price = 0) {}
}

@entry(DESK + "Rebooking#v1")
class Rebooking {
  constructor(public trip = "", public carrier = "", public price = 0, public status = "") {}
}

const say = (fields: object): void => console.log(JSON.stringify(fields));
const sleep = (millis: number) => new Promise((resolve) => setTimeout(resolve, millis));

@agent("ferry", { description: "Rebooks on a ferry", goals: ["rebook"] })
class Ferry {
  // Its own space: a plain take claims every entry of its type in its space, so each branch has one.
  @spaceTake(Disruption, "ferry", { lease: "90s", pollTimeout: "300ms", produces: DeskOption,
    description: "Finds a ferry option" })
  ferry(disruption: Disruption): DeskOption {
    say({ served: disruption.trip });
    return new DeskOption(disruption.trip, "ferry (TypeScript) F3", 140);
  }
}

async function callDesk(peer: Peer, traveler: string, text: string): Promise<void> {
  const deadline = Date.now() + 60_000;
  let desk = undefined;
  while (desk === undefined && Date.now() < deadline) {
    peer.pullAds();
    desk = actions(peer).find((a) => a.name === "disruption-desk");
    if (desk === undefined) {
      await sleep(500);
    }
  }
  if (desk === undefined) {
    say({ error: "no card offers disruption-desk" });
    return;
  }
  const result = await invoke<Rebooking>(peer, desk, new TravelerMessage(traveler, text),
    { resultType: Rebooking, timeoutMillis: 120_000 });
  if (result === null) {
    say({ error: "no rebooking within the timeout" });
  } else {
    say({ rebooking: { trip: result.trip, carrier: result.carrier, price: result.price, status: result.status } });
  }
}

async function main(): Promise<number> {
  const [host, portText, founding] = process.argv.slice(2);
  const identity = Identity.generate();
  // The agent's certificate before the card: a card's issued time is rounded down to the second and must not
  // predate the certificate it carries, so the certificate is made a second ahead, as the council demo does.
  const ferryAgent = identity.renewingSubordinate("ferry", "PT24H");
  const peer = new Peer(identity, groupIdFromFounding(founding ?? ""));
  const deadline = Date.now() + 60_000;
  for (;;) { // the seed may still be starting
    try {
      await peer.connect(host ?? "127.0.0.1", Number(portText), "tcp");
      break;
    } catch (e) {
      if (Date.now() > deadline) {
        throw e;
      }
      await sleep(1000);
    }
  }
  await sleep(1000);
  peer.pullAds();
  const bound = new Binder(peer, { agent: ferryAgent }).bind(new Ferry());
  say({ ready: true, agent: identity.peerId + "/ferry" });
  let running = true;
  const pulling = (async () => {
    while (running) {
      peer.pullSpace("ferry");
      await sleep(300);
    }
  })();
  const lines = readline.createInterface({ input: process.stdin });
  try {
    for await (const line of lines) {
      const words = line.trim().split(/\s+/);
      if (words[0] === "quit") {
        break;
      }
      if (words[0] === "call" && words.length >= 3) {
        await callDesk(peer, "ts-" + words[1], words.slice(2).join(" "));
      }
    }
  } finally {
    running = false;
    await pulling;
    await bound.close();
    peer.close();
  }
  return 0;
}

main().then((code) => process.exit(code), (e) => {
  console.error(e);
  process.exit(1);
});
