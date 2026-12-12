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
 * Remote actions (RemoteActions, RemoteAction) from TypeScript: the actions
 * the fleet's AgentCards declare, each a take binding (a task space and the
 * schema it consumes and produces), invoked by writing the input into the
 * task space and awaiting the correlated result.
 *
 * Two kinds are invoked here (SPEC §10.6): a `take`, written untagged, and an
 * `embabel-action` that names its space, an addressed take written with the tag
 * `aspace.action=<agent>.<action>` so only the addressed action claims it. Every
 * input also carries `aspace.reply=<uuid>`; a result that carries a reply tag
 * answers this call only when the tag is this call's, and a result without one
 * (a worker that copies no tags) is matched by shared fields, as before. It
 * carries `aspace.caller-peer=<this peer's id>` too: a served Spring AI Agent
 * takes cancels and answers for the run only from that peer or its own replicas.
 */

import { randomUuid } from "../bytes.js";
import type { AgentIdentity } from "../identity.js";
import type { Peer } from "../peer.js";
import { EntryType, Space, Template, entry, toPayload } from "../space.js";
import type { Dict } from "../wire.js";

/** The kinds an input entry invokes here (SPEC §10.6). */
export const TAKE = "take";
export const EMBABEL_ACTION = "embabel-action";
/** The reserved tag that addresses an implied take, and the tag that addresses a result to one call. */
export const ACTION_TAG = "aspace.action";
export const REPLY_TAG = "aspace.reply";
/** The tag naming the calling peer: only it (or the serving's replicas) may cancel or answer the run it starts. */
export const CALLER_PEER_TAG = "aspace.caller-peer";

/** One invocable action; `tags` are the tags every input carries, the address of an implied take, else none. */
export type RemoteAction = { card: Dict; agent: string; name: string; description: string;
  consumes: string; produces: string; space: string; tags?: Dict };

/**
 * The tag an addressed take claims (SPEC §10.6): `aspace.action=<agent>.<action>`, the agent's local name and the
 * action's name without an overload suffix, as the Java and Rust registries write it.
 */
export function addressTags(agent: string, actionName: string): Dict {
  return { [ACTION_TAG]: `${agent.slice(agent.lastIndexOf("/") + 1)}.${actionName.split("(")[0]}` };
}

/**
 * Every invocable action the cached cards declare: a declared `take`, or an
 * `embabel-action` that names its space, with one consumed and one produced
 * schema and a space; or, for a card without declared actions, each
 * (consumes, produces, binding) pair.
 */
export function actions(peer: Peer): RemoteAction[] {
  const found: RemoteAction[] = [];
  for (const card of peer.cards()) {
    const agent = String(card["agent"]);
    const declared = (card["actions"] as Dict[] | undefined) ?? [];
    if (declared.length > 0) {
      for (const a of declared) {
        const consumes = (a["consumes"] as string[]) ?? [];
        const produces = (a["produces"] as string[]) ?? [];
        const kind = a["kind"];
        if ((kind === TAKE || kind === EMBABEL_ACTION) && a["space"] && consumes.length === 1 && produces.length === 1) {
          const name = String(a["name"]);
          found.push({ card, agent, name, description: String(a["description"] || card["description"] || ""),
            consumes: consumes[0]!, produces: produces[0]!, space: String(a["space"]),
            tags: kind === EMBABEL_ACTION ? addressTags(agent, name) : {} });
        }
      }
      continue;
    }
    const bindings = (card["spaceBindings"] as Dict | undefined) ?? {};
    for (const consumed of (card["consumes"] as string[] | undefined) ?? []) {
      const space = bindings[consumed];
      for (const produced of (card["produces"] as string[] | undefined) ?? []) {
        if (space) {
          found.push({ card, agent, name: `${agent.slice(agent.lastIndexOf("/") + 1)}_${consumed}`,
            description: String(card["description"] ?? ""), consumes: consumed, produces: produced, space: String(space) });
        }
      }
    }
  }
  return found;
}

/** Correlation.sharedFields: every field both carry is equal. */
export function sharedFields(input: Dict, candidate: Dict): boolean {
  return Object.entries(input).every(([k, v]) => !(k in candidate) || candidate[k] === v);
}

/**
 * A worker's answer to a call whose result its rule gate refused where it would be written (SPEC §10.6, refused calls):
 * the take is finished, so the call is not retried. `kind` is the gate's decision kind.
 */
@entry("ai.badmonkey.agentspaces.agent.remote.Refused#v1")
export class Refused {
  constructor(public v = 1, public unit = "", public key = "", public kind = "", public reason = "") {}
}

/** The call was answered with {@link Refused}: the worker's rule gate refused its result. */
export class RemoteRefused extends Error {
  constructor(readonly refused: Refused) {
    super(`refused (${refused.kind}): ${refused.reason}`);
    this.name = "RemoteRefused";
  }
}

export type InvokeOptions<T> = { resultType?: EntryType<T>; timeoutMillis?: number; resultSpace?: string;
  lease?: number | string; agent?: AgentIdentity | null; agentName?: string };

/**
 * Writes `value` into the action's task space, with the action's address tags
 * and a reply tag, and resolves with the first result (of the produced schema,
 * decoded as `resultType` when given) not present before the write that carries
 * this call's reply tag, or carries none and matches on shared fields; null at
 * the timeout. Rejects with {@link RemoteRefused} when the worker answers {@link Refused}.
 */
export async function invoke<T = Dict>(peer: Peer, action: RemoteAction, value: object,
                                       options: InvokeOptions<T> = {}): Promise<T | null> {
  const agent = options.agent ?? null;
  const agentName = options.agentName ?? "typescript";
  const taskSpace = new Space(peer, action.space, agent, agentName);
  const results = new Space(peer, options.resultSpace ?? action.space, agent, agentName);
  const template = new Template<T>(options.resultType ?? (action.produces as EntryType<T>));
  const input = toPayload(value);
  const baseline = new Set(results.entries(template, 1_000).map((e) => e.entryId));
  const reply = randomUuid().replaceAll("-", "");
  const tags: Dict = { ...(action.tags ?? {}), [REPLY_TAG]: reply };
  const caller = (peer as { identity?: { peerId?: string } }).identity?.peerId;
  if (caller) {
    tags[CALLER_PEER_TAG] = caller;
  }
  taskSpace.write(value, options.lease ?? "10m", tags);
  const deadline = peer.monotonic() + (options.timeoutMillis ?? 30_000); // a local period, on the peer's clock
  const refusals = new Template(Refused);
  while (peer.monotonic() < deadline) {
    // a refusal under this call's reply tag ends the call at once (SPEC §10.6, refused calls)
    for (const e of results.entries(refusals, 100)) {
      if ((e.tags ?? {})[REPLY_TAG] === reply) {
        throw new RemoteRefused(e.value);
      }
    }
    for (const e of results.entries(template, 1_000)) {
      if (baseline.has(e.entryId)) {
        continue;
      }
      const tagged = (e.tags ?? {})[REPLY_TAG];
      if (tagged !== undefined && tagged !== null) {
        if (tagged === reply) {
          return e.value;
        }
        continue; // another call's answer
      }
      if (sharedFields(input, toPayload(e.value as object))) {
        return e.value;
      }
    }
    peer.pullSpace(results.name);
    await new Promise((resolve) => peer.timers.setTimeout(() => resolve(undefined), 100));
  }
  return null;
}
