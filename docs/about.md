# About @agentspaces/client

**A peer-to-peer coordination fabric for agents, services, and the people who work with them.**

AgentSpaces is a P2P framework to quickly discover and join P2P networks, where agents, software services, and people share assets, queries, results, and coordinate. The framework helps you build fleets of agents, tie in other software, and coordinate across them with a replicated tuple space, quorum building, and more. Agents post work, claim tasks, publish results, vote on decisions, and recover from each other's failures. There is no broker, no registry, no scheduler, and no server to keep alive. Coordination is peer-to-peer, secured end to end, and replicated across the fleet. AgentSpaces-TypeScript provides one portable core that runs a peer on Node, in a browser, in Web and Cloudflare Workers, Deno and Bun.

## About @agentspaces/client

The TypeScript wire-compatible client: the same protocol the Java and Python
peers speak. From 0.4.0 the client is a **portable core**:
the main entry imports no Node module, so it
loads in browsers, Web Workers, Cloudflare Workers and workerd, Deno, and Bun
as it does on Node 22 or later. Crypto runs on the audited noble libraries
(`@noble/curves`, `@noble/hashes`) everywhere; the CBOR codec is in
`src/cbor.ts`. A `Peer` joins a Java fleet in the dial-only posture over a
frame channel its dialers open, answers SWIM pings, introduces its
self-advertisement and re-issues it on a schedule while its link holds, writes
signed entries, takes under the LEASE_RACE claim lattice, and reads spaces back
through anti-entropy.

```ts
import { Peer, Identity } from "@agentspaces/client";   // every runtime
import "@agentspaces/client/node";                      // Node: registers the tcp and tls dialers
const peer = new Peer(Identity.generate(), groupId);
await peer.connect("seed.example.com", 7500);
```

For a read-only visitor peer, such as a console's,
`new Template(ANY_TYPE)` (`"*"`) reads and watches every type in a space, each `Entry` naming its wire `type`
(a take still names one type); and `cbor.loads` decodes the big-number tags Java's Jackson codec writes
(see "On a network").

The suites prove the core in Node, Deno, Bun, workerd, and headless Chromium,
Firefox, and WebKit (`test/runtimes.test.ts`, `test/browser.test.ts`, which
skip a runtime that is not installed unless `AGENTSPACES_RUNTIMES_REQUIRED=1`
or `AGENTSPACES_BROWSERS_REQUIRED=1`), and `npm run size` reports the
browser bundle against its budget.
