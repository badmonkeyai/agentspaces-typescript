# agentspaces-typescript documents

Each document below covers one topic of the TypeScript client in depth.

| Document | What it holds |
|---|---|
| [About @agentspaces/client](about.md) | What AgentSpaces is, and what the TypeScript client adds. |
| [How to use AI with AgentSpaces](how-to-use-ai.md) | An agent, a crash, an ordered log, and a model call. |
| [The cross-language guarantee](the-cross-language-guarantee.md) | How the tests prove byte-identical output against the golden vectors. |
| [Agents of their own (v0.1.13)](agent-identities.md) | Give each agent its own key, certified by the peer. |
| [Joining by GroupID](joining-by-group-id.md) | Join a group knowing only its GroupID and one seed. |
| [Bootstrap and invite keys](bootstrap-and-invite-keys.md) | Join through a beacon document or a friend's invite key. |
| [Layers 3 and 4, TypeScript-shaped](spaces-agents-and-capabilities.md) | Spaces, agents, and capabilities as decorators on plain classes. |
| [Run it](run-it.md) | Tests, and a demo with Java, Python, and TypeScript workers. |
| [On a network](on-a-network.md) | What the client accepts and sends on the wire. |
| [Exact work selection and local snapshots](exact-work-selection.md) | Take one entry by its id, and read local snapshots. |
| [Replication by entry (v0.1.35)](replication-by-entry.md) | How a member repairs a space by entry, and its settings. |
| [Knowing when a replica has caught up](caught-up.md) | Wait for a replica to catch up before acting on it. |
