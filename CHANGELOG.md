# agentspaces-typescript changelog

What changed in the TypeScript client and its packages, newest first. The Java core's history is in `docs/dvit/CHANGELOG.md` of the AgentSpaces workspace.

## Unreleased: 0.8.0

- **Seed fail-back (SPEC v0.1.44 §9.4).** A peer whose link went to a seed other than the first dials the first seed again, 30 s on and then on a doubling wait up to 5 minutes, and moves its link back once it answers, re-introducing itself and pulling again with no outage. Before, a peer whose first seed restarted stayed on whichever member answered. `peer.failbackAfterMs` sets the first wait; `failbackDials` and `failbacks` count what happened.

- **`@agentspaces/connect`: an approval comes back when the provider's answer is not final.** `ApprovalGate.admit` holds an approval while its call runs and `settle` gives it back on `unavailable`, so the approved resend runs and lands once instead of being refused `approval-used`.
- **`@agentspaces/connect`: `ConnectorRuntime` no longer remembers an `unavailable` answer (SPEC §6.1a).** A resend under the same invocation id runs again and lands once the provider is ready, such as a records write sent while its replica catches up; `notFinal(result)` names the rule and `InvokeError` gains `unavailable`.

- **The ordered log's Raft runs on time (SPEC §8, §9.5).** Election timeouts, heartbeats and the lease guard are now set in milliseconds on the peer's clock rather than counted in driver ticks, and `OrderedLogHost` runs the log on its peer's loop. `RaftOptions.tickMillis` and `driverCadence` are removed; use `RaftOptions.handPeriodMillis` for a log you tick by hand.

- **Caught-up: a sturdier fallback and the equal pull (SPEC §7.3).** In the group-restart fallback only fresh covers count, a member caught up only by the fallback is not trusted to cover others, and the peer answers a pull from an asker that lacks nothing with an empty answer.

- **Caught-up: an answer whose space delta does not decode is no evidence.** A pull answer the peer could not decode no longer marks the replica as caught up.
- **`@agentspaces/connect`: `ConnectorRuntime` no longer remembers an `approval-pending` refusal.** A retry under the same invocation id is judged again and runs once the approval arrives, where before it was answered pending from memory for 24 h.
- **Caught-up standing hints (SPEC §7.3).** A member that is itself still catching up no longer covers this replica, and the peer advertises its own standing in `space.standing` and `space.catching`; `peer.caughtUpStanding = false` or `configureReplication({ caughtUpStanding: false })` turns the hints off, and `ServiceHostOptions` takes `caughtUpStanding`.
- **The replica caught-up signal (SPEC §7.3).** A space now tells a program when its replica holds what the group holds: `replicaState()`, `replicaStatus()`, `onCaughtUp(fn)`, `onReplicaState(fn)` and `awaitCaughtUp(timeout)`, with the bounds in `peer.caughtUp`.

- **The host drift rule is stated in time, with a one-second floor.** A service host drops to visitor duties only after three tick gaps each longer than twice its period or 1000 ms, whichever is more, so a short stall at a fast tick no longer counts as drift.

- **Acts are judged at their own time (SPEC §7.5a draft).** A role grant counts for an act stamped while it was live, so an entry written while its writer held the role still merges after the grant ends, and `Warrants.end(subject)` ends a subject's roles without disowning its past acts.

- **A displaced holder's completion is judged by the warrants (SPEC §7.4, §7.5a).** In a warranted group, a displaced holder's completion counts only when the warrants let that holder take the entry, judged at its claim's own time.

- **Fix: README 3's two voters stay in the vote under load.** The snippet's voters now tick at 250 ms, the Raft heartbeat, in the test and in `docs/how-to-use-ai.md`, so a loaded machine no longer drops them to visitor duties.

- **The loop's backstop sweeps every task, as Java's does.** Once a backstop period (60 s) has passed, the loop runs every task, and `health().backstopFound` counts work a sweep found that no wake announced; `DueLoop.foundOverdue(dueMono)` lets a task report such work.

- **PDT is event-driven, as Java's is.** `Pdt.run(intervalMillis)` and its 250 ms ticker are gone: a facade joins its peer's loop and runs only when work falls due or an event wakes it, and `Pdt.tick()` stays for tests and hand-driven fleets.

- **Fix: a one-member ordered log elects itself.** A sole voter now leads at once instead of standing for election every timeout.
- **Fix: a parent version is cancelled before its child (SPEC annex H).** A writer now cancels a superseded head only once no version it supersedes is still live, so an old parent can no longer come back as a head.
- **A warranted take judges only what its template matches.** A take no longer counts a refusal for every entry of a type it never asked for.
- **Fix: a ref no longer reads empty while its newer versions load.** A read answers the last loaded heads, or the latest held version, until a newer one loads, so a `swap` no longer writes from the empty value.
- A take wins only when the winning claim is its own, by its stamp as well as holder and epoch, so two takes by one holder cannot both win.

- **Remote actions invoke `embabel-action` (SPEC §10.6).** `actions(...)` lists a declared `embabel-action` that names its space, and `invoke(...)` addresses it, so TypeScript can call Embabel actions and served Spring AI agents.
- **Reply tags.** Every input `invoke` writes carries `aspace.reply`, and a tagged result answers only its own call, so two callers no longer take each other's answers.
- **A card is never issued before its agent's certificate.** When the rounded `issued` time would predate the certificate, the card takes the certificate's own instant, so Java no longer drops it.
- **Workers carry the reply tag (SPEC §10.6).** A take's answer carries its input's `aspace.reply`, so a caller finds its own answer by tag whatever fields the records share.
- **Caller peer tag.** Every input `invoke` writes carries `aspace.caller-peer`, so a served Spring AI agent takes cancels and answers for a run only from the peer that started it.
- **Demo `desk-peer`.** `demo/desk-peer.ts` is the TypeScript peer of the Spring AI Agent polyglot desk: it serves the desk graph's `ferry` branch and calls the desk.
- **The fleet model service and session log.** The new `models` export lets a TypeScript peer call a model another peer serves (`Models`), serve one of its own (`ModelServer`), and keep a conversation other workers read and continue (`Sessions`); the guide section is "Call a model, keep a conversation, serve a model" in `docs/how-to-use-ai.md`.

## 0.7.0 (2026-11-28, with AgentSpaces 0.7.0)

Work since the 0.6.0 release, for 0.7.0 (SPEC v0.1.34 to v0.1.38, still wire version 3). The packages go with the AgentSpaces 0.7.0 release of 2026-11-28 and install from a clone; nothing is on npm, and every `package.json` still reads 0.6.0.

- **Fix: a pull made before the first connect is asked again on it (SPEC §5.3).** A service host now sees the group's existing entries as soon as it connects, instead of at its first anti-entropy round 10 s later.
- **AgentCard `threads` and the AppCard kind `dynamic` (SPEC v0.1.38).** The `chatThread` decorator and `wire.chatThread(space, key, scope)` name the conversations an agent answers; a reader older than v0.1.38 drops a card that carries either.
- **The loop runs on deadlines and the monotonic clock (SPEC v0.1.36 and v0.1.37).** Seeds are dialed in turn with a backoff table, a wake from sleep resets it, dead seed links are dropped on every transport, and browser and Node hosts keep advertising even in a throttled tab.
- **Takes and relayed digests.** A result after a take has lapsed completes nothing and is counted in `lateTakes`, and a dial-only peer answers its seed's digests, paced per asker.
- **Replication by entry (SPEC v0.1.35).** The peer runs the trie audit, collects withdrawn entries at the per-entry horizon, sends a pull budget, and never lets a renewal shorten a lease; `docs/replication-by-entry.md` has the detail.
- **A2UI 1.0 (SPEC v0.1.34).** `src/a2ui.ts` writes A2UI 1.0, with `@path` bindings and Unicode-identifier component ids.
