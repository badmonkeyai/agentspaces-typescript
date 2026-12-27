# Knowing when a replica has caught up

Written for: TypeScript and JavaScript developers who build with @agentspaces/client.

A space opened after a restart starts empty, or with what it kept, and anti-entropy fills it over later rounds. `space.replicaState()` says whether the fill is done: `CATCHING_UP` until a member that holds the space covers this replica, then `CAUGHT_UP`. A program that reads a space at start and acts on what it does not find waits first:

```ts
if (!(await space.awaitCaughtUp("5s"))) {
  return "unavailable"; // a timeout resolves false; it never rejects
}
```

`space.onCaughtUp(fn)` runs `fn` once, at once when already caught up, and returns a remover. `space.onReplicaState(fn)` hears every transition. `space.replicaStatus()` gives the reason (`COVERED`, `ALONE`, `CEILING`), the covering members and the holders. The rule and its bounds (`peer.caughtUp`: one cover, 30 s alone, a 5-minute ceiling, a re-arm after 2 minutes of an empty view) are SPEC §7.3's, the same in every client; `catchup.CatchUpRule` replays the shared traces in `test/caughtup.json`.

A member that is itself still catching up does not cover this replica. Each peer says so in its card: `space.standing=1`, and `space.catching` naming the spaces it still catches up. When the whole group restarted and no member is free of catching up, the covers count again after the 30 s bound (the status detail ends `(group restart)`). Set `peer.caughtUpStanding = false`, or the host option `caughtUpStanding: false`, to advertise neither hint.
