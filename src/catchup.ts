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
 * The caught-up rule of SPEC §7.3 (srad/replica-caught-up.md §2.5), the mirror of Java's `CatchUpRule`: a pure
 * function of the events a replica sees and a clock reading. It has no timer, clock or I/O of its own. The caller
 * passes the time of each event, and each call returns the transition it made, or null. The conformance traces in
 * `tools/conformance/caughtup/caughtup.json` (copied to `test/caughtup.json`) are its traces.
 *
 * - A replicated space opens `CATCHING_UP` (reason `PENDING`). A local one is `CAUGHT_UP` (reason `LOCAL`) for good.
 * - Holder: a member that named the space since the catch-up began (E2, E5) and is in view now.
 * - Cover: E1, E3, E4, or E5 with an equal hash, from a member in view. One per member counts.
 * - `COVERED` once `peers` distinct holders in view covered the replica and, when `preferKeeper` holds and a keeper
 *   holder is in view, one cover is a keeper's.
 * - `ALONE` once no holder is in view and `alone` passed since the later of the catch-up's start and the last
 *   admission.
 * - `CEILING` once `ceiling` (when not 0) passed since the catch-up's start.
 * - Sticky: evidence is ignored once caught up. A replica whose view was empty for at least `rearm` (when not 0)
 *   re-arms to `CATCHING_UP` when a member then enters it.
 *
 * Silence never counts.
 *
 * Standing (step 2, srad/replica-caught-up.md §3.5): a member's `space.standing` and `space.catching` hints say whether
 * it is itself still catching the space up ({@link catchingValue}, {@link lists} and {@link standingOf} are the codec,
 * the mirror of Java's `StandingHints`).
 *
 * - A member that reports no standing (an older node, a port without the hints) counts as above.
 * - A cover counts only from a member that was not catching up when it covered and has not said so since. A catching
 *   holder is still a holder: it holds `ALONE` back.
 * - The fallback: when no holder in view is free of catching up (the whole group restarted) and `alone` passed since
 *   the later of the start and the last admission, every holder's covers count, with the keeper rule, but only covers
 *   received at or after that moment, the fallback's start (srad/replica-caught-up.md §22.1). Such a turn is `COVERED`
 *   with `fallback` set.
 * - A member caught up only by the fallback lists the space too and names it in `space.fallback` (`FALLBACK`): its
 *   covers are not trusted, as a catching member's are (§22.1).
 */

/** The two states of a replica. */
export type ReplicaState = "CATCHING_UP" | "CAUGHT_UP";

/** Why a replica is in its state. */
export type ReplicaReason = "LOCAL" | "PENDING" | "COVERED" | "ALONE" | "CEILING";

/** How a member covered a replica: E1, E3, E4, or E5 with an equal hash. */
export type CoverKind = "MATCHED" | "PULLED" | "AUDITED" | "PROBED";

/** A replica's state and the evidence behind it (Java's `ReplicaStatus`). */
export interface ReplicaStatus {
  readonly state: ReplicaState;
  readonly reason: ReplicaReason;
  /** When it entered the state, milliseconds on the space's clock; 0 for a local space. */
  readonly since: number;
  readonly covers: readonly string[];
  readonly holders: readonly string[];
  /** How the last transition came about. */
  readonly detail: string;
}

/** The status of a local space: caught up, for the reason `LOCAL`, since the epoch. */
export const LOCAL_STATUS: ReplicaStatus = Object.freeze({
  state: "CAUGHT_UP", reason: "LOCAL", since: 0, covers: Object.freeze([]), holders: Object.freeze([]), detail: "",
}) as ReplicaStatus;

/** The rule's bounds (Java's `CaughtUpSettings`). */
export interface CaughtUpSettings {
  /** The holders it takes covers from, 1 to 8. */
  readonly peers: number;
  /** The lone bound, milliseconds. */
  readonly aloneMs: number;
  /** The ceiling, milliseconds, 0 for none. */
  readonly ceilingMs: number;
  /** The empty view that re-arms, milliseconds, 0 for never. */
  readonly rearmMs: number;
  /** Whether a keeper holder in view must cover. */
  readonly preferKeeper: boolean;
}

/** The defaults of SPEC §7.3: one cover, 30 s alone, a 5-minute ceiling, a 2-minute re-arm, keeper preferred. */
export const CAUGHT_UP_DEFAULTS: CaughtUpSettings = Object.freeze({
  peers: 1, aloneMs: 30_000, ceilingMs: 300_000, rearmMs: 120_000, preferKeeper: true,
});

/** No deadline. */
export const NEVER = Number.POSITIVE_INFINITY;

/** The card hint of a member that keeps every space on disk (`space.keeper=1`, srad/durable-spaces.md). */
export const KEEPER_HINT = "space.keeper";

/** The hint that says a member's hints report its catch-up standing (SPEC §7.3, *Standing*). */
export const STANDING_HINT = "space.standing";
/** The hint that names the spaces a member still has catching up. */
export const CATCHING_HINT = "space.catching";
/** The hint that names, among the listed spaces, those caught up only by the fallback (§22.1). */
export const FALLBACK_HINT = "space.fallback";
/** The `space.catching` value that names every space. */
export const CATCHING_ALL = "*";
/** The longest list of names, in UTF-8 bytes, before `*` replaces it. */
export const CATCHING_MAX_BYTES = 512;

/** A member's standing for one space, as its newest admitted card says it (Java's `StandingHints.Standing`). */
export type Standing = "UNKNOWN" | "CAUGHT_UP" | "CATCHING" | "FALLBACK";

/**
 * Whether a member's covers count outside a fallback (Java's `Standing.trusted`): unknown standing or properly caught
 * up. A catching member and one caught up only by the fallback are not trusted.
 */
export function trusted(held: Standing): boolean {
  return held === "UNKNOWN" || held === "CAUGHT_UP";
}

/** Whether a `space.catching` value names a space: `*`, or one of its comma-separated names is exactly the space. */
export function lists(value: string | null | undefined, space: string): boolean {
  if (value === null || value === undefined || value === "") {
    return false;
  }
  return value === CATCHING_ALL || value.split(",").includes(space);
}

/**
 * A member's standing for one space from its card's hints: `UNKNOWN` without `space.standing=1`, `CAUGHT_UP` when
 * `space.catching` does not list the space, else `FALLBACK` when `space.fallback` names it too and `CATCHING` when not.
 * `space.fallback` is read only for a listed space, so it never makes a member more trusted.
 */
export function standing(standingHint: unknown, catchingHint: unknown, space: string,
                         fallbackHint: unknown = null): Standing {
  if (standingHint !== "1") {
    return "UNKNOWN";
  }
  if (!lists(typeof catchingHint === "string" ? catchingHint : null, space)) {
    return "CAUGHT_UP";
  }
  return lists(typeof fallbackHint === "string" ? fallbackHint : null, space) ? "FALLBACK" : "CATCHING";
}

/** A member's standing for one space from its card's resource hints, `UNKNOWN` when it has none. */
export function standingOf(hints: { readonly [key: string]: unknown } | null | undefined, space: string): Standing {
  return hints === null || hints === undefined ? "UNKNOWN"
    : standing(hints[STANDING_HINT], hints[CATCHING_HINT], space, hints[FALLBACK_HINT]);
}

/**
 * The `space.catching` value for a node's spaces in its group (Java's `StandingHints.catchingValue`): the sorted,
 * comma-separated names still catching up; `*` when every open space catches up (none open counts as every), when the
 * list passes 512 bytes, or when a name is empty, holds a comma or is `*`; null when none catches up (the hint is then
 * absent). Sorted by UTF-16 code units, as Java's strings sort.
 */
export function catchingValue(open: Iterable<string>, catching: Iterable<string>): string | null {
  const opened = new Set(open);
  if (opened.size === 0) {
    return CATCHING_ALL; // nothing open yet: whatever opens first starts catching up
  }
  const names = [...new Set(catching)];
  if (names.length === 0) {
    return null;
  }
  if ([...opened].every((name) => names.includes(name))) {
    return CATCHING_ALL;
  }
  return listed(names);
}

/**
 * The `space.fallback` value for a node's spaces in its group (Java's `StandingHints.fallbackValue`): the sorted,
 * comma-separated names caught up only by the fallback, which {@link catchingValue} also lists; `*` when every open
 * space turned so, when the list passes 512 bytes, or when a name is empty, holds a comma or is `*`; null when none did
 * (the hint is then absent).
 */
export function fallbackValue(open: Iterable<string>, fallback: Iterable<string>): string | null {
  const names = [...new Set(fallback)];
  if (names.length === 0) {
    return null;
  }
  const opened = new Set(open);
  if (opened.size > 0 && [...opened].every((name) => names.includes(name))) {
    return CATCHING_ALL;
  }
  return listed(names);
}

function listed(names: string[]): string {
  names.sort(); // by UTF-16 code units, as Java's String.compareTo
  if (names.some((name) => name === "" || name.includes(",") || name === CATCHING_ALL)) {
    return CATCHING_ALL; // a name a list cannot carry: overstate, never understate
  }
  const value = names.join(",");
  return new TextEncoder().encode(value).length > CATCHING_MAX_BYTES ? CATCHING_ALL : value;
}

/** One transition of the state. */
export interface Transition {
  readonly state: ReplicaState;
  readonly reason: ReplicaReason;
  /** When, the time of the event that made it. */
  readonly at: number;
  /** How long the catch-up lasted, for a turn to `CAUGHT_UP`; 0 for a re-arm. */
  readonly took: number;
  readonly covers: readonly string[];
  readonly holders: readonly string[];
  /** The member whose cover made a `COVERED` turn, else null. */
  readonly by: string | null;
  /** That cover's kind, else null. */
  readonly how: string | null;
  /** For a re-arm, how long the view had been empty; else 0. */
  readonly empty: number;
  /** For a `COVERED` turn, whether the group-restart fallback made it (step 2); else false. */
  readonly fallback: boolean;
}

/** The rule itself. The caller serialises the calls. */
export class CatchUpRule {
  private stateNow: ReplicaState;
  private reasonNow: ReplicaReason;
  private sinceMs: number;
  /** When the current catch-up began: the opening, or the last re-arm. */
  private startedMs: number;
  private lastAdmissionMs: number;
  /** When the view last became empty, while it is; null while it holds a member. */
  private emptySinceMs: number | null;
  /** The members in view, each with whether it is a keeper. */
  private readonly viewNow = new Map<string, boolean>();
  /** The members that named the space in the current catch-up. */
  private readonly held = new Set<string>();
  /**
   * The members that covered the replica in the current catch-up, in the order of their first covers, each with its
   * latest cover's kind and time: the fallback counts only covers from its start on (§22.1).
   */
  private readonly coverKinds = new Map<string, { how: string; atMs: number }>();
  /** The covers taken from a member that was not catching up then and has not said so since (step 2). */
  private readonly trusted = new Map<string, string>();
  /** The members whose standing hints say they are still catching the space up (step 2). */
  private readonly catchingMembers = new Set<string>();
  /** Whether the last judgement counted catching holders' covers: none free of catching up within the bound. */
  private fallback = false;
  private coversAtTurn: readonly string[] = [];
  private holdersAtTurn: readonly string[] = [];

  private constructor(private readonly settings: CaughtUpSettings, state: ReplicaState, reason: ReplicaReason,
                      nowMs: number) {
    if (settings.peers < 1) throw new RangeError(`peers must be at least 1: ${settings.peers}`);
    this.stateNow = state;
    this.reasonNow = reason;
    this.sinceMs = nowMs;
    this.startedMs = nowMs;
    this.lastAdmissionMs = nowMs;
    this.emptySinceMs = nowMs; // the view starts empty; the caller admits who is in it at the opening
  }

  /** A replicated space's rule, opened now: `CATCHING_UP`, its deadlines armed. */
  static replicated(settings: CaughtUpSettings, openMs: number): CatchUpRule {
    return new CatchUpRule(settings, "CATCHING_UP", "PENDING", openMs);
  }

  /** A local space's rule: `CAUGHT_UP` for the reason `LOCAL`, for good. */
  static local(): CatchUpRule {
    return new CatchUpRule({ ...CAUGHT_UP_DEFAULTS, preferKeeper: false }, "CAUGHT_UP", "LOCAL", 0);
  }

  state(): ReplicaState { return this.stateNow; }

  reason(): ReplicaReason { return this.reasonNow; }

  since(): number { return this.sinceMs; }

  /** The covering holders in view that count: now while catching up, else as of the last turn. */
  covers(): readonly string[] {
    if (this.stateNow !== "CATCHING_UP") {
      return this.coversAtTurn;
    }
    const holders = this.holders();
    return this.fallback ? covering(holders, this.fresh(this.fallbackStart()))
      : covering(this.freeOfCatching(holders), this.trusted);
  }

  /**
   * Whether the last judgement, still catching up, counted catching holders' covers: the fallback began and nothing
   * turned the replica yet.
   */
  inFallback(): boolean {
    return this.stateNow === "CATCHING_UP" && this.fallback;
  }

  /** The holders in view: now while catching up, else as of the last turn. */
  holdersNow(): readonly string[] {
    return this.stateNow === "CATCHING_UP" ? this.holders() : this.holdersAtTurn;
  }

  /** Whether a member is in view, as this rule was told. */
  inView(member: string): boolean { return this.viewNow.has(member); }

  /** The members in view, as this rule was told. */
  view(): string[] { return [...this.viewNow.keys()]; }

  // ---- the events

  /**
   * A member entered the view (or was in it at the opening), or its keeper flag is now known. A first member after an
   * empty view of at least the re-arm wait re-arms a caught-up replica.
   */
  admit(member: string, keeper: boolean, nowMs: number): Transition | null {
    if (this.reasonNow === "LOCAL") return null;
    if (this.viewNow.has(member)) {
      this.viewNow.set(member, keeper);
      return this.evaluate(nowMs, null, null);
    }
    let rearmed: Transition | null = null;
    const rearm = this.settings.rearmMs;
    if (this.viewNow.size === 0 && this.stateNow === "CAUGHT_UP" && rearm > 0 && this.emptySinceMs !== null
        && nowMs - this.emptySinceMs >= rearm) {
      const empty = nowMs - this.emptySinceMs;
      this.stateNow = "CATCHING_UP";
      this.reasonNow = "PENDING";
      this.sinceMs = nowMs;
      this.startedMs = nowMs;
      this.held.clear();
      this.coverKinds.clear();
      this.trusted.clear();
      this.fallback = false;
      rearmed = { state: this.stateNow, reason: this.reasonNow, at: nowMs, took: 0, covers: [], holders: [], by: null,
        how: null, empty, fallback: false };
    }
    this.viewNow.set(member, keeper);
    this.emptySinceMs = null;
    this.lastAdmissionMs = nowMs;
    return rearmed ?? this.evaluate(nowMs, null, null);
  }

  /** A member's keeper flag changed while it is in view. */
  keeper(member: string, keeper: boolean, nowMs: number): Transition | null {
    if (this.reasonNow === "LOCAL" || !this.viewNow.has(member) || this.viewNow.get(member) === keeper) return null;
    this.viewNow.set(member, keeper);
    return this.evaluate(nowMs, null, null);
  }

  /**
   * A member's standing hints, read when it enters the view and whenever its card changes (step 2). A member that says
   * it is catching up loses the cover it gave, which counts again only if it covers once more when it is not.
   * `catching` is ignored unless the member `reports`.
   */
  standing(member: string, reports: boolean, catching: boolean, nowMs: number): Transition | null {
    if (this.reasonNow === "LOCAL") return null;
    const was = this.catchingMembers.has(member);
    const is = reports && catching;
    if (was === is) return null;
    if (is) {
      this.catchingMembers.add(member);
      this.trusted.delete(member);
    } else {
      this.catchingMembers.delete(member);
    }
    return this.viewNow.has(member) ? this.evaluate(nowMs, null, null) : null;
  }

  /** A member left the view. */
  leave(member: string, nowMs: number): Transition | null {
    if (this.reasonNow === "LOCAL" || !this.viewNow.delete(member)) return null;
    if (this.viewNow.size === 0) this.emptySinceMs = nowMs;
    return this.evaluate(nowMs, null, null);
  }

  /** E2 or E5: a member named the space. */
  holds(member: string, nowMs: number): Transition | null {
    if (this.stateNow !== "CATCHING_UP") return null;
    this.held.add(member);
    return this.evaluate(nowMs, null, null);
  }

  /** E1, E3, E4 or E5-equal: a member covered the replica. Ignored from a member not in view. */
  covered(member: string, how: string, nowMs: number): Transition | null {
    if (this.stateNow !== "CATCHING_UP" || !this.viewNow.has(member)) return null;
    this.held.add(member);
    this.coverKinds.set(member, { how, atMs: nowMs }); // the latest; a Map keeps the order of the first
    if (!this.catchingMembers.has(member) && !this.trusted.has(member)) this.trusted.set(member, how);
    return this.evaluate(nowMs, member, how);
  }

  /** Time passed: the lone bound and the ceiling. */
  tick(nowMs: number): Transition | null {
    return this.evaluate(nowMs, null, null);
  }

  /**
   * When the rule next turns by time alone, if no other event comes first: the ceiling, and the lone bound while no
   * holder is in view or, until the fallback began, no holder free of catching up; {@link NEVER} when caught up.
   */
  nextDeadline(): number {
    if (this.stateNow !== "CATCHING_UP") return NEVER;
    let next = this.settings.ceilingMs > 0 ? this.startedMs + this.settings.ceilingMs : NEVER;
    const holders = this.holders();
    if (holders.length === 0 || (!this.fallback && this.freeOfCatching(holders).length === 0)) {
      next = Math.min(next, Math.max(this.startedMs, this.lastAdmissionMs) + this.settings.aloneMs);
    }
    return next;
  }

  // ---- the rule

  private evaluate(nowMs: number, by: string | null, how: string | null): Transition | null {
    if (this.stateNow !== "CATCHING_UP") return null;
    const holders = this.holders();
    const free = this.freeOfCatching(holders);
    const bound = nowMs - Math.max(this.startedMs, this.lastAdmissionMs) >= this.settings.aloneMs;
    // step 2: covers count from holders free of catching up, or from every holder once none appeared in the bound,
    // and then only the covers that came from the fallback's start on (§22.1)
    this.fallback = free.length === 0 && holders.length > 0 && bound;
    const counting = this.fallback ? holders : free;
    const counted = this.fallback ? this.fresh(this.fallbackStart()) : this.trusted;
    const covers = covering(counting, counted);
    let keeperCovers = true;
    let keeperCover: string | null = null;
    if (this.settings.preferKeeper) {
      let keeperHolder = false;
      keeperCovers = false;
      for (const holder of counting) {
        if (this.viewNow.get(holder) === true) {
          keeperHolder = true;
          if (covers.includes(holder)) {
            keeperCovers = true;
            keeperCover ??= holder;
          }
        }
      }
      keeperCovers ||= !keeperHolder;
    }
    if (covers.length >= this.settings.peers && keeperCovers) {
      if (by === null || !covers.includes(by)) {
        // the turn came from a view change or the bound: name the keeper's cover in a fallback, else the eldest
        by = this.fallback && keeperCover !== null ? keeperCover : covers[0];
        how = counted.get(by) ?? null;
      }
      return this.turn("COVERED", nowMs, covers, holders, by, how, this.fallback);
    }
    if (holders.length === 0 && bound) {
      return this.turn("ALONE", nowMs, covers, holders, null, null, false);
    }
    if (this.settings.ceilingMs > 0 && nowMs - this.startedMs >= this.settings.ceilingMs) {
      return this.turn("CEILING", nowMs, covers, holders, null, null, false);
    }
    return null;
  }

  private turn(why: ReplicaReason, nowMs: number, covers: string[], holders: string[], by: string | null,
               how: string | null, fallback: boolean): Transition {
    this.stateNow = "CAUGHT_UP";
    this.reasonNow = why;
    this.sinceMs = nowMs;
    this.coversAtTurn = Object.freeze([...covers]);
    this.holdersAtTurn = Object.freeze([...holders]);
    return { state: this.stateNow, reason: why, at: nowMs, took: nowMs - this.startedMs, covers: [...covers],
      holders: [...holders], by, how, empty: 0, fallback };
  }

  /** When the fallback begins, or began: the lone bound after the later of the start and the last admission. */
  private fallbackStart(): number {
    return Math.max(this.startedMs, this.lastAdmissionMs) + this.settings.aloneMs;
  }

  /** The covers received at or after a moment, each with its kind, in the order of the members' first covers. */
  private fresh(fromMs: number): Map<string, string> {
    const fresh = new Map<string, string>();
    for (const [member, cover] of this.coverKinds) {
      if (cover.atMs >= fromMs) fresh.set(member, cover.how);
    }
    return fresh;
  }

  private holders(): string[] {
    return [...this.held].filter((member) => this.viewNow.has(member));
  }

  /** The holders free of catching up: those whose hints do not say they still catch the space up. */
  private freeOfCatching(holders: readonly string[]): string[] {
    return this.catchingMembers.size === 0 ? [...holders]
      : holders.filter((member) => !this.catchingMembers.has(member));
  }
}

/** The members of `holders` with a cover in `from`, in the order the covers came. */
function covering(holders: readonly string[], from: ReadonlyMap<string, string>): string[] {
  return [...from.keys()].filter((member) => holders.includes(member));
}

/**
 * One replica's caught-up state (srad/replica-caught-up.md §3, §4), the mirror of Java's `CatchUp`: the
 * {@link CatchUpRule} fed by the peer's evidence and view, with the listeners and the wait. The peer owns one per
 * space it opened and passes each event with its time on the peer's monotonic clock.
 *
 * Every call runs on the runtime's one thread. A transition updates the state at once and is published after the
 * event that made it: the one-shot listeners taken at the turn, then the state listeners, in order. A listener that
 * causes another transition (a listener may call back into the space) queues it behind the one being published.
 */
export class ReplicaCatchUp {
  private readonly once: Array<{ fn: () => void; done: boolean }> = [];
  private readonly stateListeners: Array<(state: ReplicaState) => void> = [];
  private readonly waiters = new Set<() => void>();
  private readonly pending: Array<{ transition: Transition; once: Array<{ fn: () => void; done: boolean }> }> = [];
  private publishing = false;
  private detail = "opened";
  /** Whether the last turn to `CAUGHT_UP` was by the fallback; cleared by a re-arm (§22.1). */
  private byFallback = false;

  /**
   * @param space the space's name
   * @param rule  its rule, opened or local
   * @param wall  maps a reading of the rule's clock to wall milliseconds, for {@link status}'s `since`
   * @param log   where a listener's fault and each transition are told; nothing when absent
   */
  constructor(readonly space: string, private readonly rule: CatchUpRule,
              private readonly wall: (mono: number) => number = (mono) => mono,
              private readonly log: ((line: string) => void) | null = null) {}

  /** Whether the replica catches up now: one comparison, so a caught-up space pays nothing for evidence. */
  get catching(): boolean {
    return this.rule.state() === "CATCHING_UP";
  }

  /**
   * Whether the replica is caught up, but only by the fallback: its peer lists the space in `space.catching` and names
   * it in `space.fallback`, so peers count its covers only in a fallback of their own (§22.1). Cleared by a re-arm.
   */
  get caughtUpByFallback(): boolean {
    return this.byFallback && this.rule.state() === "CAUGHT_UP";
  }

  /** Whether the rule's fallback has begun and nothing turned the replica yet. */
  get inFallback(): boolean {
    return this.rule.inFallback();
  }

  state(): ReplicaState {
    return this.rule.state();
  }

  status(): ReplicaStatus {
    if (this.rule.reason() === "LOCAL") {
      return LOCAL_STATUS;
    }
    return { state: this.rule.state(), reason: this.rule.reason(), since: this.wall(this.rule.since()),
      covers: [...this.rule.covers()], holders: [...this.rule.holdersNow()], detail: this.detail };
  }

  /** Whether the rule holds a member in its view. */
  inView(member: string): boolean {
    return this.rule.inView(member);
  }

  /** The members in the rule's view. */
  view(): string[] {
    return this.rule.view();
  }

  /** When the rule next turns by time alone; {@link NEVER} when caught up. */
  nextDeadline(): number {
    return this.rule.nextDeadline();
  }

  // ---- the events

  admit(member: string, keeper: boolean, nowMono: number): void {
    this.enqueue(this.rule.admit(member, keeper, nowMono));
  }

  keeper(member: string, keeper: boolean, nowMono: number): void {
    this.enqueue(this.rule.keeper(member, keeper, nowMono));
  }

  leave(member: string, nowMono: number): void {
    this.enqueue(this.rule.leave(member, nowMono));
  }

  /** A member's standing for this space, from its card (step 2): before its admission and its evidence. */
  standing(member: string, held: Standing, nowMono: number): void {
    // a member caught up only by the fallback lists the space too: not trusted, as a catching one (§22.1)
    this.enqueue(this.rule.standing(member, held !== "UNKNOWN", !trusted(held), nowMono));
  }

  /** E2 or E5: the member named the space. Ignored once caught up. */
  held(member: string, nowMono: number): void {
    if (this.catching) {
      this.enqueue(this.rule.holds(member, nowMono));
    }
  }

  /** E1, E3, E4 or E5-equal: the member covered the replica. Ignored once caught up. */
  covered(member: string, how: CoverKind, nowMono: number): void {
    if (this.catching) {
      this.enqueue(this.rule.covered(member, how, nowMono));
    }
  }

  /** Time passed: the lone bound and the ceiling. */
  tick(nowMono: number): void {
    this.enqueue(this.rule.tick(nowMono));
  }

  // ---- listeners and the wait

  /**
   * Runs `fn` once, when the replica is caught up: at once, before this returns, when it already is; else after the
   * event that turns it. Returns the function that removes it if it has not run. A listener that throws is logged and
   * dropped.
   */
  onCaughtUp(fn: () => void): () => void {
    const entry = { fn, done: false };
    if (this.catching) {
      this.once.push(entry);
      return () => {
        entry.done = true;
        const i = this.once.indexOf(entry);
        if (i >= 0) {
          this.once.splice(i, 1);
        }
      };
    }
    this.runOnce(entry);
    return () => undefined;
  }

  /** Tells `fn` of every transition, re-arms included. Returns the function that removes it. */
  onReplicaState(fn: (state: ReplicaState) => void): () => void {
    this.stateListeners.push(fn);
    return () => {
      const i = this.stateListeners.indexOf(fn);
      if (i >= 0) {
        this.stateListeners.splice(i, 1);
      }
    };
  }

  /**
   * Resolves true once caught up (at once when it is), or false when `timeoutMs` passes on `setTimer` first. Never
   * rejects for a timeout.
   */
  awaitCaughtUp(timeoutMs: number,
                setTimer: (fn: () => void, millis: number) => () => void): Promise<boolean> {
    if (!this.catching) {
      return Promise.resolve(true);
    }
    return new Promise<boolean>((resolve) => {
      let cancel: () => void = () => undefined;
      const turned = (): void => {
        this.waiters.delete(turned);
        cancel();
        resolve(true);
      };
      this.waiters.add(turned);
      cancel = setTimer(() => {
        this.waiters.delete(turned);
        resolve(!this.catching);
      }, Math.max(0, timeoutMs));
    });
  }

  // ---- publishing

  private enqueue(transition: Transition | null): void {
    if (transition === null) {
      return;
    }
    this.detail = detailOf(transition);
    this.byFallback = transition.state === "CAUGHT_UP" && transition.fallback;
    const once = transition.state === "CAUGHT_UP" ? this.once.splice(0) : [];
    this.pending.push({ transition, once });
    if (this.publishing) {
      return; // the publisher in progress takes it in order
    }
    this.publishing = true;
    try {
      for (let next = this.pending.shift(); next !== undefined; next = this.pending.shift()) {
        this.publish(next.transition, next.once);
      }
    } finally {
      this.publishing = false;
    }
  }

  private publish(t: Transition, once: Array<{ fn: () => void; done: boolean }>): void {
    this.log?.(lineOf(this.space, t));
    if (t.state === "CAUGHT_UP") {
      for (const waiter of [...this.waiters]) {
        waiter();
      }
    }
    for (const entry of once) {
      this.runOnce(entry);
    }
    for (const fn of [...this.stateListeners]) {
      try {
        fn(t.state);
      } catch (e) {
        const i = this.stateListeners.indexOf(fn);
        if (i >= 0) {
          this.stateListeners.splice(i, 1);
        }
        this.log?.(`space ${this.space}: a replica-state listener threw; dropped (${String(e)})`);
      }
    }
  }

  private runOnce(entry: { fn: () => void; done: boolean }): void {
    if (entry.done) {
      return;
    }
    entry.done = true;
    try {
      entry.fn();
    } catch (e) {
      this.log?.(`space ${this.space}: a caught-up listener threw; dropped (${String(e)})`);
    }
  }
}

function kindOf(how: string | null): string {
  switch (how) {
    case null: return "evidence";
    case "MATCHED": return "a matching opening";
    case "PULLED": return "pull";
    case "AUDITED": return "audit";
    case "PROBED": return "probe";
    default: return how.toLowerCase();
  }
}

function seconds(millis: number): string {
  return millis >= 60_000 && millis % 60_000 === 0 ? `${millis / 60_000} min` : `${(millis / 1000).toFixed(1)} s`;
}

function detailOf(t: Transition): string {
  switch (t.reason) {
    case "COVERED": return `covered by ${t.by} by ${kindOf(t.how)}${t.fallback ? " (group restart)" : ""}`;
    case "ALONE": return "no other holder in view";
    case "CEILING": return "the ceiling passed";
    case "PENDING": return `re-armed after an empty view of ${seconds(t.empty)}`;
    default: return "local";
  }
}

function lineOf(space: string, t: Transition): string {
  switch (t.reason) {
    case "COVERED":
      return `space ${space} caught up in ${seconds(t.took)} (covered by peer ${t.by} by ${kindOf(t.how)}`
        + `${t.covers.length > 1 ? `, ${t.covers.length} covers` : ""}`
        + `${t.fallback ? "; no holder that was itself caught up appeared in the lone bound, so the group counts as"
          + " restarted" : ""})`;
    case "ALONE":
      return `space ${space} caught up in ${seconds(t.took)} (no other holder heard; this replica counts as the`
        + " group's only one)";
    case "CEILING":
      return `space ${space} counts as caught up after ${seconds(t.took)}, its ceiling, without the covers the rule`
        + ` asks (${t.covers.length} covers, holders ${t.holders.join(",") || "none"})`;
    default:
      return `space ${space} is catching up again: the view was empty for ${seconds(t.empty)} and a member entered it`;
  }
}
