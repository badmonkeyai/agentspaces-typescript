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
 * The `aspace:cap/ordered-log` voter in TypeScript (srad/agentspaces-js.md
 * JS-V-06, JS-V-10): Raft's core over the capability pipes, a port of the
 * Java `RaftLog` message for message and rule for rule (randomized election
 * timeouts in ticks, replication, commit on majority within the leader's
 * term, leader-hint forwarding of client submits, the fixed member set of
 * ASF-005, the per-sender client rate of JS-V-05), with one addition: the
 * term, the vote, and the entries are written to a {@link LogStore} before
 * any reply that depends on them leaves, so a restarted voter never votes
 * twice in a term and never loses an acknowledged entry.
 */

import { WALL_STEP_MILLIS, cbor, monotonicMillis, records, wire } from "@agentspaces/client";

type Dict = wire.Dict;
import { LogEntry, LogStore, MemoryLogStore } from "./store.js";

const { dumps, loads } = cbor;

/** The capability type URI (RaftLog.TYPE). */
export const TYPE = "aspace:cap/ordered-log";
/** The authorizer's operations the log asks about. */
export type Operation = "RAFT_VOTER" | "RAFT_CLIENT";
/**
 * The heartbeat period of a log on time, and the base of its election timeout (SPEC v0.1.37 §8 and §9.5): on a started
 * peer the leader heartbeats every 250 ms on a deadline of its own and a follower's election timeout is five to nine of
 * these, 1.25 to 2.25 s, whatever the driver's tick. A log driven by hand with an explicit period
 * ({@link RaftOptions.handPeriodMillis}) counts that period instead.
 */
export const HEARTBEAT_MILLIS = 250;

/** Client submits one non-member may make per second (RaftLog.CLIENT_SUBMITS_PER_SECOND). */
export const CLIENT_SUBMITS_PER_SECOND = 32;

export type Role = "FOLLOWER" | "CANDIDATE" | "LEADER";

/** Where frames go and come from: the capability pipes of one group. */
export interface RaftPipes {
  readonly peerId: string;
  send(to: string, payload: Uint8Array): void;
  onFrame(handler: (from: string, payload: Uint8Array) => void): void;
}

export type RaftOptions = {
  store?: LogStore;
  /** Epoch milliseconds, for the client budget and the advertised lease. */
  clock?: () => number;
  /**
   * Drives the log by hand at this explicit period (SPEC §8, the one place the specification keeps counted periods: "for a
   * host that drives the log itself"): the election timeout is five to nine of the caller's `tick()` calls, the leader
   * heartbeats on every tick, and the lease is the timeout times this period. Unset (the default), the log runs on time,
   * as on a started peer: see {@link HEARTBEAT_MILLIS}.
   */
  handPeriodMillis?: number;
  /** The election timeout is 5 + random(5) base periods: a seedable source for tests. */
  random?: () => number;
  /** Who may drive or submit (the profile's authorizer); the default admits the member set and any client. */
  authorizer?: (peer: string, operation: Operation) => boolean;
  /** The monotonic clock the leader's lease guard reads; the runtime's by default (a test passes virtual time). */
  monotonic?: () => number;
};

/** RaftMessages.Frame: exactly one field set, every other null, in Java record order. */
export function frame(kind: "requestVote" | "voteReply" | "appendEntries" | "appendReply" | "clientSubmit",
                      body: Dict): Uint8Array {
  const out: Dict = { requestVote: null, voteReply: null, appendEntries: null, appendReply: null, clientSubmit: null };
  out[kind] = body;
  return dumps(out);
}

/** A decoded long field (a number when safe, else a bigint) as a number. */
function num(value: unknown): number {
  return typeof value === "bigint" ? Number(value) : value as number;
}

export class RaftLog {
  readonly members: string[];
  private readonly store: LogStore;
  private readonly clock: () => number;
  /** The explicit period of a log driven by hand, or null for a log on time (the started peer's rule). */
  private readonly handPeriod: number | null;
  private readonly random: () => number;
  private readonly authorizer: (peer: string, operation: Operation) => boolean;
  private readonly applied: (command: Uint8Array, index: number) => void;

  private role: Role = "FOLLOWER";
  private term = 0;
  private votedFor: string | null = null;
  private log: LogEntry[] = [];
  private commitIndex = 0;
  private lastApplied = 0;
  private leaderHint: string | null = null;
  /** Ticks since the election timer was reset: a log driven by hand counts them. */
  private electionElapsed = 0;
  /** When the election timer was last reset, on the monotonic clock: a log on time judges by it. */
  private electionResetAt = 0;
  /** The election timeout in base periods, 5 to 9, drawn per term. */
  private electionTimeout: number;
  private readonly votesGranted = new Set<string>();
  private readonly nextIndex = new Map<string, number>();
  private readonly matchIndex = new Map<string, number>();
  private readonly clientBudgets = new Map<string, [number, number]>();
  private loaded: Promise<void>;
  /** Writes in flight: a reply that depends on durable state awaits this chain. */
  private durable: Promise<void> = Promise.resolve();
  clientSubmits = 0;
  clientSubmitsRefused = 0;
  private readonly monotonic: () => number;
  /** When this leader last sent its heartbeat, on the monotonic clock; null while not leading. */
  private lastHeartbeatAt: number | null = null;
  /**
   * The lease the last card advertised (SPEC v0.1.36 §8): fixed between publications, so the card changes only at a
   * role or term change and once half the lease has passed, rather than on every tick as `leaseUntil` moved.
   */
  private advertised: { until: number; issuedAt: number; issuedMono: number; span: number; term: number } | null = null;
  /** Times this leader stood down under its lease guard. */
  leaseStepDowns = 0;

  constructor(private readonly pipes: RaftPipes, members: string[],
              applied: (command: Uint8Array, index: number) => void, options: RaftOptions = {}) {
    if (!members.includes(pipes.peerId)) {
      throw new Error("member set must include self");
    }
    this.members = [...members];
    this.applied = applied;
    this.store = options.store ?? new MemoryLogStore();
    this.clock = options.clock ?? Date.now;
    if (options.handPeriodMillis !== undefined && !(options.handPeriodMillis > 0)) {
      throw new Error(`a hand-driven period must be positive: ${options.handPeriodMillis}`);
    }
    this.handPeriod = options.handPeriodMillis ?? null;
    this.random = options.random ?? Math.random;
    this.authorizer = options.authorizer ?? ((peer, operation) => operation === "RAFT_CLIENT"
      || this.members.includes(peer));
    this.monotonic = options.monotonic ?? monotonicMillis;
    this.electionTimeout = this.newElectionTimeout();
    this.electionResetAt = this.monotonic();
    this.loaded = this.store.load().then((state) => {
      this.term = state.term;
      this.votedFor = state.votedFor;
      this.log = state.entries;
    });
    pipes.onFrame((from, payload) => { void this.onFrame(from, payload); });
  }

  /** Resolves once the store has been read; the driver awaits it before the first tick. */
  ready(): Promise<void> {
    return this.loaded;
  }

  private suspended = false;

  /**
   * Releases this member's voter duty (srad/agentspaces-js.md JS-R-06): it steps down to a
   * follower, ignores frames and ticks, and so counts as absent while its host's tick drifts;
   * the others elect around it. {@link resume} rejoins with the durable term and vote intact.
   */
  suspend(): void {
    this.suspended = true;
    this.role = "FOLLOWER";
    this.lastHeartbeatAt = null;
    this.leaderHint = null;
    this.scheduled();
  }

  resume(): void {
    this.suspended = false;
    this.resetElectionTimer();
    this.scheduled();
  }

  isSuspended(): boolean {
    return this.suspended;
  }

  get self(): string {
    return this.pipes.peerId;
  }

  currentTerm(): number {
    return this.term;
  }

  isLeader(): boolean {
    return this.role === "LEADER";
  }

  currentRole(): Role {
    return this.role;
  }

  leader(): string | null {
    return this.role === "LEADER" ? this.self : this.leaderHint;
  }

  committed(): number {
    return this.commitIndex;
  }

  logLength(): number {
    return this.log.length;
  }

  /**
   * RaftLog.describe: the capability advertisement's parameters (the host adds the envelope fields). A leader's
   * `leaseUntil` is renewed only at a role or term change and once half of it has passed (SPEC v0.1.36 §8; Java's
   * lease card), so the parameters, and the card the host publishes on their change, stay put in between.
   */
  parameters(): { [key: string]: string } {
    const parameters: { [key: string]: string } = { members: String(this.members.length),
      role: this.role.toLowerCase(), term: String(this.term) };
    if (this.role === "LEADER") {
      const now = this.clock();
      const mono = this.monotonic();
      const lease = this.advertised;
      // Half the lease is judged on the monotonic clock, as Java's leaseIssuedNanos is (SPEC v0.1.36 §9.5). A wall
      // step since the issue (the wall and the monotonic clock no longer agree on the time since) renews the card at
      // once: its leaseUntil was written on the old wall, so a reader would judge it lapsed or far too long.
      if (lease === null || lease.term !== this.term || mono >= lease.issuedMono + lease.span / 2
          || Math.abs((now - lease.issuedAt) - (mono - lease.issuedMono)) > WALL_STEP_MILLIS) {
        const span = this.electionTimeoutMillis();
        this.advertised = { until: now + span, issuedAt: now, issuedMono: mono, span, term: this.term };
      }
      parameters["leaseUntil"] = new Date(this.advertised!.until).toISOString().replace(/\.000Z$/, "Z");
    } else {
      this.advertised = null;
    }
    return parameters;
  }

  /**
   * The base period: the 250 ms heartbeat of a log on time, or the explicit period of a log driven by hand. The election
   * timeout and the lease are five to nine of these.
   *
   * SPEC v0.1.37 §8 and §9.5, owner decision of 2026-12-18: on a started peer, a log driven by a service host included,
   * the timing is in time, 1.25 to 2.25 s, whatever the driver's tick. Before, the timeout was five to nine of the
   * driver's ticks, 250 to 450 ms at a 50 ms tick. Since JS-R-06 took its one-second floor (2026-12-16), a host keeps
   * its voter role through sub-second stalls, so a tick-counted timeout would have the others elect around a leader
   * that is merely slow, and the lease would run out before a stall that is no drift had ended.
   */
  private basePeriodMillis(): number {
    return this.handPeriod ?? HEARTBEAT_MILLIS;
  }

  /** This term's election timeout in milliseconds: its five to nine base periods. */
  private electionTimeoutMillis(): number {
    return this.basePeriodMillis() * this.electionTimeout;
  }

  /** The shortest election timeout a follower draws: five base periods. */
  private minElectionMillis(): number {
    return 5 * this.basePeriodMillis();
  }

  /** Restarts the election timer: no tick counted and the timer's start now. */
  private resetElectionTimer(): void {
    this.electionElapsed = 0;
    this.electionResetAt = this.monotonic();
  }

  /** Whether the election timer ran out: counted ticks by hand, elapsed time on time. */
  private electionDue(): boolean {
    return this.handPeriod !== null ? this.electionElapsed >= this.electionTimeout
      : this.monotonic() - this.electionResetAt >= this.electionTimeoutMillis();
  }

  /**
   * Told whenever this log's next deadline may have moved (a timer reset, a role change, a heartbeat, a suspension), so a
   * driver that runs it on deadlines ({@link nextDue}) arms again. `OrderedLogHost` sets it for a log on time.
   */
  onSchedule: (() => void) | null = null;

  private scheduled(): void {
    this.onSchedule?.();
  }

  /**
   * The next instant {@link tick} has work, on the monotonic clock, for a log on time (SPEC §8: the heartbeat "on a
   * deadline of its own"): a leader's next heartbeat, or the end of the lease its card advertised; anyone else's election
   * deadline. Null for a log driven by hand (its caller drives it) and for a suspended one (its resume says).
   */
  nextDue(): number | null {
    if (this.handPeriod !== null || this.suspended) {
      return null;
    }
    if (this.role === "LEADER") {
      let due = (this.lastHeartbeatAt ?? this.monotonic()) + HEARTBEAT_MILLIS;
      if (this.advertised !== null && this.advertised.term === this.term) {
        due = Math.min(due, this.advertised.issuedMono + this.advertised.span);
      }
      return due;
    }
    return this.electionResetAt + this.electionTimeoutMillis();
  }

  /**
   * The leader's lease guard (SPEC v0.1.36 §8; owner answer 2): a leader that sent no heartbeat for the minimum
   * election timeout, or whose advertised lease ran out, may have been replaced while it was wedged; it stands down
   * before it acts. Returns whether it stood down.
   */
  private guardLease(): boolean {
    if (this.role !== "LEADER") {
      return false;
    }
    const silent = this.lastHeartbeatAt !== null && this.monotonic() - this.lastHeartbeatAt > this.minElectionMillis();
    // The advertised lease's end on the monotonic clock (Java's armLeaseGuard): a wall step neither ends it early nor
    // stretches it.
    const lapsed = this.advertised !== null && this.advertised.term === this.term
      && this.monotonic() >= this.advertised.issuedMono + this.advertised.span;
    if (!silent && !lapsed) {
      return false;
    }
    this.role = "FOLLOWER";
    this.leaderHint = null;
    this.lastHeartbeatAt = null;
    this.advertised = null;
    this.resetElectionTimer();
    this.leaseStepDowns++;
    this.scheduled();
    return true;
  }

  /** Sends the heartbeat (an append) to every other member, and notes when. */
  private heartbeat(): void {
    for (const member of this.members) {
      if (member !== this.self) {
        this.send(member, this.appendFor(member));
      }
    }
    this.lastHeartbeatAt = this.monotonic();
    this.scheduled();
  }

  /** RaftLog.submit: appends when leading, forwards under the leader hint, or returns false. */
  async submit(command: Uint8Array): Promise<boolean> {
    this.guardLease();
    if (this.role === "LEADER") {
      const entry: LogEntry = { term: this.term, command };
      this.log.push(entry);
      await this.appendDurably(this.log.length, [entry]); // durable before any append carries it
      this.advanceCommit();
      this.broadcastAppends();
      this.applyCommitted();
      return true;
    }
    if (this.leaderHint !== null) {
      this.send(this.leaderHint, frame("clientSubmit", { command }));
      return true;
    }
    return false;
  }

  /** One tick of the driver: heartbeats when leading, the election timer otherwise. */
  async tick(): Promise<void> {
    await this.loaded;
    if (this.suspended) {
      return;
    }
    if (this.role === "LEADER" && !this.guardLease()) {
      // by hand, a heartbeat every tick; on time, one every HEARTBEAT_MILLIS whatever the driver's rate
      if (this.handPeriod !== null || this.lastHeartbeatAt === null
          || this.monotonic() - this.lastHeartbeatAt >= HEARTBEAT_MILLIS) {
        this.heartbeat();
      }
    } else if (this.role !== "LEADER") {
      this.electionElapsed++;
      if (this.electionDue()) {
        await this.startElection();
      }
    }
    this.applyCommitted();
  }

  private async onFrame(from: string, payload: Uint8Array): Promise<void> {
    await this.loaded;
    if (this.suspended) {
      return; // absent, as far as the others can tell
    }
    // HLC round seven, 2026-11-08: a frame decodes as Java's fromWire reads RaftMessages.Frame, under
    // its annex I schema and the canonical-bytes rule, or it is dropped
    const decoded = records.readRecord(payload, records.RAFT_FRAME);
    if (decoded === null) {
      return;
    }
    if (!this.members.includes(from)) {
      // ASF-005 and JS-V-05: a non-member may only submit, when permitted, within the rate.
      const submit = decoded["clientSubmit"] as Dict | null;
      const command = submit?.["command"];
      if (!(command instanceof Uint8Array) || !this.authorizer(from, "RAFT_CLIENT") || !this.clientBudgetAdmits(from)) {
        this.clientSubmitsRefused++;
        return;
      }
      this.clientSubmits++;
      await this.submit(command);
      return;
    }
    if (!this.authorizer(from, "RAFT_VOTER")) {
      return;
    }
    if (decoded["requestVote"]) {
      await this.onRequestVote(from, decoded["requestVote"] as Dict);
    } else if (decoded["voteReply"]) {
      await this.onVoteReply(from, decoded["voteReply"] as Dict);
    } else if (decoded["appendEntries"]) {
      await this.onAppendEntries(from, decoded["appendEntries"] as Dict);
    } else if (decoded["appendReply"]) {
      await this.onAppendReply(from, decoded["appendReply"] as Dict);
    } else if (decoded["clientSubmit"] && (decoded["clientSubmit"] as Dict)["command"] instanceof Uint8Array) {
      await this.submit((decoded["clientSubmit"] as Dict)["command"] as Uint8Array);
    }
    this.applyCommitted();
  }

  private clientBudgetAdmits(from: string): boolean {
    const second = Math.floor(this.clock() / 1000);
    let bucket = this.clientBudgets.get(from);
    if (bucket === undefined || bucket[0] !== second) {
      bucket = [second, 0];
      this.clientBudgets.set(from, bucket);
    }
    if (bucket[1] >= CLIENT_SUBMITS_PER_SECOND) {
      return false;
    }
    bucket[1]++;
    if (this.clientBudgets.size > 4096) {
      for (const [peer, b] of this.clientBudgets) {
        if (b[0] < second - 60) {
          this.clientBudgets.delete(peer);
        }
      }
    }
    return true;
  }

  private async onRequestVote(from: string, request: Dict): Promise<void> {
    const requestTerm = num(request["term"]);
    if (requestTerm > this.term) {
      await this.becomeFollower(requestTerm);
    }
    const lastLogTerm = this.lastLogTerm();
    const upToDate = num(request["lastLogTerm"]) > lastLogTerm
      || (num(request["lastLogTerm"]) === lastLogTerm && num(request["lastLogIndex"]) >= this.log.length);
    const candidate = String(request["candidate"]);
    const grant = requestTerm === this.term && upToDate && (this.votedFor === null || this.votedFor === candidate);
    if (grant) {
      this.votedFor = candidate;
      this.resetElectionTimer();
      this.scheduled();
      await this.saveTermVoteDurably(); // the vote is durable before the reply leaves
    }
    this.send(from, frame("voteReply", { term: this.term, granted: grant }));
  }

  private async onVoteReply(from: string, reply: Dict): Promise<void> {
    const replyTerm = num(reply["term"]);
    if (replyTerm > this.term) {
      await this.becomeFollower(replyTerm);
      return;
    }
    if (this.role !== "CANDIDATE" || replyTerm !== this.term || reply["granted"] !== true) {
      return;
    }
    if (this.votesGranted.has(from)) {
      return;
    }
    this.votesGranted.add(from);
    if (this.votesGranted.size > this.members.length / 2) {
      this.becomeLeader();
    }
  }

  /** A candidate holding a majority of votes takes the lead: indexes reset, appends sent (Java's becomeLeaderLocked). */
  private becomeLeader(): void {
    this.role = "LEADER";
    this.leaderHint = this.self;
    for (const member of this.members) {
      this.nextIndex.set(member, this.log.length + 1);
      this.matchIndex.set(member, 0);
    }
    this.matchIndex.set(this.self, this.log.length);
    this.advertised = null;
    this.heartbeat();
  }

  private async onAppendEntries(from: string, append: Dict): Promise<void> {
    const appendTerm = num(append["term"]);
    if (appendTerm > this.term || (appendTerm === this.term && this.role !== "FOLLOWER")) {
      await this.becomeFollower(appendTerm);
    }
    if (appendTerm < this.term) {
      this.send(from, frame("appendReply", { term: this.term, follower: this.self, success: false, matchIndex: 0 }));
      return;
    }
    this.leaderHint = String(append["leader"]);
    this.resetElectionTimer();
    this.scheduled();
    const prevLogIndex = num(append["prevLogIndex"]);
    const prevMatches = prevLogIndex === 0
      || (prevLogIndex <= this.log.length && this.log[prevLogIndex - 1].term === num(append["prevLogTerm"]));
    if (!prevMatches) {
      this.send(from, frame("appendReply", { term: this.term, follower: this.self, success: false, matchIndex: 0 }));
      return;
    }
    let index = prevLogIndex;
    const entries = (append["entries"] as Dict[] | undefined) ?? [];
    let firstChange = -1;
    const incoming: LogEntry[] = [];
    for (const raw of entries) {
      index++;
      const entry: LogEntry = { term: num(raw["term"]), command: raw["command"] as Uint8Array };
      if (index <= this.log.length) {
        if (this.log[index - 1].term !== entry.term) {
          this.log.length = index - 1;
          this.log.push(entry);
          if (firstChange < 0) {
            firstChange = index;
          }
          incoming.push(entry);
        }
      } else {
        this.log.push(entry);
        if (firstChange < 0) {
          firstChange = index;
        }
        incoming.push(entry);
      }
    }
    if (firstChange > 0) {
      await this.appendDurably(firstChange, this.log.slice(firstChange - 1)); // durable before the ack
    }
    this.commitIndex = Math.max(this.commitIndex, Math.min(num(append["leaderCommit"]), this.log.length));
    this.send(from, frame("appendReply", { term: this.term, follower: this.self, success: true, matchIndex: index }));
  }

  private async onAppendReply(from: string, reply: Dict): Promise<void> {
    const replyTerm = num(reply["term"]);
    if (replyTerm > this.term) {
      await this.becomeFollower(replyTerm);
      return;
    }
    if (this.role !== "LEADER" || replyTerm !== this.term) {
      return;
    }
    // The follower identity is the authenticated frame sender; the reply's own field is payload (ASF-005).
    if (reply["success"] === true) {
      this.matchIndex.set(from, num(reply["matchIndex"]));
      this.nextIndex.set(from, num(reply["matchIndex"]) + 1);
      this.advanceCommit();
    } else {
      this.nextIndex.set(from, Math.max(1, (this.nextIndex.get(from) ?? 1) - 1));
    }
  }

  private async startElection(): Promise<void> {
    this.role = "CANDIDATE";
    this.term++;
    this.votedFor = this.self;
    this.votesGranted.clear();
    this.votesGranted.add(this.self);
    this.electionTimeout = this.newElectionTimeout();
    this.resetElectionTimer();
    this.scheduled();
    await this.saveTermVoteDurably(); // the candidacy is durable before any request leaves
    // A candidate whose own vote is already a majority (a one-member log) wins at once: no reply will ever arrive
    // to count, and without this it would stand for election every timeout and never lead.
    if (this.votesGranted.size > this.members.length / 2) {
      this.becomeLeader();
      return;
    }
    const request = frame("requestVote", { term: this.term, candidate: this.self, lastLogIndex: this.log.length,
      lastLogTerm: this.lastLogTerm() });
    for (const member of this.members) {
      if (member !== this.self) {
        this.send(member, request);
      }
    }
  }

  private async becomeFollower(newTerm: number): Promise<void> {
    let changed = false;
    if (newTerm > this.term) {
      this.term = newTerm;
      this.votedFor = null;
      changed = true;
    }
    this.role = "FOLLOWER";
    this.lastHeartbeatAt = null;
    this.votesGranted.clear();
    this.electionTimeout = this.newElectionTimeout();
    this.resetElectionTimer();
    this.scheduled();
    if (changed) {
      await this.saveTermVoteDurably();
    }
  }

  private appendFor(member: string): Uint8Array {
    const next = this.nextIndex.get(member) ?? this.log.length + 1;
    const prevIndex = next - 1;
    const prevTerm = prevIndex === 0 ? 0 : this.log[prevIndex - 1].term;
    const entries = this.log.slice(prevIndex).map((e) => ({ term: e.term, command: e.command }));
    return frame("appendEntries", { term: this.term, leader: this.self, prevLogIndex: prevIndex, prevLogTerm: prevTerm,
      entries, leaderCommit: this.commitIndex });
  }

  private broadcastAppends(): void {
    if (this.role !== "LEADER") {
      return;
    }
    for (const member of this.members) {
      if (member !== this.self) {
        this.send(member, this.appendFor(member));
      }
    }
  }

  private advanceCommit(): void {
    if (this.guardLease()) {
      return; // a leader past its lease commits nothing: a newer leader may already have
    }
    this.matchIndex.set(this.self, this.log.length);
    for (let candidate = this.log.length; candidate > this.commitIndex; candidate--) {
      if (this.log[candidate - 1].term !== this.term) {
        continue;
      }
      let votes = 0;
      for (const member of this.members) {
        if ((this.matchIndex.get(member) ?? 0) >= candidate) {
          votes++;
        }
      }
      if (votes > this.members.length / 2) {
        this.commitIndex = candidate;
        break;
      }
    }
  }

  private applyCommitted(): void {
    while (this.lastApplied < this.commitIndex) {
      this.lastApplied++;
      const entry = this.log[this.lastApplied - 1];
      try {
        this.applied(entry.command, this.lastApplied);
      } catch {
        // a listener's failure never stops the log
      }
    }
  }

  private lastLogTerm(): number {
    return this.log.length === 0 ? 0 : this.log[this.log.length - 1].term;
  }

  private newElectionTimeout(): number {
    return 5 + Math.floor(this.random() * 5);
  }

  private send(to: string, payload: Uint8Array): void {
    this.pipes.send(to, payload);
  }

  /** Chains a durable write; a write that fails leaves the log a follower with the write's state unchanged. */
  private saveTermVoteDurably(): Promise<void> {
    const term = this.term;
    const votedFor = this.votedFor;
    this.durable = this.durable.then(() => this.store.saveTermVote(term, votedFor));
    return this.durable;
  }

  private appendDurably(fromIndex: number, entries: LogEntry[]): Promise<void> {
    this.durable = this.durable.then(() => this.store.append(fromIndex, entries));
    return this.durable;
  }
}

/** The wire name of a frame kind, for diagnostics. */
export function kindOf(payload: Uint8Array): string | null {
  try {
    const decoded = loads(payload) as Dict;
    for (const kind of ["requestVote", "voteReply", "appendEntries", "appendReply", "clientSubmit"]) {
      if (decoded[kind]) {
        return kind;
      }
    }
  } catch {
    // not a frame
  }
  return null;
}

