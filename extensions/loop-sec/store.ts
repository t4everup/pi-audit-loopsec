/**
 * pi-audit-loopsec — extensions/loop-sec/store.ts
 *
 * Append-only JSONL persistence for the hypothesis tree.
 *
 * -----------------------------------------------------------------------
 * Why append-only, and what is deliberately NOT used
 * -----------------------------------------------------------------------
 *
 * This extension must work on a non-NTFS Windows volume (exFAT). exFAT has no
 * journal and a documented history of returning EISDIR / EPERM on the
 * link-and-rename dance that "atomic write" libraries use, so the store
 * NEVER:
 *
 *   - creates a hard link (`fs.linkSync`) — the observed EISDIR source;
 *   - writes a temp file and renames over the target (`fs.renameSync`);
 *   - opens the log once and keeps the descriptor.
 *
 * It ONLY calls `mkdirSync` and `appendFileSync` with the default `"a"` flag,
 * which is a single O_APPEND write per record on a descriptor that is opened
 * and closed by the call. No rename, no link, no long-held lock — so there is
 * nothing for a non-journaling filesystem to fail on.
 *
 * The cost of giving up atomic replacement is that a crash can tear the LAST
 * line. That is handled rather than hoped away:
 *
 *   - every record is one JSON object terminated by exactly one `\n`;
 *   - a file whose last byte is not `\n` has a torn tail, which the reader
 *     detects precisely (not by "JSON.parse failed", which would also swallow
 *     real corruption) and skips;
 *   - the torn line is reported as `tornLines` so the UI can say so.
 *
 * Recovery is therefore "read the log and fold it", and it is correct after a
 * crash at ANY byte offset: everything up to the last complete newline is
 * intact and already durable.
 *
 * -----------------------------------------------------------------------
 * Compaction without rewriting
 * -----------------------------------------------------------------------
 *
 * A long audit appends one record per status change, so the log grows without
 * bound. The usual answer (rewrite the file with only the latest record per
 * node) requires a temp file + rename, which is exactly what this module
 * cannot do.
 *
 * Instead `compact()` APPENDS a `snapshot` record containing the fully folded
 * state. The reader starts from the newest snapshot and folds only the events
 * after it, so read cost is bounded while the file stays append-only. The
 * file grows monotonically — that is the accepted trade for correctness on a
 * filesystem with no journal, and the snapshots are small relative to the
 * events they subsume (one record per node instead of one per touch).
 */

import { createHash, randomUUID } from "node:crypto";
import { readLogTail, readRunCheckpoint, writeRunProjection } from "./runProjection.js";
import * as fs from "node:fs";
import * as path from "node:path";

import {
  type AttackVector,
  type AuditLoopState,
  type AuditTask,
  type AuditProposalReview,
  type CombinationKind,
  type CompletionContract,
  type ConsolidationRecord,
  type ConsolidationTrigger,
  type Evidence,
  type FalsificationOverride,
  type RefutationAttempt,
  type Hypothesis,
  type HypothesisStatus,
  type NodeKind,
  type OperatorNote,
  type ReconSegment,
  type RoundKind,
  type RoundRecord,
  type SecFinding,
  type SecFindingPatch,
  type SecObservation,
  type SecLoopDeep,
  type SecGoal,
  type SecConstraint,
  type SecFindingStep,
  type SecSurface,
  type SecClearedClass,
  type SecResearch,
  type SecSurfaceKind,
  type SecSurfacePatch,
  type SecSurfaceStatus,
  type SecVerification,
  type SegmentRecord,
  type SelectionRecord,
  type Severity,
  type TreeSnapshot,
  type VerificationRecord,
  COMBINATION_KINDS,
  NODE_KINDS,
  ROUND_KINDS,
  SEC_SURFACE_KINDS,
  normalizeSurfaceCategories,
  SEVERITIES,
  isVerdict,
  verdictOf,
} from "./types.js";

// -----------------------------------------------------------------
// Paths
// -----------------------------------------------------------------

/**
 * State directory name, relative to the audited project root.
 *
 * TWO directories, one per mode. `/goal` and `/loop` keep `.pi-hypothesis` — the
 * hypothesis tree, its reports and its settings live there, and every project that
 * ever ran them keeps reading that path. `/loopsec` gets its own `.pi-loopsec`: the
 * two modes keep different records (a tree of assertions vs a list of findings),
 * they can be run against the SAME project, and sharing one directory made the
 * sec run's events land in a log whose name describes the other mode.
 */
export const STATE_DIR_NAME = ".pi-hypothesis";
export const SEC_STATE_DIR_NAME = ".pi-loopsec";
export const TREE_LOG_NAME = "tree.jsonl";

/**
 * How many scheduling decisions the folded snapshot keeps.
 *
 * The scheduler needs the last few selections to compute the descent run, the
 * same-node run, and the category window. It does NOT need the whole history:
 * the unbounded facts (per-node selection counts and last-selected rounds) are
 * stored on the nodes themselves. Bounding this keeps the snapshot small
 * enough that compaction stays cheap.
 */
export const HISTORY_WINDOW = 50;

/** How many consolidation passes the folded snapshot keeps. Each record is
 * small and carries at most a handful of pair keys, so this is generous. */
export const CONSOLIDATION_HISTORY_WINDOW = 200;

/**
 * How many observations the folded snapshot keeps.
 *
 * Larger than the round window because recall is only useful if it reaches back — but still bounded, so
 * a very long run cannot make the fold grow without limit. Older observations leave the SNAPSHOT and
 * stay in the log; `sec_recall` searches the snapshot, which is the documented limit.
 */
export const SEC_OBSERVATION_WINDOW = 2000;

/** How many round records the folded snapshot keeps. */
export const ROUND_HISTORY_WINDOW = 100;

/** How many segment-outcome records the folded snapshot keeps. */
export const SEGMENT_HISTORY_WINDOW = 200;

export function treeDir(projectRoot: string): string {
  return path.join(projectRoot, STATE_DIR_NAME);
}

export function treeLogPath(projectRoot: string): string {
  return path.join(treeDir(projectRoot), TREE_LOG_NAME);
}

// -----------------------------------------------------------------
// RUNS — several audits in one project, each in its own directory
// -----------------------------------------------------------------
//
// The first design had ONE run per project. That was a correctness property, not a preference: the
// eight tools only ever see `ctx.cwd`, so they resolve "which run am I writing to" from a single
// pointer, and two live runs would have written into each other's log.
//
// The operator needs what a real hunt needs: keep the pre-auth sweep running WHILE a second audit
// chases something the first one surfaced. So the pointer became TURN-SCOPED rather than
// project-scoped — a round claims a run for the duration of its turn, and is released when the round
// settles. The tools did not change at all: they still ask `secStateDir()`, which now answers "the run
// this turn belongs to", and the answer is unambiguous because only one turn is ever in flight.

/** The subdirectory every named run lives in, relative to `.pi-loopsec`. */
export const RUNS_DIR_NAME = "runs";

/**
 * The pointer file. Holds TWO claims, and `secStateDir` prefers the turn one.
 *
 *   turn    — written when a brief is dispatched, released when the round settles. This is what makes
 *             a tool call inside a round land in the RIGHT run's log, and it is why several runs can
 *             advance in rotation without any of them needing to know about the others.
 *   current — what a COMMAND typed by the operator means when no round is in flight (`report`,
 *             `status`, `note`). Set by `deep`/`use`, and by starting a run.
 *
 * Storing both in one file is what allows the release to be a restore: clearing the turn claim must
 * put the operator's own choice back, not leave the project pointing at nothing.
 */
export const ACTIVE_RUN_NAME = "active.json";

/** The legacy single-run directory. It predates `runs/` and is never migrated (no rename, no move). */
export const LEGACY_RUN_SLUG = "main";

export interface RunRef {
  /** The directory, relative to `.pi-loopsec`. `"."` is the legacy root run. */
  dir: string;
  /** The run's short name, e.g. `sec001-认证前挖掘`. Shown by `ls` and accepted by `use`. */
  run: string;
  /** Where it came from, for `status` to explain itself: `deep F-0008`. */
  label?: string;
  at?: string;
}

export interface ActiveRun {
  /** The effective claim — `turn` when a round is in flight, else `current`. */
  dir: string;
  run: string;
  label?: string;
  at?: string;
  /** Which claim answered. Useful for `status` and for the tests. */
  claim?: "turn" | "current";
  /** The round the claim was written for, when it is a turn claim. */
  round?: number;
}

export function secBaseDir(projectRoot: string): string {
  return path.join(projectRoot, SEC_STATE_DIR_NAME);
}

export function runsDir(projectRoot: string): string {
  return path.join(secBaseDir(projectRoot), RUNS_DIR_NAME);
}

export function activeRunPath(projectRoot: string): string {
  return path.join(secBaseDir(projectRoot), ACTIVE_RUN_NAME);
}

/**
 * Resolve a run directory to a real path INSIDE `.pi-loopsec`, or null.
 *
 * THE POINTER FILE LIVES IN THE AUDITED PROJECT, so it is attacker-influenced in the only sense that
 * matters here: a repository can ship a `.pi-loopsec/active.json` pointing at `../../..`, and the next
 * write would land outside the project. An audit tool that can be steered by the thing it is auditing
 * is worse than a useless one, so an absolute path or a `..` escape is refused rather than normalised.
 *
 * `.` IS allowed, and only for the legacy root run: its directory predates `runs/`, and moving it
 * would need a rename — which this module forbids everywhere for the non-NTFS reason.
 */
export function resolveRunDir(projectRoot: string, dir: string): string | null {
  if (typeof dir !== "string") return null;
  const trimmed = dir.trim();
  if (trimmed === "" || path.isAbsolute(trimmed)) return null;
  const base = path.resolve(secBaseDir(projectRoot));
  if (trimmed === ".") return base;
  const target = path.resolve(base, trimmed);
  const rel = path.relative(base, target);
  if (rel === "" || rel.startsWith("..") || path.isAbsolute(rel)) return null;
  return target;
}

/** Kept for the callers that already used it (`loadSecIn`, `setActiveRun`). */
function resolveActiveDir(projectRoot: string, dir: string): string | null {
  return resolveRunDir(projectRoot, dir);
}

/**
 * A name a human can point at: `sec001-认证前挖掘`.
 *
 * Numbered so the ORDER runs were created in is visible, and because two runs on the same objective
 * would otherwise collide. CJK is KEPT — the operator's objectives are Chinese, and transliterating
 * them into an ascii slug would produce `sec001-` and nothing else for most of them.
 *
 * What is stripped is what a path cannot hold, plus control characters: `/ \ : * ? " < > |` and
 * anything below 0x20. Separators are collapsed so `a  b` and `a - b` do not both become
 * indistinguishable names.
 */
export function slugifyRunName(objective: string): string {
  const cleaned = (objective ?? "")
    .replace(/[/\\:*?"<>|\u0000-\u001f]/g, " ")
    .replace(/\s+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^[-.]+|[-.]+$/g, "")
    // 40 is a filesystem-safe length that still holds a readable Chinese objective; longer gets a
    // stable prefix rather than a truncation that could collide with another run's prefix.
    .slice(0, 40)
    .replace(/[-.]+$/g, "");
  return cleaned || "run";
}

/** The next free `secNNN-<slug>` in this project. */
export function nextRunName(projectRoot: string, objective: string): string {
  let max = 0;
  for (const run of listRuns(projectRoot)) {
    const m = /^sec(\d{3})-/.exec(run.run);
    if (m) max = Math.max(max, Number(m[1]));
  }
  const n = String(max + 1).padStart(3, "0");
  return `sec${n}-${slugifyRunName(objective)}`;
}

/** A run as `ls` shows it: what it is, how far it got, and whether it is live. */
export interface RunInfo extends RunRef {
  exists: boolean;
  /** `running` / `paused` / `stopped` / `complete`, or absent when the directory holds no run yet. */
  status?: string;
  round?: number;
  maxRounds?: number;
  objective?: string;
  findings?: number;
  surfaces?: number;
  /** Set for a run opened by `deep`. */
  deepOf?: string;
  updatedAt?: string;
}

/**
 * Every run in this project, in the order they were created.
 *
 * Discovered by SCANNING, not from a registry file: a registry is one more thing that can drift from
 * the directories it describes, and a directory that exists but is missing from the registry is a run
 * the operator can see with their own eyes and the tool cannot. Numbering comes from the name, so the
 * order is stable across restarts.
 */
export function listRuns(projectRoot: string): RunInfo[] {
  const runs: RunInfo[] = [];
  const base = secBaseDir(projectRoot);
  // The legacy root run first, so `ls` reads chronologically: it is always the oldest.
  try {
    if (fs.existsSync(path.join(base, TREE_LOG_NAME))) {
      runs.push(describeRun(projectRoot, { dir: ".", run: LEGACY_RUN_SLUG }));
    }
  } catch {
    /* unreadable base — no runs is the honest answer */
  }
  const dir = runsDir(projectRoot);
  let entries: string[] = [];
  try {
    if (fs.existsSync(dir)) {
      entries = fs
        .readdirSync(dir, { withFileTypes: true })
        .filter((e) => e.isDirectory())
        .map((e) => e.name)
        .sort();
    }
  } catch {
    entries = [];
  }
  for (const name of entries) {
    runs.push(describeRun(projectRoot, { dir: `${RUNS_DIR_NAME}/${name}`, run: name }));
  }
  return runs;
}

function describeRun(projectRoot: string, ref: RunRef): RunInfo {
  const resolved = resolveRunDir(projectRoot, ref.dir);
  if (!resolved || !fs.existsSync(resolved)) return { ...ref, exists: false };
  const loaded = loadFrom(path.join(resolved, TREE_LOG_NAME));
  const loop = loaded.snapshot.loop;
  return {
    ...ref,
    exists: true,
    ...(loop?.status ? { status: loop.status } : {}),
    ...(loop ? { round: loop.round } : {}),
    ...(loop ? { maxRounds: loop.maxRounds } : {}),
    ...(loop?.objective ? { objective: loop.objective } : {}),
    ...(loop?.deep ? { deepOf: loop.deep.findingId } : {}),
    ...(loop?.updatedAt ? { updatedAt: loop.updatedAt } : {}),
    findings: loaded.snapshot.findings.length,
    surfaces: loaded.snapshot.surfaces.length,
  };
}

/** Find a run by its directory, its slug, or a unique prefix of either. */
export function findRun(projectRoot: string, needle: string): RunInfo | null {
  const want = (needle ?? "").trim().toLowerCase();
  if (!want) return null;
  const runs = listRuns(projectRoot);
  const exact = runs.filter((r) => r.run.toLowerCase() === want || r.dir.toLowerCase() === want);
  if (exact.length === 1) return exact[0]!;
  const prefixed = runs.filter((r) => r.run.toLowerCase().startsWith(want) || r.dir.toLowerCase().startsWith(want));
  return prefixed.length === 1 ? prefixed[0]! : null;
}

interface ClaimsFile {
  current?: RunRef;
  turn?: RunRef & { round?: number };
}

function readClaims(projectRoot: string): ClaimsFile | null {
  const file = activeRunPath(projectRoot);
  let raw: string;
  try {
    if (!fs.existsSync(file)) return null;
    raw = fs.readFileSync(file, "utf-8");
  } catch {
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const o = parsed as Record<string, unknown>;
  const ref = (v: unknown): RunRef | undefined => {
    if (!v || typeof v !== "object") return undefined;
    const p = v as Record<string, unknown>;
    const dir = typeof p.dir === "string" ? p.dir.trim() : "";
    if (!dir) return undefined;
    return {
      dir,
      run: typeof p.run === "string" && p.run ? p.run : dir,
      ...(typeof p.label === "string" && p.label ? { label: p.label } : {}),
      ...(typeof p.at === "string" && p.at ? { at: p.at } : {}),
    };
  };
  // THE OLD FORMAT IS A `current` CLAIM. A project that ran the previous version has
  // `{dir, label, at}` at the top level; reading it as anything else would strand its run.
  const legacy = ref(parsed);
  const current = ref(o.current) ?? legacy;
  const turnRef = ref(o.turn);
  const turn =
    turnRef && typeof (o.turn as Record<string, unknown>).round === "number"
      ? { ...turnRef, round: Math.max(0, Math.floor((o.turn as Record<string, unknown>).round as number)) }
      : turnRef;
  return {
    ...(current ? { current } : {}),
    ...(turn ? { turn } : {}),
  };
}

function writeClaims(projectRoot: string, claims: ClaimsFile): boolean {
  const file = activeRunPath(projectRoot);
  try {
    fs.mkdirSync(secBaseDir(projectRoot), { recursive: true });
    fs.writeFileSync(file, JSON.stringify({ ...claims, at: nowIso() }, null, 2) + "\n", "utf-8");
    return true;
  } catch {
    return false;
  }
}

/**
 * The effective run, if it is well-formed AND its directory exists.
 *
 * The existence check is what makes a stale claim harmless: a run whose directory was deleted (or
 * removed by hand) falls through to the next claim instead of silently writing into a directory
 * nobody reads.
 */
export function readActiveRun(projectRoot: string): ActiveRun | null {
  const claims = readClaims(projectRoot);
  if (!claims) return null;
  for (const claim of ["turn", "current"] as const) {
    const ref = claims[claim];
    if (!ref) continue;
    const resolved = resolveRunDir(projectRoot, ref.dir);
    if (!resolved || !fs.existsSync(resolved)) continue;
    return {
      dir: ref.dir,
      run: ref.run,
      claim,
      ...(ref.label ? { label: ref.label } : {}),
      ...(ref.at ? { at: ref.at } : {}),
      ...("round" in ref && typeof ref.round === "number" ? { round: ref.round } : {}),
    };
  }
  return null;
}

/**
 * Claim a run for the OPERATOR'S next command (the `current` slot).
 *
 * `null` clears the slot without deleting the file: nothing in a state directory is removed by this
 * module, and an absent `current` already means "whichever run answers" — so deleting bought nothing
 * and cost a destructive operation on the audit record.
 */
export function setActiveRun(projectRoot: string, run: RunRef | null): { ok: boolean; errors: string[] } {
  const claims = readClaims(projectRoot) ?? {};
  const { current: _drop, ...rest } = claims;
  void _drop;
  if (run === null) {
    if (!readClaims(projectRoot)) return { ok: true, errors: [] };
    return writeClaims(projectRoot, rest)
      ? { ok: true, errors: [] }
      : { ok: false, errors: [`could not write ${ACTIVE_RUN_NAME}`] };
  }
  const resolved = resolveRunDir(projectRoot, run.dir);
  if (!resolved) {
    return { ok: false, errors: [`run dir must be a relative path inside ${SEC_STATE_DIR_NAME}: "${run.dir}"`] };
  }
  if (!fs.existsSync(resolved)) return { ok: false, errors: [`run dir does not exist: ${run.dir}`] };
  return writeClaims(projectRoot, { ...rest, current: { ...run, at: run.at ?? nowIso() } })
    ? { ok: true, errors: [] }
    : { ok: false, errors: [`could not write ${ACTIVE_RUN_NAME}`] };
}

/**
 * The OPERATOR'S claim only — what a typed command means, ignoring any in-flight round.
 *
 * `readActiveRun` prefers the turn claim, which is right for PATH RESOLUTION (a tool call inside a
 * round must write to the run that round belongs to) and wrong for TELLING THE OPERATOR what a control
 * verb acted on: after `use sec001`, a `pause` during sec002's round pauses sec002, and without this
 * distinction the message cannot say so.
 */
export function readCurrentClaim(projectRoot: string): RunRef | null {
  const claims = readClaims(projectRoot);
  if (!claims?.current) return null;
  const resolved = resolveRunDir(projectRoot, claims.current.dir);
  if (!resolved || !fs.existsSync(resolved)) return null;
  return claims.current;
}

/**
 * Claim a run for the round that is about to be sent.
 *
 * This is the whole reason several runs can advance in rotation: a tool called during the turn that
 * follows resolves here, so its writes land in the run it belongs to without the tool knowing that
 * more than one run exists.
 */
export function claimTurn(
  projectRoot: string,
  run: RunRef,
  round: number,
): { ok: boolean; errors: string[] } {
  const claims = readClaims(projectRoot) ?? {};
  const resolved = resolveRunDir(projectRoot, run.dir);
  if (!resolved || !fs.existsSync(resolved)) {
    return { ok: false, errors: [`run dir does not exist: ${run.dir}`] };
  }
  return writeClaims(projectRoot, {
    ...claims,
    turn: { ...run, round: Math.max(0, Math.floor(round)), at: nowIso() },
  })
    ? { ok: true, errors: [] }
    : { ok: false, errors: [`could not write ${ACTIVE_RUN_NAME}`] };
}

/**
 * Release the turn claim, putting the operator's own choice back.
 *
 * Called when a round settles — INCLUDING when it settles badly (a send failure, a cancelled turn).
 * A claim that is never released is worse than no claim at all: every later command would resolve to a
 * run whose round nobody is working on, and the operator's `use` would appear to have been ignored.
 */
export function releaseTurnClaim(projectRoot: string, runDir?: string): { ok: boolean; errors: string[] } {
  const claims = readClaims(projectRoot);
  if (!claims || !claims.turn) return { ok: true, errors: [] };
  if (runDir !== undefined && claims.turn.dir !== runDir) return { ok: true, errors: [] };
  const { turn: _drop, ...rest } = claims;
  void _drop;
  return writeClaims(projectRoot, rest)
    ? { ok: true, errors: [] }
    : { ok: false, errors: [`could not write ${ACTIVE_RUN_NAME}`] };
}

/**
 * Is a round in flight anywhere in this project? The driver uses it as the anti-stacking fence.
 *
 * A CLAIM IS ONLY LIVE IF THE RUN IT NAMES IS ACTUALLY WAITING FOR IT. The claim records a round
 * number, and the run's own `awaitingRound` is the authority on whether that round is in flight —
 * which makes this an exact staleness rule rather than a timeout: a claim written for round 7 whose
 * run has already settled or been stopped is provably dead, and treating it as live would brick the
 * project (every command would resolve to it, and `use` refuses while a claim exists).
 *
 * The dead claim is RELEASED, not merely ignored, so the next read does not have to reason about it.
 */
export function readTurnClaim(projectRoot: string): (RunRef & { round?: number }) | null {
  const claims = readClaims(projectRoot);
  if (!claims?.turn) return null;
  const resolved = resolveRunDir(projectRoot, claims.turn.dir);
  if (!resolved || !fs.existsSync(resolved)) return null;
  const loop = loadFrom(path.join(resolved, TREE_LOG_NAME)).snapshot.loop;
  const fenced = loop?.awaitingRound ?? null;
  if (fenced === null || (claims.turn.round !== undefined && fenced !== claims.turn.round)) {
    releaseTurnClaim(projectRoot);
    return null;
  }
  return claims.turn;
}

/**
 * The `/loopsec` state directory and its event log. Same file format, same
 * append-only rules — a different directory, because it is a different record.
 *
 * Resolution order, and each step exists for a reason:
 *   1. the TURN claim — the round being worked right now;
 *   2. the operator's CURRENT claim — what a typed command means;
 *   3. the SINGLE runnable run, if there is exactly one (so a project that has one run needs no
 *      pointer at all, which is every project that ever ran this tool before `runs/` existed);
 *   4. `.pi-loopsec` itself, so a first `start` has somewhere to write before a run is named.
 *
 * Step 3 is what keeps the old behaviour for the old layout: one run, no pointer, path unchanged.
 */
export function secStateDir(projectRoot: string): string {
  const active = readActiveRun(projectRoot);
  if (active) {
    const resolved = resolveRunDir(projectRoot, active.dir);
    if (resolved) return resolved;
  }
  const runs = listRuns(projectRoot).filter((r) => r.exists);
  if (runs.length === 1) {
    const only = resolveRunDir(projectRoot, runs[0]!.dir);
    if (only) return only;
  }
  return secBaseDir(projectRoot);
}

export function secTreeLogPath(projectRoot: string): string {
  return path.join(secStateDir(projectRoot), TREE_LOG_NAME);
}

// -----------------------------------------------------------------
// Event shapes
// -----------------------------------------------------------------

/** A snapshot's payload — everything needed to reconstruct state without the
 * events it subsumes. */
export interface SnapshotPayload {
  treeId: string;
  objective: string;
  rootId: string;
  nodes: Hypothesis[];
  maxNodeSeq: number;
  rounds: number;
  compactions: number;
  /** Bounded scheduling history, oldest first. */
  selections: SelectionRecord[];
  /** Bounded consolidation history, oldest first. */
  consolidations: ConsolidationRecord[];
  /** The audit loop, or null. */
  loop: AuditLoopState | null;
  /** Bounded round history, oldest first. */
  roundRecords: RoundRecord[];
  /** Operator input, oldest first. Never windowed — see pushNote in foldEvents. */
  notes?: OperatorNote[];
  /** The chunked recon note. */
  segments: ReconSegment[];
  /** Bounded segment outcomes, oldest first. */
  segmentRecords: SegmentRecord[];
  /** ISO timestamp of the newest recon submission. */
  reconAt: string | null;
  /** `/loopSEC` findings, oldest first. */
  findings?: SecFinding[];
  /** The `/loopSEC` attack surface, oldest first. */
  surfaces?: SecSurface[];
  /** Bounded observations survive snapshots and SQLite checkpoint replay. */
  observations?: SecObservation[];
  /** The `/loopSEC` recon note, or null. */
  secNote?: string | null;
  auditTasks?: AuditTask[];
  proposalReviews?: AuditProposalReview[];
}

export type TreeEvent =
  | { type: "tree_created"; at: string; treeId: string; objective: string }
  | { type: "node_added"; at: string; node: Hypothesis }
  | { type: "node_updated"; at: string; id: string; patch: NodePatch }
  /** What a verification run concluded. Latest wins; see Hypothesis.lastVerification. */
  | { type: "verification_recorded"; at: string; id: string; record: VerificationRecord }
  | { type: "round_recorded"; at: string; round: number }
  | { type: "selection_recorded"; at: string; record: SelectionRecord }
  | { type: "consolidation_recorded"; at: string; record: ConsolidationRecord }
  /** Latest wins. `loop: null` clears it (a wipe, or a completed `/goal`). */
  | { type: "loop_updated"; at: string; loop: AuditLoopState | null }
  /** Operator input handed to a running audit. Append-only, like everything else. */
  | { type: "operator_note_recorded"; at: string; note: OperatorNote }
  /** A note went into a brief. Recorded, not inferred — see OperatorNote. */
  | { type: "operator_note_delivered"; at: string; id: string; round: number }
  | { type: "round_detail"; at: string; record: RoundRecord }
  /**
   * The recon note, already chunked.
   *
   * The SEGMENTS travel with the event rather than being recomputed from the
   * note at read time, because a segment id is content+position derived: a
   * reader that re-chunked a note the model had since edited would silently
   * un-cover segments that were already processed.
   */
  | { type: "recon_submitted"; at: string; note: string; segments: ReconSegment[] }
  /**
   * A `/loopSEC` finding.
   *
   * Append-only like everything else, and NOT windowed: a finding is the only
   * record of what the run produced, so dropping an old one to save space would
   * silently shrink the deliverable.
   */
  | { type: "finding_recorded"; at: string; finding: SecFinding }
  | { type: "finding_updated"; at: string; id: string; patch: SecFindingPatch }
  /** The `/loopSEC` recon note. Latest wins. */
  | { type: "sec_recon_submitted"; at: string; note: string }
  /**
   * The research memory, appended every time it is updated.
   *
   * Its own event rather than a rewrite of `loop_updated` for one reason: the DIRECTION HISTORY. A run that
   * changed direction three times should be able to show that it did, and "latest loop state wins" erases it.
   */
  | { type: "research_updated"; at: string; research: SecResearch }
  /** A `/goalsec` goal: a final verifiable result. Append-only. */
  | { type: "goal_recorded"; at: string; goal: SecGoal }
  /** Latest wins, keyed by id — abandoning a goal is a decision, not an appended fact. */
  | { type: "goal_updated"; at: string; id: string; goal: SecGoal }
  /** An operation constraint the objective declared. Append-only. */
  | { type: "constraint_recorded"; at: string; constraint: SecConstraint }
  /** What a round OBSERVED. Append-only; searchable from later rounds with `sec_recall`. */
  | { type: "observation_recorded"; at: string; observation: SecObservation }
  /** One item on the `/loopSEC` attack surface. Append-only, never windowed. */
  | { type: "surface_recorded"; at: string; surface: SecSurface }
  | { type: "surface_updated"; at: string; id: string; patch: SecSurfacePatch }
  | { type: "audit_task_recorded"; at: string; task: AuditTask }
  | { type: "audit_task_updated"; at: string; task: AuditTask }
  | { type: "audit_proposal_reviewed"; at: string; review: AuditProposalReview }
  | { type: "segment_recorded"; at: string; record: SegmentRecord }
  | { type: "snapshot"; at: string; snapshot: SnapshotPayload };

/**
 * The fields a node update may change.
 *
 * `id`, `createdAt`, `depth` and `parentId` are absent on purpose:
 *   - `id` is identity;
 *   - `createdAt` is history;
 *   - `depth` is derived (a reparent must recompute it for the whole subtree,
 *     which is a tree operation, not a field patch);
 *   - `parentId` moves a subtree, which is also a tree operation.
 * Reparenting is stage-2 work (`tree.moveSubtree`); until it exists, refusing
 * the field here is better than accepting a patch that would silently make
 * `depth` a lie.
 */
export interface NodePatch {
  description?: string;
  category?: string;
  status?: HypothesisStatus;
  evidence?: Evidence[];
  lastTouchedAt?: string;
  score?: number;
  spawnedFrom?: string[];
  /** Gate ids. See Hypothesis.requires. */
  requires?: string[];
  /** See Hypothesis.falsificationOverride. */
  refutation?: RefutationAttempt;
  falsificationOverride?: FalsificationOverride;
  roundIntroduced?: number;
  timesSelected?: number;
  lastSelectedRound?: number | null;
  combinationKind?: CombinationKind;
  attackVector?: AttackVector;
  segmentId?: string;
  challengedRound?: number | null;
  pursueSpent?: number;
  severity?: Severity;
  statusReason?: string;
}

// -----------------------------------------------------------------
// Serialization
// -----------------------------------------------------------------

/** One record = one JSON object + exactly one newline. */
export function serializeEvent(event: TreeEvent): string {
  return JSON.stringify(event) + "\n";
}

/**
 * Parse a log's text into events, reporting the exact number of lines that
 * could not be used.
 *
 * `torn` counts a final line that has no terminating newline — a crash
 * artifact. `malformed` counts complete lines that are not valid event
 * objects — real corruption. They are counted separately because the
 * responses differ: a torn tail is expected and harmless, corruption is a
 * reason to stop and tell the user.
 */
export function parseEvents(text: string): {
  events: TreeEvent[];
  torn: number;
  malformed: number;
  unknown: number;
} {
  const events: TreeEvent[] = [];
  let torn = 0;
  let malformed = 0;
  let unknown = 0;
  if (!text) return { events, torn, malformed, unknown };

  const endsWithNewline = text.endsWith("\n");
  const lines = text.split("\n");
  // A trailing "" after the final newline is not a line.
  if (endsWithNewline) lines.pop();

  lines.forEach((line, index) => {
    const isLast = index === lines.length - 1;
    if (!line.trim()) return;
    // The last line of a file with no trailing newline is a torn write.
    if (isLast && !endsWithNewline) {
      torn++;
      return;
    }
    let raw: unknown;
    try {
      raw = JSON.parse(line);
    } catch {
      malformed++;
      return;
    }
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      malformed++;
      return;
    }
    const type = (raw as { type?: unknown }).type;
    if (typeof type !== "string") {
      malformed++;
      return;
    }
    const event = normalizeEvent(raw as Record<string, unknown>);
    if (!event) {
      unknown++;
      return;
    }
    events.push(event);
  });

  return { events, torn, malformed, unknown };
}

/** Narrow an arbitrary parsed object to a known event, or null. Unknown
 * event types are counted rather than silently dropped, so a newer writer
 * cannot be mistaken for corruption. */
function normalizeAuditTask(value: unknown): AuditTask | null {
  if (!value || typeof value !== "object") return null;
  const task = value as Partial<AuditTask>;
  const roles = ["source-flow", "reverse", "chain", "skeptic", "exp-builder"];
  const states = ["queued", "launch_unknown", "running", "completed", "failed", "blocked", "stale", "stopped"];
  if (task.version !== 1 || !/^D-\d+$/.test(task.taskId ?? "") || typeof task.runDir !== "string" ||
      !/^G-\d+$/.test(task.goalId ?? "") || !roles.includes(task.role ?? "") ||
      typeof task.question !== "string" || typeof task.requestId !== "string" ||
      typeof task.ownerSessionId !== "string" || !states.includes(task.state ?? "") ||
      !Number.isSafeInteger(task.createdRound) || typeof task.createdAt !== "string" ||
      typeof task.updatedAt !== "string" || !Array.isArray(task.evidenceIds) ||
      task.evidenceIds.some((id) => typeof id !== "string") || !Array.isArray(task.constraints) ||
      task.constraints.some((item) => typeof item !== "string") || !task.targetRef ||
      typeof task.targetRef.projectRoot !== "string" || !Array.isArray(task.targetRef.files) ||
      task.targetRef.files.some((item) => typeof item?.file !== "string" || !/^[a-f0-9]{64}$/.test(item.sha256))) return null;
  return task as AuditTask;
}

function normalizeAuditProposalReview(value: unknown): AuditProposalReview | null {
  if (!value || typeof value !== "object") return null;
  const review = value as Partial<AuditProposalReview>;
  if (review.version !== 1 || !/^P-[0-9a-f-]{36}$/.test(review.proposalId ?? "") ||
      !/^D-\d+$/.test(review.taskId ?? "") ||
      !["accepted", "rejected", "reopened"].includes(review.decision ?? "") ||
      typeof review.reason !== "string" || typeof review.at !== "string" ||
      !Array.isArray(review.formalEvidenceIds) || review.formalEvidenceIds.some((id) => typeof id !== "string")) return null;
  return review as AuditProposalReview;
}

function normalizeEvent(raw: Record<string, unknown>): TreeEvent | null {
  const at = typeof raw.at === "string" ? raw.at : "";
  switch (raw.type) {
    case "tree_created": {
      if (typeof raw.treeId !== "string" || typeof raw.objective !== "string") return null;
      return { type: "tree_created", at, treeId: raw.treeId, objective: raw.objective };
    }
    case "node_added": {
      const node = normalizeNode(raw.node);
      if (!node) return null;
      return { type: "node_added", at, node };
    }
    case "verification_recorded": {
      if (typeof raw.id !== "string" || !raw.id) return null;
      const record = normalizeVerificationRecord(raw.record);
      if (!record) return null;
      return { type: "verification_recorded", at, id: raw.id, record };
    }
    case "node_updated": {
      if (typeof raw.id !== "string") return null;
      const patch = normalizePatch(raw.patch);
      if (!patch) return null;
      return { type: "node_updated", at, id: raw.id, patch };
    }
    case "round_recorded": {
      const round = typeof raw.round === "number" && Number.isFinite(raw.round) ? Math.max(0, Math.floor(raw.round)) : 0;
      return { type: "round_recorded", at, round };
    }
    case "selection_recorded": {
      const record = normalizeSelectionRecord(raw.record);
      if (!record) return null;
      return { type: "selection_recorded", at, record };
    }
    case "consolidation_recorded": {
      const record = normalizeConsolidationRecord(raw.record);
      if (!record) return null;
      return { type: "consolidation_recorded", at, record };
    }
    case "loop_updated": {
      // `loop: null` is meaningful (clear it), so an absent key is the only
      // thing that yields no event.
      if (!("loop" in raw)) return null;
      return { type: "loop_updated", at, loop: normalizeLoopState(raw.loop) };
    }
    case "operator_note_recorded": {
      const note = normalizeOperatorNote(raw.note);
      if (!note) return null;
      return { type: "operator_note_recorded", at, note };
    }
    case "operator_note_delivered": {
      if (typeof raw.id !== "string" || !raw.id) return null;
      const round = typeof raw.round === "number" && Number.isFinite(raw.round) ? Math.floor(raw.round) : 0;
      return { type: "operator_note_delivered", at, id: raw.id, round };
    }
    case "round_detail": {
      const record = normalizeRoundRecord(raw.record);
      if (!record) return null;
      return { type: "round_detail", at, record };
    }
    case "finding_recorded": {
      const finding = normalizeFinding(raw.finding);
      if (!finding) return null;
      return { type: "finding_recorded", at, finding };
    }
    case "finding_updated": {
      if (typeof raw.id !== "string" || !raw.id) return null;
      const patch = normalizeFindingPatch(raw.patch);
      if (!patch) return null;
      return { type: "finding_updated", at, id: raw.id, patch };
    }
    case "sec_recon_submitted": {
      if (typeof raw.note !== "string") return null;
      return { type: "sec_recon_submitted", at, note: raw.note };
    }
    case "research_updated": {
      const research = normalizeResearch(raw.research);
      if (!research) return null;
      return { type: "research_updated", at, research };
    }
    case "goal_recorded": {
      const goal = normalizeSecGoal(raw.goal);
      if (!goal) return null;
      return { type: "goal_recorded", at, goal };
    }
    case "goal_updated": {
      const goal = normalizeSecGoal(raw.goal);
      if (!goal || typeof raw.id !== "string") return null;
      return { type: "goal_updated", at, id: raw.id, goal };
    }
    case "constraint_recorded": {
      const constraint = normalizeSecConstraint(raw.constraint);
      if (!constraint) return null;
      return { type: "constraint_recorded", at, constraint };
    }
    case "observation_recorded": {
      const observation = normalizeObservation(raw.observation);
      if (!observation) return null;
      return { type: "observation_recorded", at, observation };
    }
    case "surface_recorded": {
      const surface = normalizeSurface(raw.surface);
      if (!surface) return null;
      return { type: "surface_recorded", at, surface };
    }
    case "audit_task_recorded":
    case "audit_task_updated": {
      const task = normalizeAuditTask(raw.task);
      return task ? { type: raw.type, at, task } : null;
    }
    case "audit_proposal_reviewed": {
      const review = normalizeAuditProposalReview(raw.review);
      return review ? { type: "audit_proposal_reviewed", at, review } : null;
    }
    case "surface_updated": {
      if (typeof raw.id !== "string" || !raw.id) return null;
      const patch = normalizeSurfacePatch(raw.patch);
      if (!patch) return null;
      return { type: "surface_updated", at, id: raw.id, patch };
    }
    case "recon_submitted": {
      if (typeof raw.note !== "string") return null;
      const segments: ReconSegment[] = [];
      if (Array.isArray(raw.segments)) {
        for (const s of raw.segments) {
          const segment = normalizeReconSegment(s);
          if (segment) segments.push(segment);
        }
      }
      return { type: "recon_submitted", at, note: raw.note, segments };
    }
    case "segment_recorded": {
      const record = normalizeSegmentRecord(raw.record);
      if (!record) return null;
      return { type: "segment_recorded", at, record };
    }
    case "snapshot": {
      const snapshot = normalizeSnapshot(raw.snapshot);
      if (!snapshot) return null;
      return { type: "snapshot", at, snapshot };
    }
    default:
      return null;
  }
}

const STATUSES = new Set<HypothesisStatus>(["pending", "testing", "confirmed", "rejected", "blocked"]);

const SEC_SURFACE_STATUSES: readonly string[] = ["open", "examined", "cleared", "digging"];

function normalizeNode(value: unknown): Hypothesis | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  if (typeof o.id !== "string" || !o.id.trim()) return null;
  if (typeof o.description !== "string") return null;
  const status = typeof o.status === "string" && STATUSES.has(o.status as HypothesisStatus)
    ? (o.status as HypothesisStatus)
    : "pending";
  const attackVector = normalizeAttackVector(o.attackVector);
  return {
    id: o.id,
    // A node written before stage 6 has no kind; every such node was a
    // hypothesis, because that was the only thing a tree could hold.
    nodeKind: typeof o.nodeKind === "string" && NODE_KINDS.includes(o.nodeKind as NodeKind)
      ? (o.nodeKind as NodeKind)
      : "hypothesis",
    parentId: typeof o.parentId === "string" && o.parentId ? o.parentId : null,
    description: o.description,
    category: typeof o.category === "string" && o.category ? o.category : "other",
    status,
    evidence: normalizeEvidenceList(o.evidence),
    depth: typeof o.depth === "number" && Number.isFinite(o.depth) ? Math.max(0, Math.floor(o.depth)) : 0,
    createdAt: typeof o.createdAt === "string" ? o.createdAt : "",
    lastTouchedAt: typeof o.lastTouchedAt === "string" ? o.lastTouchedAt : "",
    score: typeof o.score === "number" && Number.isFinite(o.score) ? o.score : 0,
    spawnedFrom: Array.isArray(o.spawnedFrom) ? o.spawnedFrom.filter((s): s is string => typeof s === "string" && !!s) : [],
    // An explicit EMPTY array is meaningful: it means the gates were assessed and
    // there are none.  means nobody asked. Collapsing the two made
    // every unassessed finding report as usable.
    ...(normalizeVerificationRecord(o.lastVerification) ? { lastVerification: normalizeVerificationRecord(o.lastVerification)! } : {}),
    ...(normalizeRefutation(o.refutation) ? { refutation: normalizeRefutation(o.refutation)! } : {}),
  ...(normalizeFalsificationOverride(o.falsificationOverride) ? { falsificationOverride: normalizeFalsificationOverride(o.falsificationOverride)! } : {}),
    ...(Array.isArray(o.requires)
      ? { requires: (o.requires as unknown[]).filter((r): r is string => typeof r === "string" && !!r) }
      : {}),
    roundIntroduced: typeof o.roundIntroduced === "number" && Number.isFinite(o.roundIntroduced) ? Math.max(0, Math.floor(o.roundIntroduced)) : 0,
    timesSelected: typeof o.timesSelected === "number" && Number.isFinite(o.timesSelected) ? Math.max(0, Math.floor(o.timesSelected)) : 0,
    lastSelectedRound: typeof o.lastSelectedRound === "number" && Number.isFinite(o.lastSelectedRound) ? Math.max(0, Math.floor(o.lastSelectedRound)) : null,
    ...(typeof o.combinationKind === "string" && COMBINATION_KINDS.includes(o.combinationKind as CombinationKind)
      ? { combinationKind: o.combinationKind as CombinationKind }
      : {}),
    ...(attackVector ? { attackVector } : {}),
    ...(typeof o.segmentId === "string" && o.segmentId ? { segmentId: o.segmentId } : {}),
    ...(typeof o.challengedRound === "number" && Number.isFinite(o.challengedRound) ? { challengedRound: Math.max(0, Math.floor(o.challengedRound)) } : {}),
    ...(typeof o.pursueSpent === "number" && Number.isFinite(o.pursueSpent) && o.pursueSpent > 0
      ? { pursueSpent: Math.max(0, Math.floor(o.pursueSpent)) }
      : {}),
    ...(typeof o.severity === "string" && SEVERITIES.includes(o.severity as Severity)
      ? { severity: o.severity as Severity }
      : {}),
    ...(typeof o.statusReason === "string" && o.statusReason ? { statusReason: o.statusReason } : {}),
  };
}

/** Tolerant attack-vector parser: a malformed vector is dropped rather than
 * losing the node, and the drop is visible as an absent field. */
function normalizeAttackVector(value: unknown): AttackVector | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  if (typeof o.entrypoint !== "string" || !o.entrypoint.trim()) return null;
  if (typeof o.technique !== "string" || !o.technique.trim()) return null;
  const path: AttackVector["path"] = [];
  if (Array.isArray(o.path)) {
    for (const step of o.path) {
      if (!step || typeof step !== "object") continue;
      const s = step as Record<string, unknown>;
      if (typeof s.detail !== "string" || !s.detail) continue;
      const location = s.location && typeof s.location === "object"
        ? (() => {
            const l = s.location as Record<string, unknown>;
            if (typeof l.file !== "string" || !l.file) return undefined;
            const line = typeof l.line === "number" && Number.isFinite(l.line) ? Math.max(1, Math.floor(l.line)) : 1;
            return { file: l.file, line };
          })()
        : undefined;
      path.push({ ...(location ? { location } : {}), detail: s.detail });
    }
  }
  const preconditions = Array.isArray(o.preconditions)
    ? o.preconditions.filter((p): p is string => typeof p === "string" && !!p)
    : undefined;
  return {
    entrypoint: o.entrypoint,
    path,
    technique: o.technique,
    ...(typeof o.payload === "string" && o.payload ? { payload: o.payload } : {}),
    ...(typeof o.impact === "string" && o.impact.trim() ? { impact: o.impact } : {}),
    ...(typeof o.poc === "string" && o.poc.trim() ? { poc: o.poc } : {}),
    ...(typeof o.pocExpected === "string" && o.pocExpected.trim() ? { pocExpected: o.pocExpected } : {}),
    // An explicit `false` is meaningful (POST-AUTH) and must not be dropped as
    // falsy — that would turn a recorded "requires a session" into "unassessed".
    ...(typeof o.preAuth === "boolean" ? { preAuth: o.preAuth } : {}),
    ...(preconditions && preconditions.length > 0 ? { preconditions } : {}),
  };
}

function normalizeEvidenceList(value: unknown): Evidence[] {
  if (!Array.isArray(value)) return [];
  const out: Evidence[] = [];
  for (const item of value) {
    const e = normalizeEvidence(item);
    if (e) out.push(e);
  }
  return out;
}

function normalizeEvidence(value: unknown): Evidence | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  if (typeof o.detail !== "string" || !o.detail) return null;
  const kind = typeof o.kind === "string" ? o.kind : "reasoning";
  const location = normalizeLocation(o.location);
  return {
    kind: kind as Evidence["kind"],
    at: typeof o.at === "string" ? o.at : "",
    ...(location ? { location } : {}),
    ...(typeof o.command === "string" && o.command ? { command: o.command } : {}),
    // A FIELD ALLOWLIST, so a new Evidence field is invisible until it is added
    // here. This bit the `reproduces` flag: it was written to the log, dropped on
    // the way back in, and the tier it exists to control could never change — with
    // no error anywhere, because the record that lost it still validated.
    ...(o.reproduces === true ? { reproduces: true } : {}),
    detail: o.detail,
  };
}

/** `{ file, line }` or undefined. Shared so the two normalizers cannot drift. */
function normalizeLocation(value: unknown): Evidence["location"] {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const l = value as Record<string, unknown>;
  if (typeof l.file !== "string" || !l.file) return undefined;
  const line = typeof l.line === "number" && Number.isFinite(l.line) ? Math.max(1, Math.floor(l.line)) : 1;
  return { file: l.file, line };
}

function normalizeArtifactLocation(value: unknown): SecFinding["artifactLocation"] {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const item = value as Record<string, unknown>;
  if (typeof item.file !== "string" || !item.file || typeof item.sha256 !== "string" ||
      !/^[a-f0-9]{64}$/.test(item.sha256) || typeof item.address !== "string" ||
      !/^0x[0-9a-f]+$/i.test(item.address)) return undefined;
  return { file: item.file, sha256: item.sha256, address: item.address,
    ...(typeof item.symbol === "string" && item.symbol ? { symbol: item.symbol } : {}) };
}

/**
 * Rebuild a `/loopSEC` finding from stored JSON.
 *
 * A FIELD ALLOWLIST, like every normalizer here — and that has bitten this file
 * once already: `Evidence.reproduces` was written to the log and silently dropped
 * on the way back in, so the tier it controlled could never change and nothing
 * errored. Every field of `SecFinding` therefore appears below, and there is a
 * round-trip test for the class rather than for one field.
 */
function normalizeSourceFingerprints(value: unknown): { file: string; fingerprint: string }[] {
  return Array.isArray(value) ? value.flatMap((item: unknown) => {
    const entry = item as Record<string, unknown> | null;
    return entry && typeof entry.file === "string" && typeof entry.fingerprint === "string" &&
      /^[a-f0-9]{64}$/.test(entry.fingerprint)
      ? [{ file: entry.file, fingerprint: entry.fingerprint }] : [];
  }) : [];
}

function normalizeFinding(value: unknown): SecFinding | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  if (typeof o.id !== "string" || !o.id) return null;
  if (typeof o.title !== "string" || !o.title.trim()) return null;
  const location = normalizeLocation(o.location);
  const artifactLocation = normalizeArtifactLocation(o.artifactLocation);
  const evidence = typeof o.evidence === "string" && o.evidence.trim() ? o.evidence : undefined;
  const chainOf = Array.isArray(o.chainOf)
    ? o.chainOf.filter((x): x is string => typeof x === "string" && !!x)
    : [];
  // THE ONE REQUIREMENT THIS MODE KEEPS: an artifact. Dropped on READ as well as
  // refused on write, so a hand-edited log cannot reintroduce a bare claim.
  //
  // A CHAIN IS THE OTHER WAY PAST IT, and this check has to know that: its artifact is
  // its PARTS, each of which carries one. Without this line the write side accepted a
  // chain and the read side silently dropped it — `recordFinding` returned ok and the
  // finding was not in the snapshot, which is the same shape as the allowlist bug that
  // has eaten four fields in this file.
  if (!location && !artifactLocation && !evidence && chainOf.length < 2) return null;
  const severity =
    typeof o.severity === "string" && (SEVERITIES as readonly string[]).includes(o.severity)
      ? (o.severity as Severity)
      : undefined;
  const sourceFingerprints = normalizeSourceFingerprints(o.sourceFingerprints);
  return {
    id: o.id,
    at: typeof o.at === "string" ? o.at : "",
    round: typeof o.round === "number" && Number.isFinite(o.round) ? Math.floor(o.round) : 0,
    title: o.title,
    category: typeof o.category === "string" && o.category ? o.category : "other",
    ...(severity ? { severity } : {}),
    ...(typeof o.preAuth === "boolean" ? { preAuth: o.preAuth } : {}),
    ...(typeof o.publicReach === "boolean" ? { publicReach: o.publicReach } : {}),
    ...(o.authPath === "direct" || o.authPath === "bypass" ? { authPath: o.authPath } : {}),
    ...(location ? { location } : {}),
    ...(artifactLocation ? { artifactLocation } : {}),
    ...(typeof o.binaryVerificationId === "string" && /^B-\d+$/.test(o.binaryVerificationId)
      ? { binaryVerificationId: o.binaryVerificationId } : {}),
    ...(sourceFingerprints.length > 0 ? { sourceFingerprints } : {}),
    ...(Array.isArray(o.executionIds) ? { executionIds: o.executionIds.filter((id): id is string => typeof id === "string" && /^E-\d+$/.test(id)) } : {}),
    ...(evidence ? { evidence } : {}),
    ...(typeof o.reasoning === "string" && o.reasoning ? { reasoning: o.reasoning } : {}),
    ...(typeof o.poc === "string" && o.poc ? { poc: o.poc } : {}),
    ...(typeof o.surfaceId === "string" && o.surfaceId ? { surfaceId: o.surfaceId } : {}),
    // A FIELD ALLOWLIST, and it has now eaten a new field FOUR times in this file:
    // `Evidence.reproduces`, `AuditLoopKind: "sec"`, the `SecSurface` fields, and now
    // this. Each one was written to the log and silently dropped on the way back in
    // with no error anywhere, because the record that lost it still validated.
    ...(chainOf.length >= 2 ? { chainOf } : {}),
    ...(typeof o.pursuitBonus === "number" && Number.isFinite(o.pursuitBonus) && o.pursuitBonus > 0
      ? { pursuitBonus: Math.max(0, Math.floor(o.pursuitBonus)) }
      : {}),
    // THE EIGHTH FIELD THIS NORMALIZER HAS HAD TO LEARN ABOUT. `impact` and `assumptions` decide whether
    // the report can say a finding reached the contract's bar; losing them on reload would silently turn a
    // reached bar into "not assessed".
    ...(typeof o.impact === "string" && o.impact ? { impact: o.impact } : {}),
    ...(Array.isArray(o.assumptions) && o.assumptions.some((x) => typeof x === "string" && x)
      ? { assumptions: (o.assumptions as unknown[]).filter((x): x is string => typeof x === "string" && !!x) }
      : {}),
    ...(normalizeStepList(o.path).length > 0 ? { path: normalizeStepList(o.path) } : {}),
    ...(normalizeVerification(o.verification) ? { verification: normalizeVerification(o.verification)! } : {}),
    ...(normalizeBlockers(o.blockers).length > 0 ? { blockers: normalizeBlockers(o.blockers) } : {}),
    ...(typeof o.pursuitSpent === "number" && Number.isFinite(o.pursuitSpent) && o.pursuitSpent > 0
      ? { pursuitSpent: Math.floor(o.pursuitSpent) }
      : {}),
    ...(typeof o.pursuitClosed === "string" && o.pursuitClosed ? { pursuitClosed: o.pursuitClosed } : {}),
    ...(o.deepen === true ? { deepen: true } : {}),
  };
}

/**
 * A blocker list, or nothing.
 *
 * A blocker is a STATE OF THE WORLD, so an empty entry is not a blocker — it is a blank line, and
 * keeping it would make the list look longer than the reasoning behind it. Same rule the evidence
 * list and the call chain use: what fails its own requirement is dropped on read, so a hand-edited
 * log cannot add a gate that says nothing.
 */
function normalizeBlockers(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((b): b is string => typeof b === "string" && b.trim() !== "").map((b) => b.trim());
}

/**
 * A recorded verification run, or nothing.
 *
 * `command` is what makes it a record: without it the entry would say "something was run"
 * and a reader could not re-run it. `confirmed` is recomputed from the exit-code and the
 * output substring rather than trusted from the log, so a hand-edited `true` cannot flip a
 * disconfirmed run into a reproduced finding.
 */
function normalizeVerification(value: unknown): SecVerification | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const o = value as Record<string, unknown>;
  if (typeof o.command !== "string" || !o.command.trim()) return undefined;
  const exitCode = typeof o.exitCode === "number" && Number.isFinite(o.exitCode) ? Math.floor(o.exitCode) : null;
  const timedOut = o.timedOut === true;
  const output = typeof o.output === "string" ? o.output : "";
  const expect = typeof o.expect === "string" ? o.expect : "";
  const expectExit = o.expectExit === "nonzero" ? "nonzero" : "zero";
  const expectOutput = typeof o.expectOutput === "string" && o.expectOutput ? o.expectOutput : null;
  const outputTruncated = o.outputTruncated === true;
  const precondition = typeof o.precondition === "string" && o.precondition ? o.precondition : undefined;
  // RECOMPUTED, not read. The verdict is a function of the run, so a log claiming "reproduced" beside an
  // exit code and an output that contradict it is not trusted — the rule `confirmed` has always had.
  // `preconditionHeld` IS read from the record, because that is a fact the run cannot show: whether the
  // session existed is something the model observed, not something an exit code encodes.
  const judged = verdictOf({
    exitCode,
    timedOut,
    expectExit,
    ...(expectOutput !== null ? { expectOutput } : {}),
    output,
    outputTruncated,
    ...(o.proofEligible === false ? { proofEligible: false } : {}),
    ...(o.preconditionHeld === false ? { preconditionHeld: false } : {}),
  });
  return {
    at: typeof o.at === "string" ? o.at : "",
    command: o.command,
    ...(typeof o.executionId === "string" && /^E-\d+$/.test(o.executionId) ? { executionId: o.executionId } : {}),
    ...(typeof o.workingDirectory === "string" ? { workingDirectory: o.workingDirectory } : {}),
    ...(typeof o.targetFingerprint === "string" ? { targetFingerprint: o.targetFingerprint } : {}),
    ...(o.proofVersion === 2 ? { proofVersion: 2 as const } : {}),
    ...(typeof o.proofEligible === "boolean" ? { proofEligible: o.proofEligible } : {}),
    output,
    outputTruncated,
    exitCode,
    commandSucceeded: exitCode === 0 && !timedOut,
    timedOut,
    expect,
    expectExit,
    // Best-effort redaction happened, so the report must not present the output as verbatim.
    ...(o.redacted === true ? { redacted: true } : {}),
    ...(expectOutput !== null ? { expectOutput } : {}),
    ...(precondition ? { precondition } : {}),
    ...(o.preconditionHeld === false ? { preconditionHeld: false } : o.preconditionHeld === true ? { preconditionHeld: true } : {}),
    verdict: judged.verdict,
    ...(judged.cause ? { inconclusiveCause: judged.cause } : {}),
    confirmed: judged.verdict === "reproduced",
  };
}

/** A call-chain step, or nothing. `detail` is what makes it a step. */
function normalizeStep(value: unknown): SecFindingStep | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  if (typeof o.detail !== "string" || !o.detail.trim()) return null;
  const location = normalizeLocation({ file: o.file, line: o.line });
  const link = o.toNext && typeof o.toNext === "object" && !Array.isArray(o.toNext)
    ? o.toNext as Record<string, unknown> : null;
  const transferRaw = link?.transfer && typeof link.transfer === "object" && !Array.isArray(link.transfer)
    ? link.transfer as Record<string, unknown> : null;
  const transfer = transferRaw && [transferRaw.product, transferRaw.object, transferRaw.consumption].every((item) =>
    typeof item === "string" && item.trim().length > 0 && item.trim().length <= 300)
    ? { product: (transferRaw.product as string).trim(), object: (transferRaw.object as string).trim(),
        consumption: (transferRaw.consumption as string).trim(),
        ...(normalizeLocation(transferRaw.trigger) ? { trigger: normalizeLocation(transferRaw.trigger)! } : {}) } : undefined;
  const toNext = link && (link.status === "supported" || link.status === "missing" || link.status === "refuted") &&
    typeof link.carrier === "string" && link.carrier.trim() && typeof link.note === "string" && link.note.trim()
    ? { status: link.status as "supported" | "missing" | "refuted", carrier: link.carrier.trim(), note: link.note.trim(),
        ...(link.kind === "call" || link.kind === "flow" || link.kind === "storage" || link.kind === "trigger"
          ? { kind: link.kind as "call" | "flow" | "storage" | "trigger" } : {}),
        ...(transfer ? { transfer } : {}),
        evidenceIds: Array.isArray(link.evidenceIds)
          ? link.evidenceIds.filter((id): id is string => typeof id === "string" && id.trim() !== "") : [] }
    : undefined;
  return { detail: o.detail, ...(location ? { file: location.file, line: location.line } : {}),
    ...(toNext ? { toNext } : {}) };
}

function normalizeStepList(value: unknown): SecFindingStep[] {
  if (!Array.isArray(value)) return [];
  const out: SecFindingStep[] = [];
  for (const item of value) {
    const step = normalizeStep(item);
    if (step) out.push(step);
  }
  return out;
}

function normalizeFindingList(value: unknown): SecFinding[] {
  if (!Array.isArray(value)) return [];
  const out: SecFinding[] = [];
  for (const item of value) {
    const finding = normalizeFinding(item);
    if (finding) out.push(finding);
  }
  return out;
}

/**
 * Rebuild one surface item. A FIELD ALLOWLIST, like every normalizer here.
 *
 * The allowlist has now silently eaten a new field twice in this file —
 * `Evidence.reproduces` and `AuditLoopKind: "sec"` — so every field of `SecSurface`
 * appears below, and the round-trip test covers the class rather than one field.
 */
/**
 * Round-trip one observation.
 *
 * EVERY FIELD PASSES THROUGH AN ALLOWLIST, and the reason is written all over this file: a field a new
 * event carries but this function does not copy is silently erased on reload. That has happened five
 * times here (`Evidence.reproduces`, `SecSurface.priority`, the loop kind, `deep`, `directive`), so a new
 * record type gets its normalizer on the same day it gets its type.
 */
function normalizeObservation(value: unknown): SecObservation | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  const id = typeof o.id === "string" ? o.id.trim() : "";
  const text = typeof o.text === "string" ? o.text.trim() : "";
  if (!/^O-\d+$/.test(id) || text === "") return null;
  const location =
    o.location && typeof o.location === "object"
      ? (() => {
          const l = o.location as Record<string, unknown>;
          const file = typeof l.file === "string" ? l.file : "";
          const line = typeof l.line === "number" && Number.isFinite(l.line) ? Math.max(1, Math.floor(l.line)) : 0;
          return file && line > 0 ? { file, line } : null;
        })()
      : null;
  const files = Array.isArray(o.files) ? (o.files as unknown[]).filter((f): f is string => typeof f === "string" && f !== "") : [];
  const round = typeof o.round === "number" && Number.isFinite(o.round) ? Math.max(0, Math.floor(o.round)) : 0;
  const candidateBasis = Array.isArray(o.candidateBasis) ? o.candidateBasis.flatMap((item: unknown) => {
    const value = item as Record<string, unknown> | null;
    return value && typeof value.file === "string" && Number.isInteger(value.line) &&
      (value.line as number) > 0 && (value.role === "guard" || value.role === "configuration" || value.role === "scope")
      ? [{ file: value.file, line: value.line as number, role: value.role as "guard" | "configuration" | "scope" }] : [];
  }) : [];
  const candidateContextFingerprints = Array.isArray(o.candidateContextFingerprints)
    ? o.candidateContextFingerprints.flatMap((item: unknown) => {
      const value = item as Record<string, unknown> | null;
      return value && typeof value.file === "string" && typeof value.fingerprint === "string" &&
        /^[a-f0-9]{64}$/.test(value.fingerprint)
        ? [{ file: value.file, fingerprint: value.fingerprint }] : [];
    }) : [];
  const sourceFingerprints = Array.isArray(o.sourceFingerprints)
    ? o.sourceFingerprints.flatMap((item: unknown) => {
      const value = item as Record<string, unknown> | null;
      return value && typeof value.file === "string" && typeof value.fingerprint === "string" &&
        /^[a-f0-9]{64}$/.test(value.fingerprint)
        ? [{ file: value.file, fingerprint: value.fingerprint }] : [];
    }) : [];
  return {
    id,
    at: typeof o.at === "string" ? o.at : "",
    round,
    text,
    ...(location ? { location } : {}),
    ...(files.length > 0 ? { files } : {}),
    ...(sourceFingerprints.length > 0 ? { sourceFingerprints } : {}),
    ...(typeof o.how === "string" && o.how ? { how: o.how } : {}),
    ...(Array.isArray(o.executionIds) ? { executionIds: o.executionIds.filter((id): id is string => typeof id === "string" && /^E-\d+$/.test(id)) } : {}),
    ...(typeof o.surfaceId === "string" && o.surfaceId ? { surfaceId: o.surfaceId } : {}),
    ...(typeof o.findingId === "string" && o.findingId ? { findingId: o.findingId } : {}),
    ...(location && (o.candidateKind === "entry" || o.candidateKind === "sink" || o.candidateKind === "bridge") &&
      (o.candidateDisposition === "reachable" || o.candidateDisposition === "guarded" ||
        o.candidateDisposition === "irrelevant" || o.candidateDisposition === "unknown")
      ? { candidateKind: o.candidateKind, candidateDisposition: o.candidateDisposition,
          ...(o.candidateKind === "bridge" && typeof o.candidateCapability === "string" &&
            /^[a-z][a-z0-9-]*$/.test(o.candidateCapability) ? { candidateCapability: o.candidateCapability } : {}),
          ...(typeof o.candidateFingerprint === "string" && /^[a-f0-9]{64}$/.test(o.candidateFingerprint)
            ? { candidateFingerprint: o.candidateFingerprint } : {}),
          ...(candidateBasis.length > 0 ? { candidateBasis } : {}),
          ...(candidateContextFingerprints.length > 0 ? { candidateContextFingerprints } : {}) } : {}),
  };
}

/** Per-class clearances, through their own allowlist — same reason as every other field here. */
function normalizeClearedClasses(value: unknown): SecClearedClass[] {
  if (!Array.isArray(value)) return [];
  const out: SecClearedClass[] = [];
  for (const item of value) {
    if (!item || typeof item !== "object") continue;
    const v = item as Record<string, unknown>;
    const category = typeof v.category === "string" ? v.category.trim().toLowerCase() : "";
    const reason = typeof v.reason === "string" ? v.reason.trim() : "";
    if (!category || !reason) continue;
    const guard = normalizeLocation(v.guardLocation);
    out.push({ category, reason, ...(guard ? { guardLocation: guard } : {}), at: typeof v.at === "string" ? v.at : "" });
  }
  return out;
}

/** The research memory through its own allowlist — a hand-edited line cannot smuggle a field the code never reads. */
function normalizeResearch(value: unknown): SecResearch | null {
  if (!value || typeof value !== "object") return null;
  const o = value as Record<string, unknown>;
  const lines = (v: unknown, limit: number): string[] => {
    const arr = Array.isArray(v) ? v : [];
    const out: string[] = [];
    for (const item of arr) {
      if (typeof item !== "string") continue;
      const line = item.trim();
      if (!line || out.includes(line)) continue;
      out.push(line);
      if (out.length >= limit) break;
    }
    return out;
  };
  const ruledOut: { text: string; reason: string; at: string }[] = [];
  for (const item of Array.isArray(o.ruledOut) ? o.ruledOut : []) {
    if (!item || typeof item !== "object") continue;
    const v = item as Record<string, unknown>;
    const text = typeof v.text === "string" ? v.text.trim() : "";
    if (!text) continue;
    ruledOut.push({
      text,
      reason: typeof v.reason === "string" ? v.reason.trim() : "",
      at: typeof v.at === "string" ? v.at : "",
    });
  }
  const str = (v: unknown): string | undefined =>
    typeof v === "string" && v.trim() ? v.trim() : undefined;
  const coverage = (Array.isArray(o.coverage) ? o.coverage : []).flatMap((value): NonNullable<SecResearch["coverage"]> => {
    if (!value || typeof value !== "object" || Array.isArray(value)) return [];
    const item = value as Record<string, unknown>;
    if (!(["entry", "auth", "flow", "sink", "deployment", "baseline"] as unknown[]).includes(item.axis)) return [];
    if (!(["open", "assessed", "excluded", "blocked"] as unknown[]).includes(item.status)) return [];
    const sourceFingerprints = (Array.isArray(item.sourceFingerprints) ? item.sourceFingerprints : []).flatMap((value) => {
      if (!value || typeof value !== "object" || Array.isArray(value)) return [];
      const stamp = value as Record<string, unknown>;
      return str(stamp.file) && str(stamp.fingerprint)
        ? [{ file: str(stamp.file)!, fingerprint: str(stamp.fingerprint)! }] : [];
    });
    const artifactFingerprints = (Array.isArray(item.artifactFingerprints) ? item.artifactFingerprints : []).flatMap((value) => {
      if (!value || typeof value !== "object" || Array.isArray(value)) return [];
      const stamp = value as Record<string, unknown>;
      return str(stamp.file) && typeof stamp.sha256 === "string" && /^[a-f0-9]{64}$/.test(stamp.sha256)
        ? [{ file: str(stamp.file)!, sha256: stamp.sha256 }] : [];
    });
    return [{ axis: item.axis as "entry", status: item.status as "open", note: str(item.note) ?? "", evidenceIds: lines(item.evidenceIds, 20),
      ...(sourceFingerprints.length > 0 ? { sourceFingerprints } : {}),
      ...(artifactFingerprints.length > 0 ? { artifactFingerprints } : {}) }];
  });
  const threads = (Array.isArray(o.threads) ? o.threads : []).flatMap((value): NonNullable<SecResearch["threads"]> => {
    if (!value || typeof value !== "object" || Array.isArray(value)) return [];
    const item = value as Record<string, unknown>;
    if (!str(item.id) || !str(item.hypothesis) || !(["open", "parked", "closed"] as unknown[]).includes(item.status)) return [];
    const hops = (Array.isArray(item.hops) ? item.hops : []).flatMap((value): NonNullable<NonNullable<SecResearch["threads"]>[number]["hops"]> => {
      if (!value || typeof value !== "object" || Array.isArray(value)) return [];
      const hop = value as Record<string, unknown>;
      if (!str(hop.from) || !str(hop.to) || !(["supported", "missing", "refuted"] as unknown[]).includes(hop.status)) return [];
      return [{ from: str(hop.from)!, to: str(hop.to)!, status: hop.status as "supported", evidenceIds: lines(hop.evidenceIds, 20), note: str(hop.note) ?? "" }];
    });
    return [{ id: str(item.id)!, hypothesis: str(item.hypothesis)!, status: item.status as "open", evidenceIds: lines(item.evidenceIds, 20), missing: lines(item.missing, 20), ...(hops.length > 0 ? { hops } : {}), ...(str(item.next) ? { next: str(item.next)! } : {}), ...(str(item.closure) ? { closure: str(item.closure)! } : {}) }];
  });
  const rawHandoff = o.handoff && typeof o.handoff === "object" && !Array.isArray(o.handoff)
    ? o.handoff as Record<string, unknown> : undefined;
  const handoff = rawHandoff && ["advanced", "refuted", "unresolved", "blocked"].includes(String(rawHandoff.status)) &&
    str(rawHandoff.summary) && str(rawHandoff.nextTask) &&
    typeof rawHandoff.round === "number" && Number.isInteger(rawHandoff.round) && rawHandoff.round >= 0
    ? { status: rawHandoff.status as "advanced" | "refuted" | "unresolved" | "blocked",
        summary: str(rawHandoff.summary)!, evidenceIds: lines(rawHandoff.evidenceIds, 8),
        evidenceFiles: (Array.isArray(rawHandoff.evidenceFiles) ? rawHandoff.evidenceFiles : []).flatMap((value) => {
          if (!value || typeof value !== "object" || Array.isArray(value)) return [];
          const item = value as Record<string, unknown>;
          return str(item.file) && str(item.fingerprint)
            ? [{ file: str(item.file)!, fingerprint: str(item.fingerprint)! }] : [];
        }).slice(0, 8),
        evidenceArtifacts: (Array.isArray(rawHandoff.evidenceArtifacts) ? rawHandoff.evidenceArtifacts : []).flatMap((value) => {
          if (!value || typeof value !== "object" || Array.isArray(value)) return [];
          const item = value as Record<string, unknown>;
          return str(item.file) && typeof item.sha256 === "string" && /^[a-f0-9]{64}$/.test(item.sha256)
            ? [{ file: str(item.file)!, sha256: item.sha256 }] : [];
        }).slice(0, 8),
        missing: lines(rawHandoff.missing, 8), nextTask: str(rawHandoff.nextTask)!, round: rawHandoff.round }
    : undefined;
  return {
    at: typeof o.at === "string" ? o.at : "",
    ...(typeof o.evidenceRound === "number" && Number.isInteger(o.evidenceRound) && o.evidenceRound >= 0
      ? { evidenceRound: o.evidenceRound } : {}),
    round: typeof o.round === "number" && Number.isFinite(o.round) ? Math.max(0, Math.floor(o.round)) : 0,
    ...(str(o.direction) ? { direction: str(o.direction)! } : {}),
    ...(str(o.why) ? { why: str(o.why)! } : {}),
    ...(str(o.next) ? { next: str(o.next)! } : {}),
    ...(typeof o.threadRound === "number" && Number.isFinite(o.threadRound)
      ? { threadRound: Math.max(0, Math.floor(o.threadRound)) }
      : {}),
    open: lines(o.open, 60),
    model: lines(o.model, 60),
    ruledOut,
    ...(coverage.length > 0 ? { coverage } : {}),
    ...(threads.length > 0 ? { threads } : {}),
    ...(str(o.activeThread) ? { activeThread: str(o.activeThread)! } : {}),
    ...(handoff ? { handoff } : {}),
  };
}

function normalizeSurface(value: unknown): SecSurface | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  if (typeof o.id !== "string" || !o.id) return null;
  if (typeof o.title !== "string" || !o.title.trim()) return null;
  const status = typeof o.status === "string" && SEC_SURFACE_STATUSES.includes(o.status as SecSurfaceStatus)
    ? (o.status as SecSurfaceStatus)
    : "open";
  const kind = typeof o.kind === "string" && (SEC_SURFACE_KINDS as readonly string[]).includes(o.kind)
    ? (o.kind as SecSurfaceKind)
    : "other";
  const location = normalizeLocation(o.location);
  const categories = normalizeSurfaceCategories(o.categories);
  const artifactLocation = normalizeArtifactLocation(o.artifactLocation);
  const sourceFingerprints = normalizeSourceFingerprints(o.sourceFingerprints);
  return {
    id: o.id,
    at: typeof o.at === "string" ? o.at : "",
    round: typeof o.round === "number" && Number.isFinite(o.round) ? Math.floor(o.round) : 0,
    kind,
    title: o.title,
    ...(location ? { location } : {}),
    ...(artifactLocation ? { artifactLocation } : {}),
    ...(sourceFingerprints.length > 0 ? { sourceFingerprints } : {}),
    ...(categories.length > 0 ? { categories } : {}),
    ...(typeof o.digBonus === "number" && Number.isFinite(o.digBonus) && o.digBonus > 0
      ? { digBonus: Math.max(0, Math.floor(o.digBonus)) }
      : {}),
    ...(Array.isArray(o.requires) && o.requires.some((r) => typeof r === "string" && !!r)
      ? { requires: (o.requires as unknown[]).filter((r): r is string => typeof r === "string" && !!r) }
      : {}),
    // The FIFTH field this allowlist has had to be taught. Every one was written to the
    // log and dropped on the way back in with no error, because the record that lost it
    // still validated.
    ...(typeof o.priority === "number" && Number.isFinite(o.priority) && o.priority !== 0
      ? { priority: Math.floor(o.priority) }
      : {}),
    ...(typeof o.digRounds === "number" && Number.isFinite(o.digRounds) && o.digRounds > 0
      ? { digRounds: Math.max(0, Math.floor(o.digRounds)) }
      : {}),
    ...(typeof o.attempts === "number" && Number.isFinite(o.attempts) && o.attempts > 0
      ? { attempts: Math.max(0, Math.floor(o.attempts)) }
      : {}),
    status,
    ...(typeof o.clearedReason === "string" && o.clearedReason ? { clearedReason: o.clearedReason } : {}),
    ...(normalizeClearedClasses(o.clearedClasses).length > 0
      ? { clearedClasses: normalizeClearedClasses(o.clearedClasses) }
      : {}),
    ...(normalizeLocation(o.guardLocation) ? { guardLocation: normalizeLocation(o.guardLocation)! } : {}),
    ...(typeof o.examinedAt === "string" && o.examinedAt ? { examinedAt: o.examinedAt } : {}),
    ...(typeof o.findingId === "string" && o.findingId ? { findingId: o.findingId } : {}),
    ...(typeof o.reopenReason === "string" && o.reopenReason ? { reopenReason: o.reopenReason } : {}),
  };
}

function normalizeSurfaceList(value: unknown): SecSurface[] {
  if (!Array.isArray(value)) return [];
  const out: SecSurface[] = [];
  for (const item of value) {
    const surface = normalizeSurface(item);
    if (surface) out.push(surface);
  }
  return out;
}

function normalizeSurfacePatch(value: unknown): SecSurfacePatch | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  const patch: SecSurfacePatch = {};
  if (typeof o.status === "string" && SEC_SURFACE_STATUSES.includes(o.status as SecSurfaceStatus)) {
    patch.status = o.status as SecSurfaceStatus;
  }
  if (typeof o.clearedReason === "string" && o.clearedReason) patch.clearedReason = o.clearedReason;
  // THE SEVENTH FIELD THIS ALLOWLIST HAS HAD TO BE TAUGHT. Written by clearSurface, dropped on the way back
  // in with no error, and the discarded record still validated — the same shape as every earlier one. A
  // patch allowlist that forgets a field does not fail; it silently records something weaker.
  const clearedClasses = normalizeClearedClasses(o.clearedClasses);
  if (clearedClasses.length > 0) patch.clearedClasses = clearedClasses;
  const guard = normalizeLocation(o.guardLocation);
  if (guard) patch.guardLocation = guard;
  if (typeof o.priority === "number" && Number.isFinite(o.priority)) patch.priority = Math.floor(o.priority);
  if (typeof o.digBonus === "number" && Number.isFinite(o.digBonus)) patch.digBonus = Math.max(0, Math.floor(o.digBonus));
  if (typeof o.digRounds === "number" && Number.isFinite(o.digRounds)) patch.digRounds = Math.max(0, Math.floor(o.digRounds));
  if (typeof o.attempts === "number" && Number.isFinite(o.attempts)) patch.attempts = Math.max(0, Math.floor(o.attempts));
  if (typeof o.examinedAt === "string" && o.examinedAt) patch.examinedAt = o.examinedAt;
  if (typeof o.findingId === "string" && o.findingId) patch.findingId = o.findingId;
  if (o.findingId === null) patch.findingId = null;
  if (typeof o.reopenReason === "string" && o.reopenReason) patch.reopenReason = o.reopenReason;
  if (Array.isArray(o.sourceFingerprints)) patch.sourceFingerprints = normalizeSourceFingerprints(o.sourceFingerprints);
  if (Array.isArray(o.categories)) {
    const categories = normalizeSurfaceCategories(o.categories);
    if (categories.length > 0) patch.categories = categories;
  }
  // An EMPTY array here means "clear the dependencies", which is why it is not filtered away like
  // the categories are: a list that cannot be emptied is a list that cannot be corrected.
  if (Array.isArray(o.requires)) {
    patch.requires = (o.requires as unknown[]).filter((r): r is string => typeof r === "string" && !!r);
  }
  if (typeof o.title === "string" && o.title.trim()) patch.title = o.title;
  const location = normalizeLocation(o.location);
  if (location) patch.location = location;
  else if (o.location === null) patch.location = null;
  const artifactLocation = normalizeArtifactLocation(o.artifactLocation);
  if (artifactLocation) patch.artifactLocation = artifactLocation;
  else if (o.artifactLocation === null) patch.artifactLocation = null;
  return Object.keys(patch).length > 0 ? patch : null;
}

/** Apply a patch. A field the patch omits is KEPT, not cleared. */
function applySurfacePatch(surface: SecSurface, patch: SecSurfacePatch): SecSurface {
  return {
    ...surface,
    ...(patch.status !== undefined ? { status: patch.status } : {}),
    ...(patch.clearedReason !== undefined ? { clearedReason: patch.clearedReason } : {}),
    ...(patch.clearedClasses !== undefined ? { clearedClasses: patch.clearedClasses } : {}),
    ...(patch.guardLocation !== undefined ? { guardLocation: patch.guardLocation } : {}),
    ...(patch.examinedAt !== undefined ? { examinedAt: patch.examinedAt } : {}),
    ...(patch.priority !== undefined ? { priority: patch.priority } : {}),
    ...(patch.digRounds !== undefined ? { digRounds: patch.digRounds } : {}),
    ...(patch.attempts !== undefined ? { attempts: patch.attempts } : {}),
    ...(patch.findingId !== undefined ? { findingId: patch.findingId ?? undefined } : {}),
    ...(patch.reopenReason !== undefined ? { reopenReason: patch.reopenReason } : {}),
    ...(patch.sourceFingerprints !== undefined ? { sourceFingerprints: patch.sourceFingerprints } : {}),
    ...(patch.categories !== undefined ? { categories: patch.categories } : {}),
    ...(patch.requires !== undefined ? { requires: patch.requires } : {}),
    ...(patch.digBonus !== undefined ? { digBonus: patch.digBonus } : {}),
    ...(patch.title !== undefined ? { title: patch.title } : {}),
    ...(patch.location !== undefined ? { location: patch.location ?? undefined } : {}),
    ...(patch.artifactLocation !== undefined ? { artifactLocation: patch.artifactLocation ?? undefined } : {}),
  };
}

function normalizeFindingPatch(value: unknown): SecFindingPatch | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  const patch: SecFindingPatch = {};
  if (typeof o.title === "string" && o.title.trim()) patch.title = o.title;
  if (typeof o.category === "string" && o.category) patch.category = o.category;
  if (typeof o.severity === "string" && (SEVERITIES as readonly string[]).includes(o.severity)) {
    patch.severity = o.severity as Severity;
  }
  if (typeof o.preAuth === "boolean") patch.preAuth = o.preAuth;
  if (typeof o.publicReach === "boolean") patch.publicReach = o.publicReach;
  if (o.authPath === "direct" || o.authPath === "bypass") patch.authPath = o.authPath;
  const location = normalizeLocation(o.location);
  if (location) patch.location = location;
  if (Array.isArray(o.sourceFingerprints)) patch.sourceFingerprints = normalizeSourceFingerprints(o.sourceFingerprints);
  const artifactLocation = normalizeArtifactLocation(o.artifactLocation);
  if (artifactLocation) patch.artifactLocation = artifactLocation;
  if (typeof o.binaryVerificationId === "string" && /^B-\d+$/.test(o.binaryVerificationId)) patch.binaryVerificationId = o.binaryVerificationId;
  if (typeof o.evidence === "string" && o.evidence.trim()) patch.evidence = o.evidence;
  if (typeof o.reasoning === "string" && o.reasoning) patch.reasoning = o.reasoning;
  if (typeof o.poc === "string" && o.poc) patch.poc = o.poc;
  if (Array.isArray(o.executionIds)) patch.executionIds = o.executionIds.filter((id): id is string => typeof id === "string" && /^E-\d+$/.test(id));
  if (Array.isArray(o.path)) {
    const path = normalizeStepList(o.path);
    if (path.length > 0) patch.path = path;
  }
  if (typeof o.impact === "string" && o.impact) patch.impact = o.impact;
  //  too: the normalizer accepted it nowhere, so a finding could never be attributed to the
  // work-list item it came from after the fact.
  if (typeof o.surfaceId === "string" && o.surfaceId) patch.surfaceId = o.surfaceId;
  if (o.surfaceId === null) patch.surfaceId = null;
  if (typeof o.pursuitBonus === "number" && Number.isFinite(o.pursuitBonus)) patch.pursuitBonus = Math.max(0, Math.floor(o.pursuitBonus));
  if (Array.isArray(o.assumptions)) {
    patch.assumptions = (o.assumptions as unknown[]).filter((x): x is string => typeof x === "string" && !!x);
  }
  if (Array.isArray(o.chainOf)) {
    const chain = o.chainOf.filter((x): x is string => typeof x === "string" && !!x);
    if (chain.length > 0) patch.chainOf = chain;
  }
  const verification = normalizeVerification(o.verification);
  if (verification) patch.verification = verification;
  // PRESENT-BUT-EMPTY IS MEANINGFUL HERE, unlike every other list in this file: an empty
  // `blockers` array is how the model says "the gate is open" — the pursuit is over because the
  // precondition now holds. Dropping it (the usual "empty list, no field" rule) would make the
  // gate impossible to clear, and the finding would be pursued until its budget ran out.
  if (Array.isArray(o.blockers)) patch.blockers = normalizeBlockers(o.blockers);
  if (typeof o.pursuitSpent === "number" && Number.isFinite(o.pursuitSpent) && o.pursuitSpent >= 0) {
    patch.pursuitSpent = Math.floor(o.pursuitSpent);
  }
  if (typeof o.pursuitClosed === "string" && o.pursuitClosed.trim()) patch.pursuitClosed = o.pursuitClosed.trim();
  if (typeof o.deepen === "boolean") patch.deepen = o.deepen;
  return Object.keys(patch).length > 0 ? patch : null;
}

/** Apply a patch. A field the patch omits is KEPT, not cleared. */
function applyFindingPatch(finding: SecFinding, patch: SecFindingPatch): SecFinding {
  return {
    ...finding,
    // THREE FIELDS THE NORMALIZER ACCEPTED AND THIS FUNCTION DROPPED — the ninth time in this file that a
    // patch allowlist forgot something, and the worst trio so far:
    //
    //   assumptions — a chain resting on a [假设] hop is not a conclusion. Without this an assumption could
    //                 never be ADDED (a model that later realises it assumed something stays "confirmed")
    //                 and never be CLEARED (a proven assumption left the finding "suspected" forever, and
    //                 the goal permanently unreachable).
    //   impact      — the closed vocabulary the whole goal check is computed from. A typo recorded at create
    //                 time disqualified the finding from every goal and `sec_update impact=` could not fix it.
    //   surfaceId   — linking a finding to the work-list item after the fact, which is how a finding that
    //                 arrived from a different round gets attributed to the place it came from.
    ...(patch.title !== undefined ? { title: patch.title } : {}),
    ...(patch.category !== undefined ? { category: patch.category } : {}),
    ...(patch.severity !== undefined ? { severity: patch.severity } : {}),
    ...(patch.preAuth !== undefined ? { preAuth: patch.preAuth } : {}),
    ...(patch.publicReach !== undefined ? { publicReach: patch.publicReach } : {}),
    ...(patch.authPath !== undefined ? { authPath: patch.authPath } : {}),
    ...(patch.location !== undefined ? { location: patch.location } : {}),
    ...(patch.sourceFingerprints !== undefined ? { sourceFingerprints: patch.sourceFingerprints } : {}),
    ...(patch.artifactLocation !== undefined ? { artifactLocation: patch.artifactLocation } : {}),
    ...(patch.binaryVerificationId !== undefined ? { binaryVerificationId: patch.binaryVerificationId } : {}),
    ...(patch.evidence !== undefined ? { evidence: patch.evidence } : {}),
    ...(patch.reasoning !== undefined ? { reasoning: patch.reasoning } : {}),
    ...(patch.poc !== undefined ? { poc: patch.poc } : {}),
    ...(patch.executionIds !== undefined ? { executionIds: patch.executionIds } : {}),
    ...(patch.impact !== undefined ? { impact: patch.impact } : {}),
    // An EMPTY assumptions array CLEARS them, which is the whole point: `normalizeFinding` drops an empty
    // list on the way back in, so the finding ends up with no assumptions and the state math sees that.
    ...(patch.assumptions !== undefined ? { assumptions: patch.assumptions } : {}),
    ...(patch.surfaceId !== undefined ? { surfaceId: patch.surfaceId ?? undefined } : {}),
    ...(patch.chainOf !== undefined ? { chainOf: patch.chainOf } : {}),
    ...(patch.path !== undefined ? { path: patch.path } : {}),
    ...(patch.verification !== undefined ? { verification: patch.verification } : {}),
    ...(patch.blockers !== undefined ? { blockers: patch.blockers } : {}),
    ...(patch.pursuitSpent !== undefined ? { pursuitSpent: patch.pursuitSpent } : {}),
    ...(patch.pursuitClosed !== undefined ? { pursuitClosed: patch.pursuitClosed } : {}),
    ...(patch.deepen !== undefined ? { deepen: patch.deepen } : {}),
    ...(patch.pursuitBonus !== undefined ? { pursuitBonus: patch.pursuitBonus } : {}),
  };
}

function normalizePatch(value: unknown): NodePatch | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  const patch: NodePatch = {};
  if (typeof o.description === "string") patch.description = o.description;
  if (typeof o.category === "string") patch.category = o.category;
  if (typeof o.status === "string" && STATUSES.has(o.status as HypothesisStatus)) patch.status = o.status as HypothesisStatus;
  if (Array.isArray(o.evidence)) patch.evidence = normalizeEvidenceList(o.evidence);
  if (typeof o.lastTouchedAt === "string") patch.lastTouchedAt = o.lastTouchedAt;
  if (typeof o.score === "number" && Number.isFinite(o.score)) patch.score = o.score;
  if (Array.isArray(o.spawnedFrom)) patch.spawnedFrom = o.spawnedFrom.filter((s): s is string => typeof s === "string" && !!s);
  // An explicit EMPTY array is meaningful here: it removes the gates, which is how
  // a finding that turns out to stand alone stops being reported as gated.
  if (Array.isArray(o.requires)) patch.requires = o.requires.filter((r): r is string => typeof r === "string" && !!r);
  if (typeof o.roundIntroduced === "number" && Number.isFinite(o.roundIntroduced)) patch.roundIntroduced = Math.max(0, Math.floor(o.roundIntroduced));
  if (typeof o.timesSelected === "number" && Number.isFinite(o.timesSelected)) patch.timesSelected = Math.max(0, Math.floor(o.timesSelected));
  // `lastSelectedRound: null` is meaningful ("never selected"), so an explicit
  // null must survive the normalizer instead of collapsing to undefined.
  if ("lastSelectedRound" in o) {
    patch.lastSelectedRound = typeof o.lastSelectedRound === "number" && Number.isFinite(o.lastSelectedRound)
      ? Math.max(0, Math.floor(o.lastSelectedRound))
      : null;
  }
  if (typeof o.combinationKind === "string" && COMBINATION_KINDS.includes(o.combinationKind as CombinationKind)) {
    patch.combinationKind = o.combinationKind as CombinationKind;
  }
  const vector = normalizeAttackVector(o.attackVector);
  if (vector) patch.attackVector = vector;
  if (typeof o.segmentId === "string" && o.segmentId) patch.segmentId = o.segmentId;
  if (normalizeRefutation(o.refutation)) patch.refutation = normalizeRefutation(o.refutation)!;
  if (normalizeFalsificationOverride(o.falsificationOverride)) patch.falsificationOverride = normalizeFalsificationOverride(o.falsificationOverride)!;
  if (typeof o.challengedRound === "number" && Number.isFinite(o.challengedRound)) patch.challengedRound = Math.max(0, Math.floor(o.challengedRound));
  // An explicit null is meaningful: it clears the challenge record when a
  // finding leaves `confirmed`, so a re-confirmation is a NEW claim.
  else if ("challengedRound" in o && o.challengedRound === null) patch.challengedRound = null;
  if (typeof o.pursueSpent === "number" && Number.isFinite(o.pursueSpent)) patch.pursueSpent = Math.max(0, Math.floor(o.pursueSpent));
  if (typeof o.severity === "string" && SEVERITIES.includes(o.severity as Severity)) {
    patch.severity = o.severity as Severity;
  }
  if (typeof o.statusReason === "string") patch.statusReason = o.statusReason;
  return patch;
}

/**
 * A note the operator handed to a running audit.
 *
 * Returns null rather than a repaired note when the text is missing: an empty
 * note would be rendered as a heading with nothing under it, which reads as
 * "the operator said something" when they said nothing.
 */
function normalizeOperatorNote(value: unknown): OperatorNote | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  if (typeof o.id !== "string" || !o.id) return null;
  if (typeof o.text !== "string" || !o.text.trim()) return null;
  const delivered =
    typeof o.deliveredRound === "number" && Number.isFinite(o.deliveredRound) ? Math.max(0, Math.floor(o.deliveredRound)) : null;
  return {
    id: o.id,
    text: o.text,
    pinned: o.pinned === true,
    at: typeof o.at === "string" ? o.at : "",
    deliveredRound: delivered,
  };
}

function normalizeRefutation(value: unknown): RefutationAttempt | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  // An empty attempt is no attempt: recording one would satisfy the gate without
  // saying anything, which is worse than not having the gate.
  if (typeof o.attempt !== "string" || !o.attempt.trim()) return null;
  return { at: typeof o.at === "string" ? o.at : "", attempt: o.attempt };
}

function normalizeFalsificationOverride(value: unknown): FalsificationOverride | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  if (typeof o.reason !== "string" || !o.reason.trim()) return null;
  return {
    at: typeof o.at === "string" ? o.at : "",
    reason: o.reason,
    counterexamples: Array.isArray(o.counterexamples)
      ? o.counterexamples.filter((c): c is string => typeof c === "string" && !!c)
      : [],
  };
}

function normalizeVerificationRecord(value: unknown): VerificationRecord | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  const verdicts = ["confirmed", "rejected", "inconclusive"];
  if (typeof o.suggestedVerdict !== "string" || !verdicts.includes(o.suggestedVerdict)) return null;
  const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) ? Math.max(0, Math.floor(v)) : 0);
  return {
    at: typeof o.at === "string" ? o.at : "",
    suggestedVerdict: o.suggestedVerdict as VerificationRecord["suggestedVerdict"],
    survived: num(o.survived),
    falsified: num(o.falsified),
    inconclusive: num(o.inconclusive),
    counterexamples: Array.isArray(o.counterexamples)
      ? o.counterexamples.filter((c): c is string => typeof c === "string" && !!c)
      : [],
  };
}

function normalizeSnapshot(value: unknown): SnapshotPayload | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  if (typeof o.treeId !== "string" || typeof o.rootId !== "string") return null;
  const nodes: Hypothesis[] = [];
  if (Array.isArray(o.nodes)) {
    for (const n of o.nodes) {
      const node = normalizeNode(n);
      if (node) nodes.push(node);
    }
  }
  const selections: SelectionRecord[] = [];
  if (Array.isArray(o.selections)) {
    for (const s of o.selections) {
      const record = normalizeSelectionRecord(s);
      if (record) selections.push(record);
    }
  }
  const consolidations: ConsolidationRecord[] = [];
  if (Array.isArray(o.consolidations)) {
    for (const c of o.consolidations) {
      const record = normalizeConsolidationRecord(c);
      if (record) consolidations.push(record);
    }
  }
  const roundRecords: RoundRecord[] = [];
  if (Array.isArray(o.roundRecords)) {
    for (const r of o.roundRecords) {
      const record = normalizeRoundRecord(r);
      if (record) roundRecords.push(record);
    }
  }
  const segments: ReconSegment[] = [];
  if (Array.isArray(o.segments)) {
    for (const s of o.segments) {
      const segment = normalizeReconSegment(s);
      if (segment) segments.push(segment);
    }
  }
  const segmentRecords: SegmentRecord[] = [];
  if (Array.isArray(o.segmentRecords)) {
    for (const r of o.segmentRecords) {
      const record = normalizeSegmentRecord(r);
      if (record) segmentRecords.push(record);
    }
  }
  const notes: OperatorNote[] = [];
  if (Array.isArray(o.notes)) {
    for (const n of o.notes) {
      const note = normalizeOperatorNote(n);
      if (note && !notes.some((existing) => existing.id === note.id)) notes.push(note);
    }
  }
  return {
    treeId: o.treeId,
    objective: typeof o.objective === "string" ? o.objective : "",
    rootId: o.rootId,
    nodes,
    maxNodeSeq: typeof o.maxNodeSeq === "number" && Number.isFinite(o.maxNodeSeq) ? Math.max(0, Math.floor(o.maxNodeSeq)) : nodes.length,
    rounds: typeof o.rounds === "number" && Number.isFinite(o.rounds) ? Math.max(0, Math.floor(o.rounds)) : 0,
    compactions: typeof o.compactions === "number" && Number.isFinite(o.compactions) ? Math.max(0, Math.floor(o.compactions)) : 0,
    selections,
    consolidations,
    loop: normalizeLoopState(o.loop),
    roundRecords,
    notes,
    segments,
    segmentRecords,
    reconAt: typeof o.reconAt === "string" && o.reconAt ? o.reconAt : null,
    findings: normalizeFindingList(o.findings),
    surfaces: normalizeSurfaceList(o.surfaces),
    observations: Array.isArray(o.observations) ? o.observations.map(normalizeObservation)
      .filter((item): item is SecObservation => item !== null).slice(-SEC_OBSERVATION_WINDOW) : [],
    auditTasks: Array.isArray(o.auditTasks) ? o.auditTasks.map(normalizeAuditTask)
      .filter((item): item is AuditTask => item !== null) : [],
    proposalReviews: Array.isArray(o.proposalReviews) ? o.proposalReviews.map(normalizeAuditProposalReview)
      .filter((item): item is AuditProposalReview => item !== null) : [],
    secNote: typeof o.secNote === "string" && o.secNote ? o.secNote : null,
  };
}

const LOOP_STATUSES = new Set<string>(["running", "paused", "stopped", "complete"]);

function normalizeContract(value: unknown): CompletionContract | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  const minConfirmed = typeof o.minConfirmed === "number" && Number.isFinite(o.minConfirmed) ? Math.max(0, Math.floor(o.minConfirmed)) : 0;
  const categories = Array.isArray(o.categories) ? o.categories.filter((c): c is string => typeof c === "string" && !!c) : undefined;
  return {
    minConfirmed,
    ...(typeof o.minSeverity === "string" && SEVERITIES.includes(o.minSeverity as Severity)
      ? { minSeverity: o.minSeverity as Severity }
      : {}),
    ...(categories && categories.length > 0 ? { categories } : {}),
    requireConsolidated: o.requireConsolidated === true,
    // Legacy contracts predate the tier gate. A finding that rests on an
    // argument was never a finding, so the safe default for an old record is
    // to require an artifact — refusing to complete is recoverable, reporting
    // an opinion as a vulnerability is not.
    requireArtifact: o.requireArtifact !== false,
    requireReproduced: o.requireReproduced === true,
    requireChallenged: o.requireChallenged !== false,
    requireImpact: o.requireImpact === true,
    requireExploitable: o.requireExploitable === true,
    requirePreAuth: o.requirePreAuth === true,
  };
}

/**
 * Round-trip one goal.
 *
 * EVERY FIELD VIA AN ALLOWLIST, for the reason this file has learned twelve times: a field a new record
 * carries but this function does not copy is erased on reload, and the record then says something the run
 * did not mean. `state` defaults to "open" because a goal read back without a state is unfinished, not met.
 */
function normalizeSecGoal(value: unknown): SecGoal | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  const id = typeof o.id === "string" ? o.id.trim() : "";
  const text = typeof o.text === "string" ? o.text.trim() : "";
  if (!/^G-\d+$/.test(id) || text === "") return null;
  const state =
    o.state === "met" || o.state === "abandoned" || o.state === "blocked" || o.state === "inconclusive" ? o.state : "open";
  const count = typeof o.count === "number" && Number.isFinite(o.count) ? Math.max(1, Math.floor(o.count)) : 1;
  const metBy = Array.isArray(o.metBy)
    ? (o.metBy as unknown[]).filter((x): x is string => typeof x === "string" && !!x)
    : [];
  return {
    id,
    at: typeof o.at === "string" ? o.at : "",
    text,
    impact: typeof o.impact === "string" ? o.impact : "",
    ...(typeof o.preAuth === "boolean" ? { preAuth: o.preAuth } : {}),
    ...(o.publicReach === true ? { publicReach: true } : {}),
    ...(o.exposureMode === "assumed" || o.exposureMode === "verified" ? { exposureMode: o.exposureMode } : {}),
    ...(o.authPath === "direct" || o.authPath === "bypass" || o.authPath === "either" ? { authPath: o.authPath } : {}),
    ...(Array.isArray(o.via) ? { via: o.via.filter((x): x is string =>
      typeof x === "string" && /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/.test(x)).slice(0, 8) } : {}),
    ...(o.requireMechanism === true ? { requireMechanism: true } : {}),
    count,
    ...(o.requireReproduced === true ? { requireReproduced: true } : {}),
    state,
    ...(metBy.length > 0 ? { metBy } : {}),
    ...(typeof o.blockedReason === "string" && o.blockedReason ? { blockedReason: o.blockedReason } : {}),
    ...(typeof o.metAt === "string" && o.metAt ? { metAt: o.metAt } : {}),
    ...(typeof o.abandonedReason === "string" && o.abandonedReason ? { abandonedReason: o.abandonedReason } : {}),
    ...(typeof o.inconclusiveReason === "string" && o.inconclusiveReason ? { inconclusiveReason: o.inconclusiveReason } : {}),
  };
}

function normalizeSecConstraint(value: unknown): SecConstraint | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  const id = typeof o.id === "string" ? o.id.trim() : "";
  const text = typeof o.text === "string" ? o.text.trim() : "";
  if (!/^C-\d+$/.test(id) || text === "") return null;
  return { id, kind: o.kind === "allow" ? "allow" : "deny", text };
}

function normalizeSecLoopDeep(value: unknown): SecLoopDeep | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  const findingId = typeof o.findingId === "string" ? o.findingId.trim() : "";
  const category = typeof o.category === "string" ? o.category : "";
  if (!findingId) return null;
  return {
    findingId,
    title: typeof o.title === "string" ? o.title : "",
    ...(typeof o.severity === "string" && (SEVERITIES as readonly string[]).includes(o.severity)
      ? { severity: o.severity as SecLoopDeep["severity"] }
      : {}),
    category,
    parentDir: typeof o.parentDir === "string" && o.parentDir ? o.parentDir : ".",
    // The operator's steer survives the log. Losing it would turn a steered deep run back into a
    // generic one on the next reload — silently, and with no way to tell it had happened.
    ...(typeof o.directive === "string" && o.directive.trim() ? { directive: o.directive.trim() } : {}),
  };
}

function normalizeLoopState(value: unknown): AuditLoopState | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  // THE KIND WHITELIST. `/loopSEC` was added to `AuditLoopKind` and not here, so the
  // loop was written to the log and dropped on the way back in — `/loopsec` reported
  // "Loop started" and then every later command said "no audit loop in this
  // project". Same class as the `Evidence.reproduces` allowlist bug: a new variant
  // of an existing union is invisible until this switch is taught about it.
  if (o.kind !== "goal" && o.kind !== "loop" && o.kind !== "sec") return null;
  const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) ? Math.max(0, Math.floor(v)) : 0);
  return {
    kind: o.kind,
    objective: typeof o.objective === "string" ? o.objective : "",
    contract: normalizeContract(o.contract),
    status: typeof o.status === "string" && LOOP_STATUSES.has(o.status) ? (o.status as AuditLoopState["status"]) : "paused",
    startedAt: typeof o.startedAt === "string" ? o.startedAt : "",
    updatedAt: typeof o.updatedAt === "string" ? o.updatedAt : "",
    round: num(o.round),
    awaitingRound: typeof o.awaitingRound === "number" && Number.isFinite(o.awaitingRound) ? Math.max(0, Math.floor(o.awaitingRound)) : null,
    maxRounds: num(o.maxRounds),
    ...(Array.isArray(o.focus) && o.focus.some((f) => typeof f === "string" && !!f)
      ? { focus: (o.focus as unknown[]).filter((f): f is string => typeof f === "string" && !!f) }
      : {}),
    // AN EMPTY ARRAY IS PRESERVED for `goals`: it is the declaration round's state, and dropping it would
    // turn "this is a goal run, nothing declared yet" into "a plain sweep".
    ...(typeof o.projectStamp === "string" && o.projectStamp ? { projectStamp: o.projectStamp } : {}),
    ...(typeof o.model === "string" && o.model ? { model: o.model } : {}),
    ...(typeof o.thinkingLevel === "string" && o.thinkingLevel ? { thinkingLevel: o.thinkingLevel } : {}),
    ...(Array.isArray(o.goals) ? { goals: (o.goals as unknown[]).map(normalizeSecGoal).filter((g): g is SecGoal => g !== null) } : {}),
    // THE RESEARCH MEMORY, through its own allowlist.
    //
    // This is the EIGHTH field a `loop_updated` allowlist has had to be taught, and it is the one with the
    // worst failure mode: `loop_updated` REPLACES the whole state, and a tick happens after every round — so
    // omitting it here meant the memory was written correctly, read correctly once, and then silently wiped by
    // the very next tick. Measured: the round-3 brief carried the remembered direction and the round-4 reload
    // reported "你有之前的记忆吗" as empty. The research memory is the entire point of the autonomous round;
    // it surviving three lines of allowlist is not optional.
    ...(o.research && typeof o.research === "object"
      ? (() => {
          const r = normalizeResearch(o.research);
          return r ? { research: r } : {};
        })()
      : {}),
    // The goal-distance baseline. Two numbers, both must be there or the plateau restarts from scratch —
    // which is the safe direction (it can only delay a stop, never cause one).
    ...(o.goalBest && typeof o.goalBest === "object" &&
    typeof (o.goalBest as { met?: unknown }).met === "number" &&
    typeof (o.goalBest as { atRound?: unknown }).atRound === "number"
      ? {
          goalBest: {
            met: (o.goalBest as { met: number }).met,
            atRound: (o.goalBest as { atRound: number }).atRound,
            closest:
              typeof (o.goalBest as { closest?: unknown }).closest === "number"
                ? (o.goalBest as { closest: number }).closest
                : null,
          },
        }
      : {}),
    ...(Array.isArray(o.constraints)
      ? { constraints: (o.constraints as unknown[]).map(normalizeSecConstraint).filter((c): c is SecConstraint => c !== null) }
      : {}),
    // THE DEEP-RUN MARKER, round-tripped through its own allowlist. Every field that governs how a
    // round behaves has to survive this function or the run silently stops being the run it was
    // started as — the failure this file has produced five times now.
    ...(normalizeSecLoopDeep(o.deep) ? { deep: normalizeSecLoopDeep(o.deep)! } : {}),
    ...(typeof o.consolidationStall === "number" && Number.isFinite(o.consolidationStall) && o.consolidationStall > 0
      ? { consolidationStall: Math.max(0, Math.floor(o.consolidationStall)) }
      : {}),
    ...(typeof o.coverageRounds === "number" && Number.isFinite(o.coverageRounds) && o.coverageRounds > 0
      ? { coverageRounds: Math.max(0, Math.floor(o.coverageRounds)) }
      : {}),
    // `null` is MEANINGFUL here and is preserved: it is how a spent budget is
    // cleared, and collapsing it to `undefined` would make "spent" and "never
    // set" the same value in the record. Same rule as `challengedRound`.
    ...(typeof o.pauseAfterRound === "number" && Number.isFinite(o.pauseAfterRound)
      ? { pauseAfterRound: Math.max(0, Math.floor(o.pauseAfterRound)) }
      : "pauseAfterRound" in o && o.pauseAfterRound === null
        ? { pauseAfterRound: null }
        : {}),
    plateauWindow: num(o.plateauWindow),
    stallRounds: num(o.stallRounds),
    ...(typeof o.silentStreak === "number" && Number.isFinite(o.silentStreak) && o.silentStreak > 0
      ? { silentStreak: Math.max(0, Math.floor(o.silentStreak)) }
      : {}),
    ...(o.lastModelFailure && typeof o.lastModelFailure === "object" && !Array.isArray(o.lastModelFailure) &&
      typeof (o.lastModelFailure as Record<string, unknown>).round === "number" &&
      typeof (o.lastModelFailure as Record<string, unknown>).at === "string" &&
      typeof (o.lastModelFailure as Record<string, unknown>).summary === "string"
      ? { lastModelFailure: {
          round: num((o.lastModelFailure as Record<string, unknown>).round),
          at: String((o.lastModelFailure as Record<string, unknown>).at).slice(0, 40),
          summary: String((o.lastModelFailure as Record<string, unknown>).summary).slice(0, 400),
          ...(typeof (o.lastModelFailure as Record<string, unknown>).model === "string"
            ? { model: String((o.lastModelFailure as Record<string, unknown>).model).slice(0, 120) } : {}),
        } }
      : {}),
    ...(typeof o.researchIdleRounds === "number" && Number.isFinite(o.researchIdleRounds) && o.researchIdleRounds > 0
      ? { researchIdleRounds: Math.max(0, Math.floor(o.researchIdleRounds)) }
      : {}),
    ...(o.blockerLoop && typeof o.blockerLoop === "object" && !Array.isArray(o.blockerLoop) &&
      typeof (o.blockerLoop as Record<string, unknown>).signature === "string" &&
      typeof (o.blockerLoop as Record<string, unknown>).rounds === "number"
      ? { blockerLoop: { signature: String((o.blockerLoop as Record<string, unknown>).signature).slice(0, 2400),
        rounds: Math.min(1000, num((o.blockerLoop as Record<string, unknown>).rounds)) } } : {}),
    // A loop written before these fields existed has no banked pause time and is
    // not mid-pause, which is exactly what these defaults say.
    pausedMs: num(o.pausedMs),
    pausedAt: typeof o.pausedAt === "string" && o.pausedAt ? o.pausedAt : null,
    endedAt: typeof o.endedAt === "string" && o.endedAt ? o.endedAt : null,
    ...(o.widgetHidden === true ? { widgetHidden: true } : {}),
    ...(typeof o.stopReason === "string" && o.stopReason ? { stopReason: o.stopReason } : {}),
    ...(typeof o.pausedReason === "string" && o.pausedReason ? { pausedReason: o.pausedReason } : {}),
  };
}

function normalizeRoundRecord(value: unknown): RoundRecord | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) ? Math.max(0, Math.floor(v)) : 0);
  return {
    round: num(o.round),
    at: typeof o.at === "string" ? o.at : "",
    kind: typeof o.kind === "string" && ROUND_KINDS.includes(o.kind as RoundKind) ? (o.kind as RoundKind) : "verify",
    // NULL IS A VALUE for this field (the record type says `string | null`), so a JSON null is preserved
    // rather than dropped — dropping it turns "this round has no segment" into "nobody recorded one".
    segmentId: typeof o.segmentId === "string" && o.segmentId ? o.segmentId : null,
    nodeId: typeof o.nodeId === "string" && o.nodeId ? o.nodeId : null,
    nodeStatusAtStart: typeof o.nodeStatusAtStart === "string" && STATUSES.has(o.nodeStatusAtStart as HypothesisStatus)
      ? (o.nodeStatusAtStart as HypothesisStatus)
      : null,
    nodeEvidenceAtStart: num(o.nodeEvidenceAtStart),
    confirmedAtStart: num(o.confirmedAtStart),
    // A record written before this field existed gets 0, which makes a pursue
    // round look like it added nothing — the safe direction, because it CLOSES a
    // pursuit rather than extending one on bad information.
    nodeCountAtStart: num(o.nodeCountAtStart),
    // ABSENT means "not a sec round", and that is different from 0. Defaulting it
    // to 0 would make every hypothesis round look like a sec round with an empty
    // baseline, and `evaluateRound` would judge it by the wrong signal.
    ...(typeof o.findingCountAtStart === "number" && Number.isFinite(o.findingCountAtStart)
      ? { findingCountAtStart: Math.max(0, Math.floor(o.findingCountAtStart)) }
      : {}),
    ...(typeof o.surfaceId === "string" && o.surfaceId ? { surfaceId: o.surfaceId } : {}),
    ...(typeof o.findingId === "string" && o.findingId ? { findingId: o.findingId } : {}),
    ...(typeof o.pursuitBlockersAtStart === "string" ? { pursuitBlockersAtStart: o.pursuitBlockersAtStart } : {}),
    // RoundRecord.surfaceWasDigging — THE SIXTH field this file has had to be taught, and
    // the first one that landed in the WRONG normalizer: this anchor (a `surfaceId` string)
    // appears in both `normalizeFinding` and `normalizeRoundRecord`, and `replace(…, 1)`
    // took the earlier one. The symptom was a depth round still burning a plateau slot,
    // because the flag was never read back.
    ...(o.surfaceWasDigging === true ? { surfaceWasDigging: true } : {}),
    ...(o.surfacePhase === true ? { surfacePhase: true } : {}),
    ...(typeof o.surfaceCountAtStart === "number" && Number.isFinite(o.surfaceCountAtStart)
      ? { surfaceCountAtStart: Math.max(0, Math.floor(o.surfaceCountAtStart)) }
      : {}),
    ...(typeof o.surfaceExaminedAtStart === "number" && Number.isFinite(o.surfaceExaminedAtStart)
      ? { surfaceExaminedAtStart: Math.max(0, Math.floor(o.surfaceExaminedAtStart)) }
      : {}),
    // A field a new round record carries but this function does not copy is erased on reload — the
    // failure this file has produced six times.
    ...(typeof o.toolCallsAtStart === "number" && Number.isFinite(o.toolCallsAtStart)
      ? { toolCallsAtStart: Math.max(0, Math.floor(o.toolCallsAtStart)) }
      : {}),
    ...(typeof o.observationCountAtStart === "number" && Number.isFinite(o.observationCountAtStart)
      ? { observationCountAtStart: Math.max(0, Math.floor(o.observationCountAtStart)) }
      : {}),
    summary: Array.isArray(o.summary) ? o.summary.filter((s): s is string => typeof s === "string") : [],
    ...(typeof o.detail === "string" && o.detail ? { detail: o.detail } : {}),
  };
}

function normalizeReconSegment(value: unknown): ReconSegment | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  if (typeof o.id !== "string" || !o.id) return null;
  if (typeof o.text !== "string" || !o.text) return null;
  const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) ? Math.max(0, Math.floor(v)) : 0);
  return {
    id: o.id,
    index: num(o.index),
    paragraphs: num(o.paragraphs),
    text: o.text,
    hash: typeof o.hash === "string" ? o.hash : "",
  };
}

function normalizeSegmentRecord(value: unknown): SegmentRecord | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  if (typeof o.segmentId !== "string" || !o.segmentId) return null;
  const outcome = o.outcome === "nothing-found" ? "nothing-found" : "produced";
  return {
    segmentId: o.segmentId,
    at: typeof o.at === "string" ? o.at : "",
    outcome,
    hypothesisIds: Array.isArray(o.hypothesisIds) ? o.hypothesisIds.filter((h): h is string => typeof h === "string" && !!h) : [],
    ...(typeof o.note === "string" && o.note ? { note: o.note } : {}),
  };
}

const TRIGGERS = new Set<string>(["interval", "new-finding", "manual"]);

/** Tolerant consolidation-record parser. A damaged history entry must not lose
 * the tree, and an unknown trigger is dropped rather than trusted. */
function normalizeConsolidationRecord(value: unknown): ConsolidationRecord | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) ? Math.max(0, Math.floor(v)) : 0);
  const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((s): s is string => typeof s === "string") : []);
  return {
    round: num(o.round),
    at: typeof o.at === "string" ? o.at : "",
    trigger: typeof o.trigger === "string" && TRIGGERS.has(o.trigger) ? (o.trigger as ConsolidationTrigger) : "manual",
    confirmedIds: strings(o.confirmedIds),
    pairKeys: strings(o.pairKeys),
    singleIds: strings(o.singleIds),
    skipped: typeof o.skipped === "string" ? o.skipped : null,
  };
}

const CONSTRAINTS = new Set<string>(["max-same-node-rounds", "max-consecutive-depth", "max-category-ratio"]);

/** Tolerant selection-record parser: a damaged history entry must not lose the
 * whole tree, and an unknown constraint name is dropped rather than trusted. */
function normalizeSelectionRecord(value: unknown): SelectionRecord | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  if (typeof o.nodeId !== "string" || !o.nodeId) return null;
  const b = (o.breakdown ?? {}) as Record<string, unknown>;
  const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) ? v : 0);
  const vetoes: SelectionRecord["vetoes"] = [];
  if (Array.isArray(o.vetoes)) {
    for (const v of o.vetoes) {
      if (!v || typeof v !== "object") continue;
      const vo = v as Record<string, unknown>;
      if (typeof vo.nodeId !== "string" || typeof vo.constraint !== "string" || !CONSTRAINTS.has(vo.constraint)) continue;
      vetoes.push({ nodeId: vo.nodeId, constraint: vo.constraint as SelectionRecord["vetoes"][number]["constraint"], detail: typeof vo.detail === "string" ? vo.detail : "" });
    }
  }
  const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((s): s is string => typeof s === "string") : []);
  return {
    round: num(o.round),
    nodeId: o.nodeId,
    at: typeof o.at === "string" ? o.at : "",
    score: num(o.score),
    breakdown: {
      novelty: num(b.novelty),
      evidence: num(b.evidence),
      categoryDiversity: num(b.categoryDiversity),
      depthPenalty: num(b.depthPenalty),
      recencyPenalty: num(b.recencyPenalty),
      blockedPenalty: num(b.blockedPenalty),
      gateBoost: num(b.gateBoost),
      focusBoost: num(b.focusBoost),
      testingBoost: num(b.testingBoost),
      total: num(b.total),
    },
    reasons: strings(o.reasons),
    vetoes,
    relaxations: strings(o.relaxations),
    candidates: num(o.candidates),
    populationSkew: strings(o.populationSkew),
  };
}

/**
 * Merge a node update over the previous node.
 *
 * `present` is the key set of the raw patch. Presence — not value — decides
 * what wins: a status-only patch omits `category`, and the normalizer's
 * default for a missing category would otherwise reset a node's category to
 * "other" on every status change. (`spawnedFrom`/`evidence` are the
 * exception: an explicitly empty array is a clear, so it is skipped only when
 * the patch did not carry the key at all.)
 */
export function applyPatch(prev: Hypothesis, patch: NodePatch, present?: ReadonlySet<string>): Hypothesis {
  const next: Hypothesis = { ...prev };
  const keys = present ?? new Set(Object.keys(patch));
  const target = next as unknown as Record<string, unknown>;
  for (const [key, value] of Object.entries(patch) as [keyof NodePatch, unknown][]) {
    if (value === undefined) continue;
    if (present && !keys.has(key)) continue;
    if ((key === "evidence" || key === "spawnedFrom") && Array.isArray(value) && value.length === 0) continue;
    target[key] = value;
  }
  return next;
}

// -----------------------------------------------------------------
// Fold
// -----------------------------------------------------------------

/** An empty snapshot for a project with no tree yet. */
export function emptySnapshot(): TreeSnapshot {
  return {
    treeId: "",
    objective: "",
    rootId: "",
    nodes: [],
    byId: new Map(),
    order: [],
    selections: [],
    consolidations: [],
    loop: null,
    roundRecords: [],
    notes: [],
    segments: [],
    segmentRecords: [],
    reconAt: null,
    findings: [],
    surfaces: [],
    observations: [],
    auditTasks: [],
    proposalReviews: [],
    secNote: null,
    maxNodeSeq: 0,
    rounds: 0,
    tornLines: 0,
    compactions: 0,
    updatedAt: "",
  };
}

/**
 * Fold a parsed event stream into a snapshot.
 *
 * Latest record wins per node id. The fold is pure so it can be tested
 * against hand-written logs, including deliberately damaged ones.
 */
export function foldEvents(events: readonly TreeEvent[]): TreeSnapshot {
  let treeId = "";
  let objective = "";
  let rootId = "";
  let maxNodeSeq = 0;
  let rounds = 0;
  let compactions = 0;
  let updatedAt = "";
  let selections: SelectionRecord[] = [];
  let consolidations: ConsolidationRecord[] = [];
  let loop: AuditLoopState | null = null;
  /**
   * A research state that arrived BEFORE the loop that holds it.
   *
   * `research_updated` is written by a run that already exists, so in practice the loop is always there first
   * — but the log is append-only and hand-editable, and a state that silently vanished because of ordering
   * would be exactly the "written but dropped on the way back in" defect this file has had before.
   */
  let pendingResearch: SecResearch | null = null;
  let roundRecords: RoundRecord[] = [];
  let segments: ReconSegment[] = [];
  let segmentRecords: SegmentRecord[] = [];
  let reconAt: string | null = null;
  let findings: SecFinding[] = [];
  let surfaces: SecSurface[] = [];
  let observations: SecObservation[] = [];
  let auditTasks: AuditTask[] = [];
  let proposalReviews: AuditProposalReview[] = [];
  let secNote: string | null = null;
  let notes: OperatorNote[] = [];
  const order: string[] = [];
  const byId = new Map<string, Hypothesis>();

  const pushSelection = (record: SelectionRecord): void => {
    selections.push(record);
    if (selections.length > HISTORY_WINDOW) selections = selections.slice(-HISTORY_WINDOW);
  };
  const pushConsolidation = (record: ConsolidationRecord): void => {
    consolidations.push(record);
    if (consolidations.length > CONSOLIDATION_HISTORY_WINDOW) {
      consolidations = consolidations.slice(-CONSOLIDATION_HISTORY_WINDOW);
    }
  };
  const pushRoundDetail = (record: RoundRecord): void => {
    // MERGE WHEN THE ROUND IS ALREADY THERE.
    //
    // A round is logged TWICE: once when it is prepared (kind, baselines, summary) and once when it is
    // evaluated (`detail` and `produced` only exist after that). Pushing both would list the round twice in
    // every report; ignoring the second threw the diary away — which is what happened, so `detail` was
    // computed for every round and persisted for none.
    const i = roundRecords.findIndex((r) => r.round === record.round);
    if (i >= 0) {
      roundRecords[i] = { ...roundRecords[i]!, ...record };
      return;
    }
    roundRecords.push(record);
    if (roundRecords.length > ROUND_HISTORY_WINDOW) roundRecords = roundRecords.slice(-ROUND_HISTORY_WINDOW);
  };
  const pushSegmentRecord = (record: SegmentRecord): void => {
    segmentRecords.push(record);
    if (segmentRecords.length > SEGMENT_HISTORY_WINDOW) segmentRecords = segmentRecords.slice(-SEGMENT_HISTORY_WINDOW);
  };
  // Operator notes are deliberately NOT windowed. Everything else here is an
  // observation that can be re-derived by re-reading the project; a note is the
  // only thing in the ledger that exists nowhere else, so dropping one would
  // lose an instruction the operator gave and nothing could recover it.
  const pushNote = (note: OperatorNote): void => {
    if (notes.some((n) => n.id === note.id)) return;
    notes.push(note);
  };

  const put = (node: Hypothesis, at: string): void => {
    if (!byId.has(node.id)) order.push(node.id);
    byId.set(node.id, node);
    if (at) updatedAt = at;
  };

  for (const event of events) {
    switch (event.type) {
      case "tree_created": {
        treeId = event.treeId;
        objective = event.objective;
        if (event.at) updatedAt = event.at;
        break;
      }
      case "node_added": {
        put(event.node, event.at);
        maxNodeSeq = Math.max(maxNodeSeq, seqOf(event.node.id));
        if (event.node.parentId === null) rootId = event.node.id;
        break;
      }
      case "verification_recorded": {
        const target = byId.get(event.id);
        // A verification for a node that is not in the tree is ignored rather
        // than creating one: the node is the record, this is an annotation.
        if (target) put({ ...target, lastVerification: event.record }, event.at);
        if (event.at) updatedAt = event.at;
        break;
      }
      case "node_updated": {
        const prev = byId.get(event.id);
        if (!prev) break; // an update for a node the log never added
        put(applyPatch(prev, event.patch), event.at);
        break;
      }
      case "round_recorded": {
        rounds = Math.max(rounds, event.round);
        if (event.at) updatedAt = event.at;
        break;
      }
      case "selection_recorded": {
        pushSelection(event.record);
        if (event.at) updatedAt = event.at;
        break;
      }
      case "consolidation_recorded": {
        pushConsolidation(event.record);
        if (event.at) updatedAt = event.at;
        break;
      }
      case "loop_updated": {
        loop = event.loop
          ? pendingResearch
            ? { ...event.loop, research: pendingResearch }
            : event.loop
          : null;
        pendingResearch = null;
        if (event.at) updatedAt = event.at;
        break;
      }
      case "research_updated": {
        // Same shape as `goal_recorded` below: narrow, then copy. Declaring the local as
        // `AuditLoopState | null` and narrowing THAT made the spread a `never` — the pattern in this file is
        // to narrow `loop` first and bind an already-narrowed local.
        if (loop) {
          const base: AuditLoopState = loop;
          loop = { ...base, research: event.research };
        } else {
          pendingResearch = event.research;
        }
        if (event.at) updatedAt = event.at;
        break;
      }
      case "operator_note_recorded": {
        pushNote(event.note);
        if (event.at) updatedAt = event.at;
        break;
      }
      case "operator_note_delivered": {
        const target = notes.find((n) => n.id === event.id);
        // A delivery for an unknown note is ignored rather than creating one:
        // the note is the record, the delivery is only an annotation on it.
        if (target && target.deliveredRound === null) {
          notes = notes.map((n) => (n.id === event.id ? { ...n, deliveredRound: event.round } : n));
        }
        if (event.at) updatedAt = event.at;
        break;
      }
      case "round_detail": {
        pushRoundDetail(event.record);
        rounds = Math.max(rounds, event.record.round);
        if (event.at) updatedAt = event.at;
        break;
      }
      case "recon_submitted": {
        // A recon submission REPLACES the segment inventory. Segment ids are
        // content+position derived, so a note the model edited keeps the ids of
        // the segments whose text did not change — and only those segments stay
        // covered.
        segments = [...event.segments];
        reconAt = event.at || reconAt;
        if (event.at) updatedAt = event.at;
        break;
      }
      case "finding_recorded": {
        // Append-only and never windowed: see TreeEvent. A duplicate id would make
        // the report count the same finding twice, so it is dropped rather than
        // trusted.
        if (!findings.some((f) => f.id === event.finding.id)) findings = [...findings, event.finding];
        if (event.at) updatedAt = event.at;
        break;
      }
      case "finding_updated": {
        findings = findings.map((f) => (f.id === event.id ? applyFindingPatch(f, event.patch) : f));
        if (event.at) updatedAt = event.at;
        break;
      }
      case "sec_recon_submitted": {
        secNote = event.note;
        if (event.at) updatedAt = event.at;
        break;
      }
      case "goal_recorded": {
        // `goals` is PRESENT-or-absent on the loop, and this event is what makes it present: a goal run is
        // one whose loop carries the array, and the declaration round is an empty one.
        if (loop) {
          const goals: SecGoal[] = Array.isArray(loop.goals) ? loop.goals : [];
          if (!goals.some((g) => g.id === event.goal.id)) {
            const base: AuditLoopState = loop;
            loop = { ...base, goals: [...goals, event.goal] };
          }
        }
        if (event.at) updatedAt = event.at;
        break;
      }
      case "goal_updated": {
        if (loop && Array.isArray(loop.goals)) {
          const base: AuditLoopState = loop;
          loop = { ...base, goals: loop.goals.map((g) => (g.id === event.id ? event.goal : g)) };
        }
        if (event.at) updatedAt = event.at;
        break;
      }
      case "constraint_recorded": {
        if (loop) {
          const list: SecConstraint[] = Array.isArray(loop.constraints) ? loop.constraints : [];
          if (!list.some((c) => c.id === event.constraint.id)) {
            const base: AuditLoopState = loop;
            loop = { ...base, constraints: [...list, event.constraint] };
          }
        }
        if (event.at) updatedAt = event.at;
        break;
      }
      case "observation_recorded": {
        // Append-only, and a duplicate id is dropped for the same reason surfaces are: two records
        // with one id make every later lookup ambiguous.
        if (!observations.some((x) => x.id === event.observation.id)) {
          observations = [...observations, event.observation];
          if (observations.length > SEC_OBSERVATION_WINDOW) {
            observations = observations.slice(-SEC_OBSERVATION_WINDOW);
          }
        }
        if (event.at) updatedAt = event.at;
        break;
      }
      case "surface_recorded": {
        // Append-only, and a duplicate id is dropped rather than trusted: the report
        // counts examined/total, and a double-counted item makes that ratio a lie.
        if (!surfaces.some((x) => x.id === event.surface.id)) surfaces = [...surfaces, event.surface];
        if (event.at) updatedAt = event.at;
        break;
      }
      case "surface_updated": {
        surfaces = surfaces.map((x) => (x.id === event.id ? applySurfacePatch(x, event.patch) : x));
        if (event.at) updatedAt = event.at;
        break;
      }
      case "audit_task_recorded": {
        if (!auditTasks.some((item) => item.taskId === event.task.taskId)) auditTasks = [...auditTasks, event.task];
        if (event.at) updatedAt = event.at;
        break;
      }
      case "audit_task_updated": {
        auditTasks = auditTasks.map((item) => item.taskId === event.task.taskId &&
          item.runDir === event.task.runDir && item.requestId === event.task.requestId &&
          item.ownerSessionId === event.task.ownerSessionId && item.goalId === event.task.goalId &&
          item.role === event.task.role ? event.task : item);
        if (event.at) updatedAt = event.at;
        break;
      }
      case "audit_proposal_reviewed": {
        proposalReviews = [...proposalReviews.filter((item) => item.proposalId !== event.review.proposalId), event.review];
        if (event.at) updatedAt = event.at;
        break;
      }
      case "segment_recorded": {
        pushSegmentRecord(event.record);
        if (event.at) updatedAt = event.at;
        break;
      }
      case "snapshot": {
        // A snapshot REPLACES the folded state; events after it are folded on
        // top. That is what makes compaction bounded without a rewrite.
        order.length = 0;
        byId.clear();
        treeId = event.snapshot.treeId;
        objective = event.snapshot.objective;
        rootId = event.snapshot.rootId;
        maxNodeSeq = event.snapshot.maxNodeSeq;
        rounds = Math.max(rounds, event.snapshot.rounds);
        compactions = Math.max(compactions, event.snapshot.compactions);
        selections = event.snapshot.selections.slice(-HISTORY_WINDOW);
        consolidations = event.snapshot.consolidations.slice(-CONSOLIDATION_HISTORY_WINDOW);
        loop = event.snapshot.loop;
        roundRecords = event.snapshot.roundRecords.slice(-ROUND_HISTORY_WINDOW);
        // Notes are replaced, not merged: the snapshot IS the folded state of
        // every note event before it, so merging would be a no-op that hides a
        // genuinely missing note behind a stale one.
        notes = [...(event.snapshot.notes ?? [])];
        segments = [...event.snapshot.segments];
        segmentRecords = event.snapshot.segmentRecords.slice(-SEGMENT_HISTORY_WINDOW);
        reconAt = event.snapshot.reconAt;
        // Findings are NOT windowed — see TreeEvent. A snapshot carries all of
        // them, because dropping one would silently shrink the deliverable.
        findings = [...(event.snapshot.findings ?? [])];
        surfaces = [...(event.snapshot.surfaces ?? [])];
        observations = [...(event.snapshot.observations ?? [])].slice(-SEC_OBSERVATION_WINDOW);
        auditTasks = [...(event.snapshot.auditTasks ?? [])];
        proposalReviews = [...(event.snapshot.proposalReviews ?? [])];
        secNote = event.snapshot.secNote ?? null;
        for (const node of event.snapshot.nodes) put(node, event.at);
        if (event.at) updatedAt = event.at;
        break;
      }
    }
  }

  const nodes = order.map((id) => byId.get(id)!);
  for (const node of nodes) maxNodeSeq = Math.max(maxNodeSeq, seqOf(node.id));
  if (!rootId) {
    const root = nodes.find((n) => n.parentId === null);
    if (root) rootId = root.id;
  }

  return {
    treeId, objective, rootId, nodes, byId, order, selections, consolidations, loop, roundRecords,
    notes, segments, segmentRecords, reconAt, findings, surfaces, observations, auditTasks, proposalReviews, secNote, maxNodeSeq, rounds, tornLines: 0, compactions, updatedAt,
  };
}

function seqOf(id: string): number {
  const m = /^H-(\d+)$/.exec(id);
  return m ? Number(m[1]) : 0;
}

// -----------------------------------------------------------------
// I/O
// -----------------------------------------------------------------

export interface LoadResult {
  snapshot: TreeSnapshot;
  /** Lines with no terminating newline (crash artifact). */
  torn: number;
  /** Complete lines that were not valid events (real corruption). */
  malformed: number;
  /** Complete lines carrying an event type this build does not know. */
  unknown: number;
  /** True when the log exists but could not be read at all. */
  readError?: string;
}

/**
 * Read and fold the log.
 *
 * Never throws: a missing log is an empty tree, and an unreadable log is an
 * empty tree PLUS a `readError` the caller must surface. Failing closed on an
 * empty snapshot would silently discard a real audit.
 */
export function load(projectRoot: string): LoadResult {
  return loadFrom(treeLogPath(projectRoot));
}

/** The `/loopsec` twin of `load`: same fold, same failure semantics, a different log. */
export function loadSec(projectRoot: string): LoadResult {
  return loadFrom(secTreeLogPath(projectRoot));
}

/** Final verdicts replay the canonical JSONL once, independent of SQLite projections. */
export function loadSecCanonical(projectRoot: string, runDir?: string): LoadResult {
  const file = runDir === undefined ? secTreeLogPath(projectRoot)
    : (() => { const dir = resolveRunDir(projectRoot, runDir); return dir ? path.join(dir, TREE_LOG_NAME) : ""; })();
  if (!file) return { snapshot: emptySnapshot(), torn: 0, malformed: 0, unknown: 0,
    readError: "invalid run directory" };
  try {
    const parsed = parseEvents(fs.readFileSync(file, "utf8"));
    const snapshot = foldEvents(parsed.events);
    snapshot.tornLines = parsed.torn;
    return { snapshot, torn: parsed.torn, malformed: parsed.malformed, unknown: parsed.unknown };
  } catch (error) {
    return { snapshot: emptySnapshot(), torn: 0, malformed: 0, unknown: 0,
      readError: error instanceof Error ? error.message : String(error) };
  }
}

/**
 * Load a SPECIFIC run by its directory, relative to `.pi-loopsec`.
 *
 * `loadSec` follows the pointer, so a run you are ABOUT to activate cannot be read through it — and
 * `deep` has to look at an existing deep run before pointing the project at it, to decide between
 * reopening it and creating one. Returns null for a path that escapes the state directory, the same
 * rule as `setActiveRun` and for the same reason.
 */
export function loadSecIn(projectRoot: string, dir: string): LoadResult | null {
  const resolved = resolveActiveDir(projectRoot, dir);
  if (!resolved) return null;
  return loadFrom(path.join(resolved, TREE_LOG_NAME));
}

/**
 * Copy a folded snapshot so every caller owns its ARRAYS.
 *
 * The fold is cached by (size, mtime) — see `loadFrom` — and a cache hit that handed out the SAME object
 * would let one caller's `push` corrupt every later read, for the rest of the process. Copying the arrays
 * costs microseconds; re-parsing and re-folding an append-only log costs milliseconds (measured: 40x).
 *
 * EVERY ARRAY AND MAP IS COPIED GENERICALLY, by iterating the object's own keys rather than naming the
 * fields. Naming them means the next field added to `TreeSnapshot` is silently shared with the cache, and
 * this file has already produced eleven bugs of exactly that shape ("the new field is not in the list").
 *
 * The RECORDS INSIDE the arrays are still shared, and that is the existing convention: every update in this
 * module replaces a record (`applyFindingPatch` returns a new object) instead of mutating one.
 */
function copySnapshot(snapshot: TreeSnapshot): TreeSnapshot {
  const out: Record<string, unknown> = { ...snapshot };
  for (const [key, value] of Object.entries(snapshot)) {
    if (Array.isArray(value)) out[key] = [...value];
    else if (value instanceof Map) out[key] = new Map(value);
  }
  return out as unknown as TreeSnapshot;
}

/**
 * The fold, memoised on the log's (size, mtime).
 *
 * WHY IT IS WORTH IT: a round calls `loadSec` three to four times (the driver, the tick, the tool that just
 * ran, the report writer), and each call re-parsed and re-folded the WHOLE append-only log. The log only
 * ever grows, so a (size, mtime) pair identifies its content exactly — an append changes the size, a
 * truncation by `repairTornTail` changes it too, and nothing else writes this file.
 *
 * A cache MISS is the normal path for a round that appended something; the win is every read AFTER the last
 * write in that round, which is most of them.
 */
interface FoldCacheEntry {
  size: number;
  mtimeMs: number;
  result: LoadResult;
}
const foldCache = new Map<string, FoldCacheEntry>();

/** Drop the memo for one log. Exported for tests and for anything that moves a log by hand. */
export function forgetFold(file: string): void {
  foldCache.delete(file);
}

function loadFrom(file: string): LoadResult {
  let text: string;
  let stat: fs.Stats | null = null;
  try {
    if (!fs.existsSync(file)) {
      // A missing log is not cached: the file may appear, and an empty answer is cheap to rebuild.
      foldCache.delete(file);
      return { snapshot: emptySnapshot(), torn: 0, malformed: 0, unknown: 0 };
    }
    const st = fs.statSync(file);
    stat = st;
    const hit = foldCache.get(file);
    if (hit && hit.size === stat.size && hit.mtimeMs === stat.mtimeMs) {
      return { ...hit.result, snapshot: copySnapshot(hit.result.snapshot) };
    }
    const checkpoint = readRunCheckpoint(file, st);
    if (checkpoint) {
      const tailSize = st.size - checkpoint.offset;
      if (tailSize >= 0 && tailSize <= 20_000_000) {
        const tail = readLogTail(file, checkpoint.offset, tailSize);
        if (tail !== undefined) {
          const parsedTail = parseEvents(tail);
          if (parsedTail.torn === 0 && parsedTail.malformed === 0) {
            const base: TreeEvent = { type: "snapshot", at: checkpoint.at, snapshot: checkpoint.payload };
            const snapshot = foldEvents([base, ...parsedTail.events]);
            const result: LoadResult = { snapshot, torn: 0,
              malformed: checkpoint.malformed, unknown: checkpoint.unknown + parsedTail.unknown };
            foldCache.set(file, { size: st.size, mtimeMs: st.mtimeMs, result });
            if (tailSize) writeRunProjection(file, st, snapshot.updatedAt, snapshotPayload(snapshot),
              snapshot, result.malformed, result.unknown, parsedTail.events);
            return { ...result, snapshot: copySnapshot(snapshot) };
          }
        }
      }
    }
    text = fs.readFileSync(file, "utf-8");
  } catch (error) {
    return {
      snapshot: emptySnapshot(),
      torn: 0,
      malformed: 0,
      unknown: 0,
      readError: error instanceof Error ? error.message : String(error),
    };
  }
  const parsed = parseEvents(text);
  const snapshot = foldEvents(parsed.events);
  snapshot.tornLines = parsed.torn;
  const result: LoadResult = { snapshot, torn: parsed.torn, malformed: parsed.malformed, unknown: parsed.unknown };
  // Only a CLEAN read is memoised: a read that reported torn or malformed lines is a log somebody should look
  // at, and caching it would serve the same damaged answer until the next append.
  if (stat && parsed.torn === 0 && parsed.malformed === 0) {
    foldCache.set(file, { size: stat.size, mtimeMs: stat.mtimeMs, result });
    writeRunProjection(file, stat, snapshot.updatedAt, snapshotPayload(snapshot), snapshot,
      parsed.malformed, parsed.unknown);
  }
  return { ...result, snapshot: copySnapshot(result.snapshot) };
}

/** Append one event. Returns false when the write failed — callers must
 * surface that, never assume success. */
export function appendEvent(projectRoot: string, event: TreeEvent): boolean {
  return appendTo(treeLogPath(projectRoot), event);
}

/** The `/loopsec` twin of `appendEvent`. */
export function appendSecEvent(projectRoot: string, event: TreeEvent): boolean {
  return appendTo(secTreeLogPath(projectRoot), event);
}

export function appendSecEventIn(projectRoot: string, dir: string, event: TreeEvent): boolean {
  const resolved = resolveRunDir(projectRoot, dir);
  return resolved !== null && appendTo(path.join(resolved, TREE_LOG_NAME), event);
}

function appendTo(file: string, event: TreeEvent): boolean {
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    // `"a"` opens with O_APPEND and the descriptor is closed by this call:
    // one write, no rename, no link, no held lock.
    fs.appendFileSync(file, serializeEvent(event), "utf-8");
    return true;
  } catch {
    return false;
  }
}

export function nowIso(): string {
  return new Date().toISOString();
}

export function newTreeId(): string {
  return `T-${randomUUID().slice(0, 8)}`;
}

/** Stable short hash of an assertion, used to detect an exact duplicate
 * hypothesis recorded twice under different ids. */
export function descriptionKey(description: string): string {
  const normalized = description
    .toLowerCase()
    .replace(/[`'"“”‘’]/g, "")
    .replace(/[^\p{L}\p{N}]+/gu, " ")
    .trim()
    .replace(/\s+/g, " ");
  return createHash("sha256").update(normalized).digest("hex").slice(0, 16);
}

// -----------------------------------------------------------------
// Compaction (append-only)
// -----------------------------------------------------------------

/** Records-after-snapshot threshold at which `compactIfNeeded` fires. */
export const COMPACT_AFTER_EVENTS = 400;

function snapshotPayload(snapshot: TreeSnapshot): SnapshotPayload {
  return {
    treeId: snapshot.treeId, objective: snapshot.objective, rootId: snapshot.rootId,
    nodes: snapshot.nodes, maxNodeSeq: snapshot.maxNodeSeq, rounds: snapshot.rounds,
    compactions: snapshot.compactions, selections: snapshot.selections.slice(-HISTORY_WINDOW),
    consolidations: snapshot.consolidations.slice(-CONSOLIDATION_HISTORY_WINDOW), loop: snapshot.loop,
    roundRecords: snapshot.roundRecords.slice(-ROUND_HISTORY_WINDOW), notes: snapshot.notes,
    segments: [...snapshot.segments], segmentRecords: snapshot.segmentRecords.slice(-SEGMENT_HISTORY_WINDOW),
    reconAt: snapshot.reconAt, findings: [...snapshot.findings], surfaces: [...snapshot.surfaces],
    observations: [...snapshot.observations],
    auditTasks: [...snapshot.auditTasks], proposalReviews: [...snapshot.proposalReviews], secNote: snapshot.secNote,
  };
}

/** Count the events after the newest snapshot. This is the read cost the
 * next `load()` will pay. */
export function eventsSinceSnapshot(projectRoot: string): number {
  const file = treeLogPath(projectRoot);
  try {
    if (!fs.existsSync(file)) return 0;
    const { events } = parseEvents(fs.readFileSync(file, "utf-8"));
    let lastSnapshot = -1;
    events.forEach((e, i) => {
      if (e.type === "snapshot") lastSnapshot = i;
    });
    return events.length - lastSnapshot - 1;
  } catch {
    return 0;
  }
}

/**
 * Append a snapshot of the current folded state.
 *
 * This is compaction, NOT a rewrite: the file is only ever appended to. Read
 * cost becomes O(nodes) instead of O(events).
 *
 * Refuses to compact a tree with no root (nothing to snapshot) or when a
 * snapshot would be larger than the events it subsumes (a young tree).
 */
export function compact(projectRoot: string): boolean {
  const { snapshot, readError } = load(projectRoot);
  if (readError || !snapshot.rootId || snapshot.nodes.length === 0) return false;
  const since = eventsSinceSnapshot(projectRoot);
  if (since === 0) return false;
  const payload: SnapshotPayload = { ...snapshotPayload(snapshot), compactions: snapshot.compactions + 1 };
  return appendEvent(projectRoot, { type: "snapshot", at: nowIso(), snapshot: payload });
}

/** Compact when the log has grown past the threshold. Returns whether a
 * snapshot was written. */
export function compactIfNeeded(projectRoot: string, threshold = COMPACT_AFTER_EVENTS): boolean {
  if (eventsSinceSnapshot(projectRoot) < threshold) return false;
  return compact(projectRoot);
}

// -----------------------------------------------------------------
// Crash recovery
// -----------------------------------------------------------------

export interface RepairResult {
  repaired: boolean;
  /** Bytes removed from the torn tail (0 when nothing was torn). */
  droppedBytes: number;
  reason: string;
}

/**
 * Truncate a torn tail so the next append starts from a clean line boundary.
 *
 * This is the ONLY operation that shortens the log, and it only ever removes
 * bytes after the last newline — i.e. a partial record that was never
 * durable. `truncateSync` is used rather than a rewrite+rename because
 * truncation is in-place and needs no second file (exFAT-safe).
 *
 * Safe to call at any time; a log with a clean tail is left untouched.
 */
export function repairTornTail(projectRoot: string): RepairResult {
  const file = treeLogPath(projectRoot);
  let text: string;
  try {
    if (!fs.existsSync(file)) return { repaired: false, droppedBytes: 0, reason: "no log" };
    text = fs.readFileSync(file, "utf-8");
  } catch (error) {
    return { repaired: false, droppedBytes: 0, reason: error instanceof Error ? error.message : String(error) };
  }
  if (!text || text.endsWith("\n")) return { repaired: false, droppedBytes: 0, reason: "clean tail" };
  const lastNewline = text.lastIndexOf("\n");
  const keep = lastNewline + 1; // 0 when there is no newline at all
  const dropped = Buffer.byteLength(text, "utf-8") - Buffer.byteLength(text.slice(0, keep), "utf-8");
  try {
    fs.truncateSync(file, keep);
    return { repaired: true, droppedBytes: dropped, reason: "dropped a torn tail" };
  } catch (error) {
    return { repaired: false, droppedBytes: 0, reason: error instanceof Error ? error.message : String(error) };
  }
}

/** Convenience predicate for callers that only need "is this node a verdict". */
export { isVerdict };
