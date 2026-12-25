/** Measure handoff adoption in a real /goalsec log without treating model prose as proof. */
import * as fs from "node:fs";
import * as path from "node:path";

import { goalAuditReadiness, goalStates, goalTally, renderGoalTaskCard } from "../extensions/loop-sec/sec.js";
import { sourceFileFingerprint } from "../extensions/loop-sec/sourceInventory.js";
import { artifactHashMatches } from "../extensions/loop-sec/targetManifest.js";
import { readExecutions } from "../extensions/loop-sec/execution.js";
import { listRuns, loadSecIn, SEC_STATE_DIR_NAME, TREE_LOG_NAME } from "../extensions/loop-sec/store.js";
import { loopTiming } from "../extensions/loop-sec/types.js";
import { scoreGoalRun, type GoalRunLabel } from "./scoreGoalRun.js";

const projectRoot = process.argv[2] ? path.resolve(process.argv[2]) : "";
const wantedRun = process.argv[3];
const labelFlag = process.argv.slice(3).find((arg) => arg.startsWith("--label="));
const labelPath = labelFlag?.slice("--label=".length);
if (!projectRoot || !fs.existsSync(projectRoot)) {
  process.stderr.write("Usage: npm run benchmark:handoff -- /absolute/project/root [run-name]\n");
  process.exit(1);
}
const selectedName = wantedRun?.startsWith("--label=") ? undefined : wantedRun;
const eligible = listRuns(projectRoot).filter((run) => run.exists && (!selectedName || run.run === selectedName || run.dir === selectedName));
const selected = eligible.map((run) => ({ run, loaded: loadSecIn(projectRoot, run.dir) }))
  .filter((item) => Array.isArray(item.loaded?.snapshot.loop?.goals)).at(-1);
if (!selected?.loaded?.snapshot.loop) {
  process.stderr.write(`No /goalsec run found in ${projectRoot}${selectedName ? ` matching ${selectedName}` : ""}\n`);
  process.exit(1);
}

const logPath = path.join(projectRoot, SEC_STATE_DIR_NAME, selected.run.dir, TREE_LOG_NAME);
let malformed = 0;
const events = fs.readFileSync(logPath, "utf8").split(/\r?\n/).flatMap((line) => {
  if (!line.trim()) return [];
  try { return [JSON.parse(line) as Record<string, unknown>]; }
  catch { malformed++; return []; }
});
const rounds = new Map<number, string>();
const handoffs = new Map<number, {
  status: string; summary: string; evidenceIds: string[]; missing: string[]; nextTask: string;
  evidenceFiles: { file: string; fingerprint: string }[];
  evidenceArtifacts: { file: string; sha256: string }[];
}>();
for (const event of events) {
  if (event.type === "round_detail" && event.record && typeof event.record === "object") {
    const record = event.record as Record<string, unknown>;
    if (typeof record.round === "number" && typeof record.kind === "string") rounds.set(record.round, record.kind);
  }
  if (event.type === "research_updated" && event.research && typeof event.research === "object") {
    const research = event.research as Record<string, unknown>;
    const handoff = research.handoff && typeof research.handoff === "object"
      ? research.handoff as Record<string, unknown> : null;
    if (!handoff || typeof handoff.round !== "number" || handoff.round !== research.round ||
        typeof handoff.status !== "string" || typeof handoff.summary !== "string" ||
        typeof handoff.nextTask !== "string") continue;
    const files = Array.isArray(handoff.evidenceFiles) ? handoff.evidenceFiles.flatMap((value) => {
      if (!value || typeof value !== "object") return [];
      const item = value as Record<string, unknown>;
      return typeof item.file === "string" && typeof item.fingerprint === "string"
        ? [{ file: item.file, fingerprint: item.fingerprint }] : [];
    }) : [];
    handoffs.set(handoff.round, { status: handoff.status, summary: handoff.summary,
      evidenceIds: Array.isArray(handoff.evidenceIds) ? handoff.evidenceIds.filter((id): id is string => typeof id === "string") : [],
      missing: Array.isArray(handoff.missing) ? handoff.missing.filter((item): item is string => typeof item === "string") : [],
      nextTask: handoff.nextTask, evidenceFiles: files,
      evidenceArtifacts: Array.isArray(handoff.evidenceArtifacts) ? handoff.evidenceArtifacts.flatMap((value) => {
        const item = value as Record<string, unknown> | null;
        return item && typeof item.file === "string" && typeof item.sha256 === "string"
          ? [{ file: item.file, sha256: item.sha256 }] : [];
      }) : [] });
  }
}
const researchRounds = [...rounds].filter(([, kind]) => kind === "research").map(([number]) => number).sort((a, b) => a - b);
const snapshot = selected.loaded.snapshot;
const executions = new Map(readExecutions(projectRoot, selected.run.dir).map((item) => [item.id, item]));
const evidenceFile = (id: string): string | undefined => snapshot.observations.find((item) => item.id === id)?.location?.file ??
  snapshot.findings.find((item) => item.id === id)?.location?.file ??
  snapshot.surfaces.find((item) => item.id === id)?.location?.file;
const handoffRows = [...handoffs].sort(([left], [right]) => left - right).map(([round, handoff]) => ({
  round, kind: rounds.get(round) ?? "unknown", status: handoff.status, summary: handoff.summary,
  evidenceIds: handoff.evidenceIds, missing: handoff.missing, nextTask: handoff.nextTask,
  sourceCurrent: (() => {
    const sourceIds = handoff.evidenceIds.filter((id) => !/^E-\d+$/.test(id) &&
      !snapshot.findings.some((item) => item.id === id && item.artifactLocation));
    const cited = new Set(sourceIds.map(evidenceFile));
    const stamped = new Set(handoff.evidenceFiles.map((item) => item.file));
    const artifacts = handoff.evidenceIds.flatMap((id) => {
      const finding = snapshot.findings.find((item) => item.id === id);
      return finding?.artifactLocation ? [{ file: finding.artifactLocation.file, sha256: finding.artifactLocation.sha256 }]
        : executions.get(id)?.inputHashes ?? [];
    });
    const artifactKey = (item: { file: string; sha256: string }): string => `${item.file}\0${item.sha256}`;
    const artifactStamps = new Set(handoff.evidenceArtifacts.map(artifactKey));
    return !cited.has(undefined) && cited.size === stamped.size && handoff.evidenceFiles.length === stamped.size &&
      handoff.evidenceFiles.every((item) => cited.has(item.file) &&
        sourceFileFingerprint(projectRoot, item.file) === item.fingerprint) &&
      artifactStamps.size === new Set(artifacts.map(artifactKey)).size &&
      artifacts.every((item) => artifactStamps.has(artifactKey(item)) && artifactHashMatches(projectRoot, item.file, item.sha256));
  })(),
  nextRoundKind: rounds.get(round + 1) ?? null,
}));
const loop = snapshot.loop!;
const states = goalStates(snapshot, loop.goals!, projectRoot);
const label = labelPath ? JSON.parse(fs.readFileSync(path.resolve(labelPath), "utf8")) as GoalRunLabel : null;
const audit = goalAuditReadiness(snapshot, projectRoot);
const finishedAt = loop.endedAt ?? loop.pausedAt ?? loop.updatedAt;
const timing = loopTiming(loop, Date.parse(finishedAt));
process.stdout.write(JSON.stringify({ kind: "goal-handoff-run-evaluation", run: selected.run.run,
  revision: 2, note: "Handoff submission and source freshness are measured; optional goal outcomes require a fully reviewed label.",
  status: loop.status, round: loop.round, observedWallMs: timing?.wallMs ?? null,
  observedActiveMs: timing?.activeMs ?? null, completeAuditMs: loop.status === "complete" ? timing?.activeMs ?? null : null,
  goalTally: goalTally(states), scopeStatus: audit.status, scopePending: audit.pending.length,
  scopeBlindSpots: audit.blindSpots.length, malformedLogLines: malformed,
  researchRounds: researchRounds.length,
  researchHandoffs: researchRounds.filter((number) => handoffs.has(number)).length,
  researchHandoffRate: `${researchRounds.filter((number) => handoffs.has(number)).length}/${researchRounds.length}`,
  handoffsFollowedByResearch: handoffRows.filter((row) => row.nextRoundKind === "research").length,
  resumeTaskCard: loop.status === "paused" ? renderGoalTaskCard(snapshot, loop.round + 1, projectRoot) : null,
  ...(label ? { labeledOutcome: scoreGoalRun(snapshot, [...new Set(states.flatMap((state) => state.matched))], loop.status, label) } : {}),
  handoffs: handoffRows,
}, null, 2) + "\n");
