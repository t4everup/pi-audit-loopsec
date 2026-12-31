/**
 * pi-audit-loopsec — extensions/loop-sec/sec.ts
 *
 * `/loopsec` — give an objective, dig, get a report.
 *
 * -----------------------------------------------------------------------
 * What this mode is, and what it deliberately is not
 * -----------------------------------------------------------------------
 *
 * The hypothesis tree exists to make an audit's output TRUSTWORTHY. Every node is
 * an assertion that can be proven wrong, a verdict requires a quotable artifact, a
 * derived tier says how strong that artifact is, a challenge round attacks the
 * finding afterwards, and a refuted finding leaves the report. All of that is load
 * on every round, and it is load the operator may not want for a first pass over a
 * large codebase.
 *
 * So this mode drops it. There is no assertion gate, no verdict, no tier, no
 * falsification attempt and no challenge round — none of those can exist without
 * an assertion to attack, and a report that claimed them here would be claiming
 * discipline it does not have.
 *
 * ONE REQUIREMENT SURVIVES: a finding must carry an artifact — a `location`, an
 * `evidence` excerpt, or both. The bar is cheap (the model is reading the code, so
 * it has a `file:line`), and it is the entire difference between a triage report
 * and a list of things a model said. `validateFinding` refuses a finding with
 * neither, and `store.ts` drops one on read as well, so a hand-edited log cannot
 * put a bare claim back.
 *
 * The report therefore LEADS with what it is not. A reader who skims a list of
 * findings grouped by severity will assume the severities were checked; the report
 * says, before the first finding, that they were not.
 *
 * -----------------------------------------------------------------------
 * Where the breadth comes from, without hypotheses
 * -----------------------------------------------------------------------
 *
 * The hypothesis mode gets its breadth from recon segments: the note is chunked and
 * every chunk becomes a generation round. A dig round does not generate from a
 * segment, so this mode needs another mechanism — and it uses the one that was
 * already there and measured: **what has not been read yet**.
 *
 * `coverage.ts` computes the untouched subtrees from the files a run has cited.
 * Here the citations come from the findings instead of from hypothesis nodes, and
 * the dig brief hands the model the gap. That is the same adaptive gap the coverage
 * round uses, and it is why a `/loopsec` run gets wider as it goes rather than
 * re-reading whatever it found first.
 */

import { spawnSync } from "node:child_process";
import { adoptableAssets, appendProjectAssets, projectStamp } from "./assets.js";
import * as fs from "node:fs";
import * as path from "node:path";

import { SEC_STATE_DIR_NAME, appendSecEvent, appendSecEventIn, listRuns, loadSec, loadSecCanonical, loadSecIn, nowIso, readActiveRun, resolveRunDir, secBaseDir, secStateDir } from "./store.js";
import { type Result } from "./types.js";
import { coverageGaps, coverageHeadline, type CoverageReport } from "./coverage.js";
import { sourceCandidateInventory, sourceFileFingerprint, sourceLanguageUnverifiable, sourceLineFingerprint,
  type SourceCandidate, type SourceInventory } from "./sourceInventory.js";
import { verifyAuthBypassFlowHop, verifyDeferredCallHop, verifyDirectCallHop, verifyFileReadDisclosure, verifyLocalFlowHop, verifyStaticAttackerInput, verifyStaticPublicEntry,
  verifyPhpSessionValueHop, verifyProducedValueHop, verifyStoredFileHop, verifyTerminalImpact, type HopVerification } from "./pathVerifier.js";
import { markReportFresh } from "./reportFreshness.js";
import { verifyStaticAnonymousEntry } from "./authBoundary.js";
import { capabilityLeads } from "./capabilityGraph.js";
import { splitLines } from "./executor.js";
import { redactSecrets } from "./redaction.js";
export { redactSecrets } from "./redaction.js";
import { executionArtifactManifestCurrent, readExecutions, readExecutionsCanonical, repeatedFailedExecution, uniqueExecution, type ExecutionRecord } from "./execution.js";
import { archiveCoverageCurrent, mappedArchiveSourcesCurrent } from "./archiveCoverage.js";
import { jvmVerificationBytesCurrent, jvmVerificationCurrent, readJvmVerifications } from "./jvmVerifier.js";
import { compiledAnalysisForArtifact, nativeCoverageFor } from "./compiledIndex.js";
import { compiledHopBytesCurrent, compiledHopCurrent, currentCompiledHops,
  readCompiledHops } from "./compiledHopVerifier.js";
import { compiledCoverageSummary } from "./compiledCoverage.js";
import { loadMcpCatalog } from "./mcpCatalog.js";
import { readMcpEvidenceOutput } from "./mcpEvidence.js";
import { linkMatchesAnchors, linkVerificationCurrent, linksForSnapshot } from "./artifactLinks.js";
import { runtimeIdentitiesForSnapshot, runtimeIdentityBytesCurrent } from "./runtimeIdentity.js";
import { artifactHashMatches, readTargetManifest, targetManifestFresh } from "./targetManifest.js";
import { loadToolCatalog } from "./toolCatalog.js";
import { cachedRootSourceScan, mergeSourceScans, readSourceScanPlan, sourceScanSignature } from "./sourceScan.js";
import { readRunPerformance, recordRoundMetric, runProjectionEnabled, writeScopeProjection } from "./runProjection.js";
import { broadAuditObjective, readScopeReviews, scopePlan } from "./scopeReview.js";
import { dispositionCurrent, readArtifactDispositions } from "./artifactScope.js";
import { binaryProofContainsAddress, readBinaryVerifications, type BinaryPathVerification } from "./binaryPathVerifier.js";
import { goalProofsForSnapshot, witnessedGoalProofCurrent, type GoalProofAnchor,
  type GoalProofHop, type WitnessedGoalProof } from "./goalProof.js";
import { boardSummary, readTaskProposals, tasksWaiting } from "./board.js";
import {
  allowDestructiveProbesOf,
  coverageEveryRoundsOf,
  loadSettings,
  pursuitRoundsOf,
} from "./settings.js";
import { ladderFor } from "./ladders.js";
import {
  type ReportLanguage,
  type SecStrings,
  secStrings,
  severityLabel,
} from "./reportText.js";
import {
  type AuditLoopState,
  type EvidenceLocation,
  type ArtifactAddress,
  type SecFinding,
  type SecFindingPatch,
  type SecObservation,
  type SecFindingStep,
  type RoundRecord,
  type EvidenceState,
  type SecResearch,
  type GoalRoundHandoff,
  type GoalCoverageAxis,
  type GoalCoverageItem,
  type GoalThread,
  type SecSurface,
  type SecClearedClass,
  type SecSurfaceKind,
  normalizeSurfaceCategories,
  type SecSurfacePatch,
  type SecGoal,
  type SecConstraint,
  type SecVerification,
  FINDING_IMPACTS,
  verdictOf,
  reachesTheBar,
  type SecVerifyInput,
  type Severity,
  type TreeSnapshot,
  SEC_SURFACE_KINDS,
  SEVERITIES,
  formatDuration,
  loopTiming,
  severityRank,
} from "./types.js";

/**
 * Depth rounds one item may be given, on top of the round that examined it.
 *
 * Two, matching the hypothesis mode's `pursueRounds` default and for the same reason:
 * depth is the expensive round, so it is BUDGETED rather than run until the model runs out
 * of ideas. Without it, `digging` is a way to sit on one item for the rest of the run —
 * which is the failure it exists to prevent.
 */
export const SEC_DIG_BUDGET = 2;

/**
 * Soft ceiling on the work list, and SOFT is the whole design.
 *
 * A list of 200 items is 200 rounds, and every one of them is "productive" because it
 * examines something — so the plateau never fires and the run goes quiet for hours with no
 * warning. Measured: the share of rounds spent enumerating is 1/(k+1) for a sweep of k items,
 * so the cost is not the cap, it is the COMMITMENT the cap bounds.
 *
 * It does not REFUSE, because refusing the item the model just found loses information —
 * and an item it cannot record is an item the run will never come back to. It warns, says
 * what to do instead, and keeps the item.
 */
export const SEC_SURFACE_SOFT_CAP = 60;

/**
 * How many rounds one item may be handed before it drops to the back of the queue.
 *
 * Measured failure this closes: a round that reads an item and records NOTHING — no finding,
 * no clearance, no dig — leaves the item `open` with no priority, so the very next round was
 * handed the SAME item again. Repeating that burned the whole plateau window (8 unproductive
 * rounds by default) on one item while the other nineteen waited — the run stopped with
 * exactly one place examined.
 *
 * It is not a refusal: an item past the budget is DEPRIORITISED (rank -1, so it runs last),
 * stays in the report, and can still be reached by promoting it (`sec_update <id> priority=1`)
 * or by digging on it (`sec_dig`) when the model believes it is close. Throwing it away would
 * lose the very place the model was working on.
 */
export const MAX_ITEM_ATTEMPTS = 3;

/**
 * The most EXTRA rounds one item may ever be granted, on top of its normal budget.
 *
 * The model asks; this is the ceiling on the answer. A cap exists for the same reason the plateau does —
 * one lead must not eat the whole run — but it is a ceiling on a NEGOTIATION rather than a wall, which
 * is the difference that matters: the model can always say WHY it needs more, and the loop decides.
 */
export const MAX_ESCALATION_ROUNDS = 12;

/** A reason shorter than this is not a reason; it is a shrug with a number attached. */
const ESCALATE_MIN_REASON = 20;

export interface EscalationInput {
  /** F-xxxx for the pursuit budget, S-xxxx for the dig budget. */
  id: string;
  rounds: number;
  reason: string;
}

/**
 * The model asking for MORE rounds on ONE item, with a reason.
 *
 * WHY THIS IS A TOOL AND NOT A SETTING. Every depth budget in this mode was a constant — three pursuit
 * rounds, two dig rounds, at most three consecutive depth rounds and half of the last ten. Those caps
 * exist so one lead cannot starve the run, but they also meant the party that had READ THE CODE could not
 * say "this one needs six more rounds". `priority` changes the order and `deepen` changes the reason;
 * neither changes the AMOUNT. This does.
 *
 * GRANTED, CLAMPED, AND EXPLAINED. The grant is capped at MAX_ESCALATION_ROUNDS per item, and the response
 * always states the effective budget — a model that asks for 40 and gets 12 must know it got 12, or it
 * will plan a 40-round chain and abandon it half way.
 */
export function escalateItem(projectRoot: string, input: EscalationInput, at = nowIso()): Result<{ id: string; bonus: number; effective: number; kind: "finding" | "surface" }> {
  const id = asText(input.id).trim().toUpperCase();
  const rounds = Math.floor(Number(input.rounds));
  const reason = asText(input.reason).trim();
  if (!/^[FS]-\d+$/.test(id)) {
    return { ok: false, errors: [`id must be F-xxxx (a finding's pursuit budget) or S-xxxx (an item's dig budget), got "${input.id}"`] };
  }
  if (!Number.isFinite(rounds) || rounds <= 0) {
    return { ok: false, errors: ["rounds must be a positive whole number — say how many MORE rounds this needs"] };
  }
  if (reason.length < ESCALATE_MIN_REASON) {
    return {
      ok: false,
      errors: [
        `reason must be at least ${ESCALATE_MIN_REASON} characters (got ${reason.length}). State WHAT IS LEFT: ` +
          `"守卫只读 query，处理器读 body，只差一跳就能认证前触发" — not "this is important".`,
      ],
    };
  }
  const snapshot = loadSec(projectRoot).snapshot;
  if (id.startsWith("F-")) {
    const f = snapshot.findings.find((x) => x.id === id);
    if (!f) {
      const known = snapshot.findings.map((x) => x.id).join(", ") || "(none recorded yet)";
      return { ok: false, errors: [`${id} is not a finding of this run. Recorded: ${known}`] };
    }
    const bonus = Math.min(MAX_ESCALATION_ROUNDS, (f.pursuitBonus ?? 0) + rounds);
    const updated = updateFinding(projectRoot, id, { pursuitBonus: bonus }, at);
    if (!updated.ok) return { ok: false, errors: updated.errors };
    // The reason is kept as an observation, so the grant is auditable in the record rather than only in
    // the conversation that asked for it.
    // The reason is recorded as an observation so the grant is auditable — anchored on the finding's own
    // location, because an observation without one is refused (and rightly: a fact nobody can open is a
    // guess). A finding with only an evidence excerpt has no line, so the grant lives in the log alone.
    if (f.location) {
      recordObservation(
        projectRoot,
        { text: `[预算申请] ${id} + ${bonus} 轮：${reason}`, findingId: id, location: f.location },
        0,
        at,
      );
    }
    return { ok: true, value: { id, bonus, effective: pursuitRoundsOf(projectRoot) + bonus, kind: "finding" }, warnings: [] };
  }
  const item = snapshot.surfaces.find((x) => x.id === id);
  if (!item) {
    const known = snapshot.surfaces.map((x) => x.id).join(", ") || "(none recorded yet)";
    return { ok: false, errors: [`${id} is not on this run's attack surface. Recorded: ${known}`] };
  }
  const bonus = Math.min(MAX_ESCALATION_ROUNDS, (item.digBonus ?? 0) + rounds);
  const updated = updateSurface(projectRoot, id, { digBonus: bonus }, at);
  if (!updated.ok) return { ok: false, errors: updated.errors };
  if (item.location) {
    recordObservation(
      projectRoot,
      { text: `[预算申请] ${id} + ${bonus} dig 轮：${reason}`, surfaceId: id, location: item.location },
      0,
      at,
    );
  }
  return { ok: true, value: { id, bonus, effective: SEC_DIG_BUDGET + bonus, kind: "surface" }, warnings: [] };
}


/** The sec report's file name. Distinct from REPORT.md so the two modes coexist. */
export const SEC_REPORT_FILE = "SEC-REPORT.md";
/** The running journal, one section per round. */
export const SEC_LEDGER_FILE = "SEC-FINDINGS.md";

export function secReportPath(projectRoot: string): string {
  return path.join(secStateDir(projectRoot), SEC_REPORT_FILE);
}

export function secLedgerPath(projectRoot: string): string {
  return path.join(secStateDir(projectRoot), SEC_LEDGER_FILE);
}

// -----------------------------------------------------------------
// Recording
// -----------------------------------------------------------------

export interface FindingInput {
  title: string;
  category: string;
  severity?: Severity;
  preAuth?: boolean;
  publicReach?: boolean;
  authPath?: "direct" | "bypass";
  file?: string;
  line?: number;
  artifactLocation?: ArtifactAddress;
  binaryVerificationId?: string;
  evidence?: string;
  reasoning?: string;
  poc?: string;
  executionIds?: string[];
  round?: number;
  /** The surface item this came out of. */
  surfaceId?: string;
  /** The call chain, one step per hop. */
  path?: SecFindingStep[];
  /** What the attacker gets — the contract's 【终点】. See SecFinding.impact. */
  impact?: string;
  /** Hops that are [假设] rather than established. See SecFinding.assumptions. */
  assumptions?: string[];
  /** The findings this one combines. Two or more, all of which must already exist. */
  chainOf?: string[];
  /**
   * What must hold for this to be exploitable as recorded. See `SecFinding.blockers`.
   *
   * Recording a gated finding is the point: the loop then attacks the gate instead of moving to
   * the next surface item.
   */
  blockers?: string[];
  /**
   * There is MORE HERE — the loop should deepen this finding. See `SecFinding.deepen`.
   *
   * The general form of "a breakthrough happened": a gate is one reason to keep going, and this is
   * how the model says so for every other reason it can see and the plugin cannot.
   */
  deepen?: boolean;
}

/**
 * The one gate this mode keeps, and why it is not negotiable.
 *
 * Everything else about `/loopsec` is free-form, but a finding with no artifact is
 * not a finding — it is a sentence. The cost of the requirement is a `file:line`
 * the model already has in hand, and the benefit is that every line of the report
 * can be opened and checked by the reader. A mode that dropped this too would
 * produce a document that looks like a security assessment and cannot be verified
 * at all.
 */
export function validateFinding(input: FindingInput): Result<FindingInput> {
  const errors: string[] = [];
  if (input?.publicReach !== undefined && typeof input.publicReach !== "boolean") errors.push("publicReach must be boolean when supplied");
  if (input?.authPath !== undefined && input.authPath !== "direct" && input.authPath !== "bypass") errors.push("authPath must be direct or bypass");
  if (typeof input.title !== "string" || input.title.trim() === "") {
    errors.push("title is required — say what the finding is");
  }
  const hasLocation = typeof input.file === "string" && input.file.trim() !== "";
  const hasEvidence = typeof input.evidence === "string" && input.evidence.trim() !== "";
  const artifact = input.artifactLocation;
  const hasArtifactAddress = Boolean(artifact && typeof artifact.file === "string" && artifact.file.trim() &&
    typeof artifact.sha256 === "string" && /^[a-f0-9]{64}$/.test(artifact.sha256) &&
    typeof artifact.address === "string" && /^0x[0-9a-f]+$/i.test(artifact.address));
  if (artifact && !hasArtifactAddress) errors.push("artifactLocation requires a file, SHA-256 and hexadecimal address");
  if (input.binaryVerificationId && !/^B-\d+$/.test(input.binaryVerificationId)) errors.push("binaryVerificationId must be a B-id from sec_binary_verify");
  if (input.executionIds && (!Array.isArray(input.executionIds) || input.executionIds.some((id) => typeof id !== "string" || !/^E-\d+$/.test(id)))) {
    errors.push("executionIds must contain E-xxxx ids");
  }
  const chain = input.chainOf ?? [];
  if (chain.length === 1) {
    errors.push(
      "`chainOf` needs TWO OR MORE findings — a chain of one is just that finding. Say which other " +
        "finding this one combines with, and what the two reach together that neither reaches alone.",
    );
  }
  if (chain.length > 0 && new Set(chain).size !== chain.length) {
    errors.push("`chainOf` repeats an id — a chain is a set of distinct findings");
  }
  // A CHAIN IS ITS OWN ARTIFACT. Its parts each carry one, and demanding a third for
  // the combination would push the model to attach something unrelated just to get past
  // the check — which is worse than the check is worth.
  if (!hasLocation && !hasEvidence && !hasArtifactAddress && chain.length < 2) {
    errors.push(
      "a finding needs an artifact: a `file` (with `line`), a manifest-checked `artifactLocation`, or an `evidence` excerpt. " +
        "This mode has no assertion gate and no verification tier, so the artifact is the ONLY thing " +
        "a reader can check — without it the report is a list of sentences. " +
        "(A finding with `chainOf` naming two or more existing findings is exempt: its artifact IS its parts.)",
    );
  }
  if (hasLocation && (typeof input.line !== "number" || !Number.isFinite(input.line) || input.line < 1)) {
    errors.push("`line` must be a 1-based line number when `file` is given");
  }
  if (typeof input.category !== "string" || input.category.trim() === "") {
    errors.push("category is required (free-form here, but it is how the report groups findings)");
  }
  // AN UNKNOWN IMPACT IS A WARNING, NOT A REFUSAL.
  //
  // Goal runs accept custom impact slugs. Warn only about the legacy sweep's RCE tally.
  const impactWarning =
    input.impact !== undefined && !(FINDING_IMPACTS as readonly string[]).includes(input.impact)
      ? `impact "${input.impact}" was recorded. /goalsec can match this exact slug.`
      : null;
  // BLOCKERS ARE STATES OF THE WORLD, and a blank one is not a state. Capped at 6 because a finding
  // gated by more than six independent things is not one finding — it is a description of the
  // deployment, and the loop would spend its whole pursuit budget reading it.
  const blockers = input.blockers ?? [];
  if (blockers.some((b) => typeof b !== "string" || b.trim() === "")) {
    errors.push("every `blockers` entry must be a non-empty state of the world (e.g. \"需要一个有效的管理员会话\")");
  }
  if (blockers.length > 6) {
    errors.push(`\`blockers\` has ${blockers.length} entries — a finding gated by more than six independent things is not one finding. Name the one that matters most.`);
  }
  return errors.length === 0
    ? { ok: true, value: input, warnings: impactWarning ? [impactWarning] : [] }
    : { ok: false, errors };
}

/** Next free `F-####` id. */
function nextFindingId(snapshot: TreeSnapshot): string {
  let max = 0;
  for (const f of snapshot.findings) {
    const m = /^F-(\d+)$/.exec(f.id);
    if (m) max = Math.max(max, Number(m[1]));
  }
  return `F-${String(max + 1).padStart(4, "0")}`;
}

/**
 * Findings and clearances that touch the SAME FILE as this one.
 *
 * The combination question — "do two findings meet?" — is the highest-value question an audit can ask
 * and the one it asks least, because nothing prompts it. `chainOf` is recorded when the model remembers;
 * this makes the reminder mechanical: at the moment a finding is recorded, the ones already standing in
 * the same file are handed back, so the model is looking at the pair instead of having to recall it.
 *
 * Same file, not same line: a traversal and an exec 200 lines apart in one handler are exactly the pair
 * that combines, and a line-level match would miss them.
 */
export function sameFileNeighbours(
  snapshot: TreeSnapshot,
  finding: { id: string; location?: EvidenceLocation; artifactLocation?: ArtifactAddress },
): { findings: SecFinding[]; cleared: SecSurface[] } {
  const file = finding.artifactLocation?.file ?? finding.location?.file;
  if (!file) return { findings: [], cleared: [] };
  return {
    findings: snapshot.findings.filter((f) => f.id !== finding.id &&
      (f.artifactLocation?.file === file || f.location?.file === file)),
    cleared: snapshot.surfaces.filter((s) => s.status === "cleared" &&
      (s.artifactLocation?.file === file || s.location?.file === file || s.guardLocation?.file === file)),
  };
}

export function recordFinding(projectRoot: string, input: FindingInput, at = nowIso()): Result<SecFinding> {
  const check = validateFinding(input);
  if (!check.ok) return { ok: false, errors: check.errors };
  if (input.file && readTargetManifest(projectRoot)?.artifacts.some((item) => item.file === input.file)) {
    return { ok: false, errors: ["compiled findings need artifactLocation={file,sha256,address}; file:line is a source coordinate"] };
  }
  if (input.artifactLocation && !readTargetManifest(projectRoot)?.artifacts.some((item) =>
      item.file === input.artifactLocation!.file && item.sha256 === input.artifactLocation!.sha256)) {
    return { ok: false, errors: ["artifactLocation must match an original artifact in the current target manifest; run sec_target to refresh"] };
  }
  if (input.binaryVerificationId) {
    const record = readBinaryVerifications(projectRoot).find((item) => item.id === input.binaryVerificationId);
    if (!record || !input.artifactLocation || record.claim.file !== input.artifactLocation.file ||
        record.claim.sha256 !== input.artifactLocation.sha256 ||
        !binaryProofContainsAddress(record, input.artifactLocation.address)) {
      return { ok: false, errors: ["binaryVerificationId must refer to a B-id containing this address in the exact original artifact"] };
    }
  }
  const knownExecutions = new Set(readExecutions(projectRoot).map((record) => record.id));
  const unknownExecutions = (input.executionIds ?? []).filter((id) => !knownExecutions.has(id));
  if (unknownExecutions.length > 0) return { ok: false, errors: [`unknown execution IDs: ${unknownExecutions.join(", ")}`] };
  const softWarnings = [...check.warnings];
  const snapshot = loadSec(projectRoot).snapshot;
  const requestedSurface = input.surfaceId ? snapshot.surfaces.find((item) => item.id === input.surfaceId) : undefined;
  // SINK DEDUPLICATION. Two findings at the same file:line are almost always the same
  // bug found twice under different titles — and a report that counts it twice inflates
  // the severity distribution exactly where it matters. A different CATEGORY at the same
  // location is a real second finding (a traversal into an exec is two bugs); same
  // category is a duplicate, returned with a pointer to sec_update instead.
  if (input.file && typeof input.line === "number") {
    const loc = { file: input.file, line: Math.max(1, Math.floor(input.line)) };
    const dupe = snapshot.findings.find(
      (f) => f.location && f.location.file === loc.file && f.location.line === loc.line && f.category === input.category.trim(),
    );
    if (dupe) {
      // THE DEDUP MUST NOT UNDO THE SURFACE ITEM. This call may have come from a DIFFERENT
      // surface item reaching the same sink (two routes into one exec) — recording the finding
      // again is a duplicate, but the item the model just analysed still needs to be marked
      // examined, or the next round hands the same sink back and the model analyses it again.
      // (Measured: S-0002 stayed `open` after its round produced a duplicate, and was
      // re-assigned immediately.)
      const linkError = input.surfaceId ? surfaceFindingLinkError(projectRoot, requestedSurface, dupe) : undefined;
      if (input.surfaceId && !linkError) {
        const linked = updateSurface(projectRoot, input.surfaceId, { status: "examined", findingId: dupe.id }, at);
        if (!linked.ok) softWarnings.push(`surface ${input.surfaceId} stayed open: ${linked.errors.join("; ")}`);
      } else if (linkError) softWarnings.push(`surface ${input.surfaceId} stayed open: ${linkError}`);
      return {
        ok: true,
        value: dupe,
        warnings: [
          ...softWarnings,
          `already recorded as ${dupe.id} — same sink (${loc.file}:${loc.line}) and category (${input.category}).`,
          `To retitle, re-grade or add a PoC, use sec_update ${dupe.id} — do not record it again.`,
        ],
      };
    }
  }
  if (input.artifactLocation) {
    const existingBinary = snapshot.findings.find((finding) => finding.category === input.category &&
      finding.artifactLocation?.file === input.artifactLocation!.file &&
      finding.artifactLocation.sha256 === input.artifactLocation!.sha256 &&
      finding.artifactLocation.address === input.artifactLocation!.address);
    if (existingBinary) return { ok: true, value: existingBinary, warnings: [`already recorded as ${existingBinary.id} at this artifact address`] };
  }
  // Every id in `chainOf` must be a finding this run already has — the same bar the
  // hypothesis mode sets by refusing a `spawnedFrom` that names anything unconfirmed.
  // Without it a chain could cite ids that do not exist and the report would print a
  // combination of nothing.
  const chain = input.chainOf ?? [];
  const known = new Set(snapshot.findings.map((f) => f.id));
  const unknown = chain.filter((id) => !known.has(id));
  if (unknown.length > 0) {
    const available = snapshot.findings.map((f) => `${f.id} (${clip(f.title, 50)})`).join("; ") || "(none yet)";
    return {
      ok: false,
      errors: [
        `chainOf names ${unknown.join(", ")}, which this run has not recorded. A chain must be built from ` +
          `findings that exist — record them first.\n  Known findings: ${available}`,
      ],
    };
  }
  const findingFiles = [...new Set([input.file, ...(input.path ?? []).map((step) => step.file)]
    .filter((file): file is string => typeof file === "string" && !!file))];
  const findingSourceFingerprints = findingFiles.flatMap((file) => {
    const fingerprint = sourceFileFingerprint(projectRoot, file);
    return fingerprint ? [{ file, fingerprint }] : [];
  });
  const candidateLinkError = input.surfaceId ? surfaceFindingLinkError(projectRoot, requestedSurface, {
    location: input.file ? { file: input.file, line: typeof input.line === "number" ? Math.max(1, Math.floor(input.line)) : 1 } : undefined,
    artifactLocation: input.artifactLocation, path: input.path, sourceFingerprints: findingSourceFingerprints,
  }) : undefined;
  if (candidateLinkError) softWarnings.push(`surface ${input.surfaceId} stayed open: ${candidateLinkError}`);
  const finding: SecFinding = {
    id: nextFindingId(snapshot),
    at,
    round: typeof input.round === "number" && input.round > 0 ? input.round : snapshot.rounds,
    title: input.title.trim(),
    category: input.category.trim(),
    ...(input.severity ? { severity: input.severity } : {}),
    ...(typeof input.preAuth === "boolean" ? { preAuth: input.preAuth } : {}),
    ...(typeof input.publicReach === "boolean" ? { publicReach: input.publicReach } : {}),
    ...(input.authPath ? { authPath: input.authPath } : {}),
    ...(typeof input.file === "string" && input.file
      ? { location: { file: input.file, line: typeof input.line === "number" ? Math.max(1, Math.floor(input.line)) : 1 } }
      : {}),
    ...(input.artifactLocation ? { artifactLocation: input.artifactLocation } : {}),
    ...(input.binaryVerificationId ? { binaryVerificationId: input.binaryVerificationId } : {}),
    ...(findingSourceFingerprints.length > 0 ? { sourceFingerprints: findingSourceFingerprints } : {}),
    ...(typeof input.evidence === "string" && input.evidence ? { evidence: input.evidence } : {}),
    ...(typeof input.reasoning === "string" && input.reasoning ? { reasoning: input.reasoning } : {}),
    ...(typeof input.poc === "string" && input.poc ? { poc: input.poc } : {}),
    ...(input.executionIds?.length ? { executionIds: [...new Set(input.executionIds)] } : {}),
    ...(input.surfaceId && !candidateLinkError ? { surfaceId: input.surfaceId } : {}),
    ...(input.path && input.path.length > 0 ? { path: input.path } : {}),
    ...(input.impact ? { impact: input.impact } : {}),
    ...(input.assumptions && input.assumptions.length > 0 ? { assumptions: [...input.assumptions] } : {}),
    ...(chain.length >= 2 ? { chainOf: [...chain] } : {}),
    ...((input.blockers ?? []).length > 0 ? { blockers: input.blockers!.map((b) => b.trim()) } : {}),
    ...(input.deepen === true ? { deepen: true } : {}),
  };
  if (!appendSecEvent(projectRoot, { type: "finding_recorded", at, finding })) {
    return { ok: false, errors: ["the finding could not be written to the log"] };
  }
  // A finding recorded against a surface item EXAMINES that item. Without this the
  // item stayed `open`, so the next round was handed the same one and the model was
  // asked to analyse a thing it had just found a bug in.
  if (input.surfaceId && !candidateLinkError) {
    const linked = updateSurface(projectRoot, input.surfaceId, { status: "examined", findingId: finding.id }, at);
    if (!linked.ok) {
      softWarnings.push(`surface ${input.surfaceId} stayed open: ${linked.errors.join("; ")}`);
      if (!appendSecEvent(projectRoot, { type: "finding_updated", at: nowIso(), id: finding.id,
        patch: { surfaceId: null } })) softWarnings.push("the finding's failed surface link could not be withdrawn");
      else return { ok: true, value: { ...finding, surfaceId: undefined }, warnings: softWarnings };
    }
  }
  return { ok: true, value: finding, warnings: softWarnings };
}

export function updateFinding(projectRoot: string, id: string, patch: SecFindingPatch, at = nowIso()): Result<SecFinding> {
  const snapshot = loadSec(projectRoot).snapshot;
  const existing = snapshot.findings.find((f) => f.id === id);
  if (!existing) return { ok: false, errors: [`${id} is not a finding in this run`] };
  if (patch.location && readTargetManifest(projectRoot)?.artifacts.some((item) => item.file === patch.location!.file)) {
    return { ok: false, errors: ["compiled findings need artifactLocation={file,sha256,address}; file:line is a source coordinate"] };
  }
  // Source stamps belong to the effective location and path. Updating a path without
  // rebuilding this set left newly cited files untracked, so otherwise valid coverage
  // could never close (and a removed path file could keep a stale stamp forever).
  if (patch.sourceFingerprints !== undefined && patch.path === undefined && patch.location === undefined) {
    return { ok: false, errors: ["sourceFingerprints are managed from the finding's location and path"] };
  }
  let nextPatch = patch;
  const warnings: string[] = [];
  if (patch.path !== undefined || patch.location !== undefined) {
    const files = [...new Set([patch.location?.file ?? existing.location?.file,
      ...(patch.path ?? existing.path ?? []).map((step) => step.file)]
      .filter((file): file is string => typeof file === "string" && file.length > 0))];
    const stamps = files.map((file) => ({ file, fingerprint: sourceFileFingerprint(projectRoot, file) }));
    const missing = stamps.filter((item) => !item.fingerprint).map((item) => item.file);
    if (missing.length > 0) warnings.push(
      `unfingerprinted path files remain unverified: ${missing.join(", ")}; recheck and update this path when the files are available`,
    );
    nextPatch = { ...patch, sourceFingerprints: stamps.filter((item): item is { file: string; fingerprint: string } =>
      typeof item.fingerprint === "string") };
  }
  if (patch.executionIds) {
    const known = new Set(readExecutions(projectRoot).map((record) => record.id));
    if (!Array.isArray(patch.executionIds) || patch.executionIds.some((executionId) => !known.has(executionId))) {
      return { ok: false, errors: ["executionIds must refer to recorded E-ids in this run"] };
    }
  }
  if (patch.artifactLocation && !readTargetManifest(projectRoot)?.artifacts.some((item) =>
      item.file === patch.artifactLocation!.file && item.sha256 === patch.artifactLocation!.sha256)) {
    return { ok: false, errors: ["artifactLocation must match the current target manifest"] };
  }
  if (patch.binaryVerificationId || (patch.artifactLocation && existing.binaryVerificationId)) {
    const artifact = patch.artifactLocation ?? existing.artifactLocation;
    const record = readBinaryVerifications(projectRoot).find((item) => item.id === (patch.binaryVerificationId ?? existing.binaryVerificationId));
    if (!artifact || !record || record.claim.file !== artifact.file || record.claim.sha256 !== artifact.sha256 ||
        !binaryProofContainsAddress(record, artifact.address)) {
      return { ok: false, errors: ["binaryVerificationId must contain this finding's address in the current original artifact"] };
    }
  }
  // The artifact requirement holds on UPDATE too, or a patch could erase the only thing a
  // reader can check. A CHAIN is the one exception, and it is the same exception everywhere
  // else in this mode: a finding with two or more chainOf ids has no artifact OF ITS OWN —
  // its artifact is its parts, each of which carries one. This check used to ignore that,
  // which made a chain finding impossible to VERIFY: the run happened, the refusal fired,
  // and the evidence of the run was thrown away.
  const location = patch.location ?? existing.location;
  const evidence = patch.evidence ?? existing.evidence;
  const chainArtifact = (existing.chainOf?.length ?? 0) >= 2 || (patch.chainOf?.length ?? 0) >= 2;
  if (!location && !evidence && !existing.artifactLocation && !patch.artifactLocation && !chainArtifact) {
    return { ok: false, errors: [`${id} would be left with no artifact — a finding needs a source location, binary artifactLocation, evidence excerpt, or chain of two or more recorded findings`] };
  }
  if (!appendSecEvent(projectRoot, { type: "finding_updated", at, id, patch: nextPatch })) {
    return { ok: false, errors: ["the update could not be written to the log"] };
  }
  const after = loadSec(projectRoot).snapshot.findings.find((f) => f.id === id)!;
  return { ok: true, value: after, warnings };
}

/**
 * Run something and record what it produced against a finding.
 *
 * This dedicated verification tool attaches a command run to an existing finding.
 * Pi tools and sec_exec can also run commands; this tool's own setting applies only here.
 * Three rules, and each exists for a failure this project
 * has already seen:
 *
 *   1. CONSENT FIRST. `allowCommandProbes` is a real gate even though it defaults to true: setting it
 *      to false in a project's own settings.json refuses every probe there, and the refusal names the
 *      exact setting to change. A target where a PoC has side effects must be able to say "not here".
 *
 *   2. THE EXPECTATION IS STATED BEFORE THE RUN. `expect` is required, and `confirmed` is
 *      COMPUTED from the exit code and the output substring — never taken from the caller's
 *      opinion of what the output means. A run that comes back 0 when the author predicted a
 *      refusal is recorded as a DISCONFIRMATION, and the report says so.
 *
 *   3. BOUNDED. Timeout and output cap come from settings; a hung request is killed rather
 *      than allowed to hold the round.
 *
 * What it buys: the report can distinguish a sink somebody READ from a request that CAME
 * BACK. That distinction is the difference between a triage list and a weapon.
 */
/**
 * Commands that CHANGE something, and are refused unless the project says otherwise.
 *
 * A probe is an experiment. `DROP TABLE` / `DELETE FROM` / `rm -rf` are not: on a target that happens to
 * be connected to real data they are incidents, and the model writing the command has no way to know
 * which kind of target it is hitting. The list is deliberately about VERBS NEAR A STATEMENT BOUNDARY, not
 * about strings that merely contain the word — `curl "...q=deleted"` must still run.
 */
/**
 * Commands whose LEADING word makes the rest of the line data, not instructions.
 *
 * Without this the guard fires on `rg -n 'DELETE FROM' src/`, which is how an audit greps for a SQL
 * sink — the guard would then obstruct the ordinary work it exists to make safe. The list is the
 * read-only tools an audit actually uses.
 *
 * WHAT THIS IS AND IS NOT. It is a guard against a MODEL's slip on a target that happens to hold real
 * data, not a sandbox: a determined command can still mutate (`find . -delete` leads with `find`). That
 * asymmetry is deliberate — a false refusal costs a round and is visible in the log, while a false
 * permit costs the data, so the two errors are not equal and the list is tuned toward letting the
 * audit READ.
 */
const READ_ONLY_LEADERS =
  /^(rg|grep|egrep|fgrep|ag|ack|find|awk|sed|cat|head|tail|less|more|jq|sort|uniq|wc|diff|ls|stat|file|strings|nm|objdump|readelf|echo|printf)\b/i;

/**
 * The verbs that change something.
 *
 * \b on both sides: \"drop\" inside \"dropdown\" is a variable name, and \"deleted\" is not \"delete\".
 */
const DESTRUCTIVE_PROBE =
  /\b(delete|drop|truncate|update|insert|replace\s+into|alter\s+table|grant|revoke|rm|rmdir|mv|shutdown|reboot|format|mkfs|dd)\b/i;

/** True when this command would mutate state rather than observe it. Exported for the tests. */
export function looksDestructive(command: string): boolean {
  const cmd = asText(command).trim();
  if (cmd === "") return false;
  // Searching for a dangerous word is not performing it.
  if (READ_ONLY_LEADERS.test(cmd)) return false;
  return DESTRUCTIVE_PROBE.test(cmd);
}

/** The cause, in the language the briefs use. */
function causeZh(cause: "precondition" | "timeout" | "signal" | "assertion" | "truncated" | "provenance" | undefined): string {
  if (cause === "precondition") return "声明的前提没有成立";
  if (cause === "timeout") return "命令在时间预算内没有跑完，被杀了";
  if (cause === "signal") return "命令被信号终止，没有退出码";
  if (cause === "assertion") return "没有事先声明可检查的效果断言；命令成功不等于漏洞复现";
  if (cause === "truncated") return "输出被截断，无法判断预期效果是否出现";
  if (cause === "provenance") return "自由命令结果缺少当前目标文件指纹或可核对的程序身份";
  return "这次运行无法判定";
}

export function verifyFinding(
  projectRoot: string,
  id: string,
  input: SecVerifyInput,
  at = nowIso(),
): Result<SecVerification> {
  const snapshot = loadSec(projectRoot).snapshot;
  const finding = snapshot.findings.find((f) => f.id === id);
  if (!finding) {
    const known = snapshot.findings.map((f) => f.id).join(", ") || "(none yet)";
    return { ok: false, errors: [`${id} is not a finding in this run. Known findings: ${known}`] };
  }
  const recorded = input.executionId ? readExecutions(projectRoot).find((item) => item.id === input.executionId) : undefined;
  if (input.executionId && !recorded) return { ok: false, errors: [`${input.executionId} is not a recorded execution in this run`] };
  const command = recorded ? [recorded.program, ...recorded.args].join(" ") : asText(input.command).trim();
  if (!command) {
    return { ok: false, errors: ["`command` is required — say exactly what to run, so the reader can re-run it"] };
  }
  const expect = asText(input.expect).trim();
  if (!expect) {
    return {
      ok: false,
      errors: [
        "`expect` is required and must be stated BEFORE the run — 'what do you predict this shows?'.",
        "Without it there is nothing for the result to be confirmed AGAINST, and the record is just a transcript.",
      ],
    };
  }
  const settings = loadSettings(projectRoot).settings;
  if (!recorded && !settings.allowCommandProbes) {
    return {
      ok: false,
      errors: [
        "running commands is OFF for this project, so nothing was executed.",
        "Turn it on first:  /goalsec config allowCommandProbes=true",
        "(It is `allowCommandProbes` in the project's settings.json under .pi-loopsec/ — or .pi-hypothesis/ for a pre-migration run.)",
      ],
    };
  }

  // ---- MUTATION NEEDS ITS OWN CONSENT -------------------------------------------------------
  //
  // Probes being on says this project may be probed. It does not say a probe may DROP a table, and the
  // model cannot tell whether the target it is pointed at holds real data. Refusing here costs one round
  // and a clear message; the alternative costs the data.
  if (!recorded && !allowDestructiveProbesOf(projectRoot) && looksDestructive(command)) {
    return {
      ok: false,
      errors: [
        "this command would CHANGE something, and mutation is off for this project — nothing was executed.",
        "A probe is an experiment: read, fetch, query. DELETE / DROP / TRUNCATE / UPDATE / rm are incidents on a live target.",
        "If this target is disposable and you really mean it:  /goalsec config allowDestructiveProbes=true",
      ],
    };
  }

  let output = recorded?.output ?? "";
  let exitCode: number | null = recorded?.exitCode ?? null;
  let timedOut = recorded?.timedOut ?? false;
  if (!recorded) {
    try {
      const run = spawnSync(command, {
        shell: true,
        cwd: projectRoot,
        timeout: settings.commandTimeoutMs,
        maxBuffer: Math.max(64_000, settings.maxOutputChars * 8),
        encoding: "utf-8",
      });
      output = `${run.stdout ?? ""}${run.stderr ?? ""}`;
      exitCode = typeof run.status === "number" ? run.status : null;
      timedOut = (run.error as NodeJS.ErrnoException | undefined)?.code === "ETIMEDOUT";
    } catch (error) {
      return { ok: false, errors: [`the command could not be run: ${(error as Error).message}`] };
    }
  }

  const outputTruncated = (recorded?.outputTruncated ?? false) || output.length > settings.maxOutputChars;
  const clippedRaw = outputTruncated ? `${output.slice(0, settings.maxOutputChars)}\n… [clipped at ${settings.maxOutputChars} chars]` : output;
  // BEST-EFFORT, and recorded as such: a probe's output routinely carries the target's own credentials
  // (a config dump, a token in a JSON body), and the log and the report are both durable.
  const redacted = redactSecrets(clippedRaw);
  const clipped = redacted.text;
  const expectExit = input.expectExit === "nonzero" ? "nonzero" : "zero";
  const expectOutput = asText(input.expectOutput).trim() ? asText(input.expectOutput) : null;
  const proofEligible = !recorded || recorded.source !== "pi-bash" ||
    (!recorded.outputTruncated && recorded.inputHashes.length > 0 && Boolean(recorded.programSha256));
  const judged = verdictOf({
    exitCode,
    timedOut,
    expectExit,
    ...(expectOutput !== null ? { expectOutput } : {}),
    output: clipped,
    outputTruncated,
    proofEligible,
    ...(typeof input.preconditionHeld === "boolean" ? { preconditionHeld: input.preconditionHeld } : {}),
  });
  const verification: SecVerification = {
    at,
    command,
    workingDirectory: recorded?.cwd ?? projectRoot,
    ...(recorded ? { executionId: recorded.id } : {}),
    ...(finding.location ? { targetFingerprint: sourceFileFingerprint(projectRoot, finding.location.file) } : {}),
    proofVersion: 2,
    proofEligible,
    ...(redacted.changed || recorded?.redacted ? { redacted: true } : {}),
    output: clipped,
    outputTruncated,
    exitCode,
    commandSucceeded: exitCode === 0 && !timedOut,
    timedOut,
    expect,
    expectExit,
    ...(expectOutput !== null ? { expectOutput } : {}),
    ...(asText(input.precondition).trim() ? { precondition: asText(input.precondition).trim() } : {}),
    ...(input.preconditionHeld !== undefined ? { preconditionHeld: input.preconditionHeld } : {}),
    verdict: judged.verdict,
    ...(judged.cause ? { inconclusiveCause: judged.cause } : {}),
    confirmed: judged.verdict === "reproduced",
  };

  const written = updateFinding(projectRoot, id, { verification }, at);
  if (!written.ok) return { ok: false, errors: [`the run happened but could not be recorded: ${written.errors.join("; ")}`] };

  return {
    ok: true,
    value: verification,
    warnings:
      judged.verdict === "reproduced"
        ? []
        : judged.verdict === "inconclusive"
          ? [
              `INCONCLUSIVE（无法判定）— ${causeZh(judged.cause)}。`,
              "This is not a disconfirmation; the run did not establish the effect. Supply a checkable assertion or fix the stated precondition before retrying.",
            ]
          : [
              `the run finished and did NOT match the stated expectation (exit ${exitCode}${expectOutput ? ", output substring missing" : ""}) — recorded as DISCONFIRMED.`,
              "A disconfirmed run is a result: either the finding is wrong, or the expectation was. Fix whichever",
              "is wrong rather than re-running until it agrees.",
            ],
  };
}

export function reconNotePath(projectRoot: string): string {
  return path.join(secStateDir(projectRoot), "recon.md");
}

/**
 * Append one RECON section to the run's note.
 *
 * APPEND-ONLY, and that is the whole design of multi-round recon. The note is the run's
 * CEILING — what it can see at all — and the original version refused any second submit for
 * exactly that reason: a model that re-submitted after round 15 would replace the audit's whole
 * scope with whatever it found convenient, while the surface list it had already enumerated
 * stayed. Appending keeps the reason and drops the limitation: a later section can only ADD,
 * so the ceiling can widen (the miss the first pass made gets recorded) and can never shrink
 * (nothing already written is lost).
 *
 * The floor applies to the NEW section, not to the total: "the note is 900 chars" is not a
 * reason to accept `\"also check /admin\"` as a recon round.
 */
/**
 * Write a deep run's SEED note.
 *
 * A separate function from `submitSecRecon`, not a flag on it, because the heading is the difference:
 * `submitSecRecon` numbers its sections (`## RECON ROUND 1`) and `reconSections` counts those markers.
 * A deep run performs NO recon pass — its note was assembled mechanically from the parent finding — and
 * labelling it "RECON ROUND 1" would put a claim in the record that no round produced, and would make
 * the report say the run spent a round mapping a project it was handed a target from.
 */
export function submitDeepSeed(projectRoot: string, note: string, at = nowIso()): Result<string> {
  const text = asText(note).trim();
  if (text.length < 200) {
    return { ok: false, errors: [`a deep seed must be at least 200 characters (got ${text.length})`] };
  }
  // Append-only, like every other note: a second seed adds to the record rather than replacing the
  // context the earlier rounds already worked from.
  const existing = loadSec(projectRoot).snapshot.secNote;
  const combined = existing === null ? text : `${existing}\n\n${text}`;
  if (!appendSecEvent(projectRoot, { type: "sec_recon_submitted", at, note: combined })) {
    return { ok: false, errors: ["the deep seed could not be written to the log"] };
  }
  try {
    fs.mkdirSync(secStateDir(projectRoot), { recursive: true });
    fs.writeFileSync(reconNotePath(projectRoot), `${combined}\n`, "utf-8");
  } catch {
    // The mirror is a convenience; the event is the record.
  }
  return { ok: true, value: combined, warnings: [] };
}

export function submitSecRecon(projectRoot: string, note: string, at = nowIso()): Result<string> {
  const text = asText(note).trim();
  if (text.length < 200) {
    return {
      ok: false,
      errors: [
        `a recon section must be at least 200 characters (got ${text.length}). It is the only pass ` +
          "over the project, and every later round works from it plus the attack surface it enumerates.",
      ],
    };
  }
  const snapshot = loadSec(projectRoot).snapshot;
  // THE SECTION NUMBER, not the log's round number. A fresh project has recorded no rounds yet
  // (`rounds` is 0), so numbering by that marked EVERY section "RECON ROUND 1" — and the marker
  // is what `reconSections` counts, so the phase would never advance.
  const sectionNumber = reconSections(snapshot) + 1;
  const heading = `## RECON ROUND ${sectionNumber}`;
  // A section for this round already exists: keep BOTH rather than refusing. A model that
  // wants to add detail in the round it is already in is doing the right thing, and refusing
  // would send it to a dead end (the same failure as the refusal that named a command which
  // did not exist). Append-only means the cost of a duplicate section is a longer note.
  const section = `${heading}\n\n${text}`;
  const combined = snapshot.secNote === null ? section : `${snapshot.secNote}\n\n${section}`;
  if (!appendSecEvent(projectRoot, { type: "sec_recon_submitted", at, note: combined })) {
    return { ok: false, errors: ["the recon note could not be written to the log"] };
  }
  // A readable mirror, so a later round can RE-READ the ceiling instead of working from
  // memory of it. The durable record is the event above; this file is for the model and the
  // operator, and it is rewritten rather than appended (it is a mirror, not the log).
  try {
    fs.mkdirSync(secStateDir(projectRoot), { recursive: true });
    fs.writeFileSync(reconNotePath(projectRoot), `${combined}\n`, "utf-8");
  } catch {
    // The mirror is a convenience; the event is the record.
  }
  return { ok: true, value: combined, warnings: [] };
}

// -----------------------------------------------------------------
// OBSERVATIONS — what a round SAW, as opposed to what it CONCLUDED
// -----------------------------------------------------------------
//
// The gap this closes is a measured one. A round reads four files and comes back with one finding; the
// other three things it learned ("the guard reads the query string", "this table is seeded with exactly
// one row", "the admin build excludes this module") exist only inside that conversation. After context
// compaction the next round cannot recall them, and the brief — which shows the 30 most recent findings
// — has no room to carry them anyway.
//
// So they are written down, and the model gets a way to ASK. That is the whole design: the brief can
// afford to be small because nothing is lost, and depth stops depending on how much of the conversation
// survived.

// -----------------------------------------------------------------
// COERCION — a wrong TYPE must be a refusal, not a throw
// -----------------------------------------------------------------
//
// Everything below is driven by a model through a JSON schema, and the schema is the real gate. But a tool
// whose `execute` throws surfaces as "Extension ... error: <message>" with the round HALF-RECORDED, which is
// a worse outcome than a clean refusal — and the same functions are called from tests and by embedders.
// A hostile-input sweep found 90 such throws: `(input.files ?? []).filter` when `files` was a number,
// `asText(reason).trim()` when the reason was 0.
//
// These three make the coercion explicit, so every check downstream sees the type it says it sees.
const asText = (value: unknown): string => (typeof value === "string" ? value : value == null ? "" : String(value));
const asList = <T>(value: unknown): T[] => (Array.isArray(value) ? (value as T[]) : []);
const asNum = (value: unknown): number | undefined =>
  typeof value === "number" && Number.isFinite(value) ? value : undefined;

export interface ObservationInput {
  text: string;
  location?: { file: string; line: number };
  files?: string[];
  how?: string;
  executionIds?: string[];
  surfaceId?: string;
  findingId?: string;
  candidateDisposition?: "reachable" | "guarded" | "irrelevant" | "unknown";
  candidateKind?: "entry" | "sink" | "bridge";
  candidateCapability?: string;
  candidateBasis?: SecObservation["candidateBasis"];
}

/**
 * The observation's gate, and it is the same bar the findings carry: IT MUST BE LOCATABLE.
 *
 * A fact nobody can go and check is indistinguishable from a guess, and a recall result with no
 * `file:line` is a sentence the next round has to trust. A line is preferred; a set of files is
 * accepted for facts about a module, a build or a config, where no single line is the answer.
 */
export function validateObservation(input: ObservationInput): Result<ObservationInput> {
  const errors: string[] = [];
  const text = asText(input?.text).trim();
  if (input.executionIds && (!Array.isArray(input.executionIds) || input.executionIds.some((id) => typeof id !== "string" || !/^E-\d+$/.test(id)))) {
    errors.push("executionIds must contain E-xxxx ids");
  }
  // TWENTY, not thirty. The point of the minimum is to exclude "checked", "nothing found", "ok" — not
  // to enforce prose. Measured against the way this mode is actually used: a complete Chinese
  // observation ("守卫读的是 query string，handler 读 body") is 20-odd characters, and a 30-character
  // floor rejected good records while admitting an English sentence that says nothing.
  if (text.length < 20) {
    errors.push(
      `text must be at least 20 characters (got ${text.length}). A later round reads this WITHOUT having ` +
        `seen the file, so "checked" is not an observation.`,
    );
  }
  const hasLocation =
    !!input?.location &&
    typeof input.location.file === "string" &&
    input.location.file.trim() !== "" &&
    (asNum(input.location.line) ?? 0) > 0;
  const files = asList<unknown>(input?.files).filter((f): f is string => typeof f === "string" && f.trim() !== "");
  if (!hasLocation && files.length === 0) {
    errors.push(
      "it must be locatable: pass `file`+`line`, or `files` when the fact is about a module/build/config " +
        "rather than one line. An observation a reader cannot open is a guess with a timestamp.",
    );
  }
  if (input?.surfaceId && !/^S-\d+$/.test(asText(input.surfaceId))) {
    errors.push(`surfaceId must look like S-0001, got "${asText(input.surfaceId)}"`);
  }
  if (input?.findingId && !/^F-\d+$/.test(asText(input.findingId))) {
    errors.push(`findingId must look like F-0001, got "${asText(input.findingId)}"`);
  }
  if (input?.candidateDisposition !== undefined) {
    if (!["reachable", "guarded", "irrelevant", "unknown"].includes(input.candidateDisposition)) {
      errors.push("candidateDisposition must be reachable, guarded, irrelevant, or unknown");
    }
    if (!hasLocation) errors.push("candidateDisposition requires an exact file and line; pass file+line, or omit candidateDisposition for a files-only observation");
    if (input.candidateKind !== "entry" && input.candidateKind !== "sink" && input.candidateKind !== "bridge") {
      errors.push("candidateDisposition requires candidateKind=entry, sink, or bridge");
    }
  }
  if (input?.candidateKind && !input.candidateDisposition) errors.push("candidateKind requires candidateDisposition");
  if (input?.candidateBasis !== undefined && (!Array.isArray(input.candidateBasis) || input.candidateBasis.length > 8)) {
    errors.push("candidateBasis must be an array with at most 8 source locations");
  }
  if (input?.candidateKind === "bridge" && !/^[a-z][a-z0-9-]*$/.test(input.candidateCapability ?? "")) {
    errors.push("bridge candidate requires its exact candidateCapability slug from sec_source_scan/target brief, e.g. file-write");
  }
  if (input?.candidateCapability && input.candidateKind !== "bridge") errors.push("candidateCapability requires candidateKind=bridge; set candidateKind=bridge or omit candidateCapability");
  const basis = asList<unknown>(input?.candidateBasis).flatMap((item) => {
    const value = item as Partial<{ file: string; line: number; role: "guard" | "configuration" | "scope" }> | null;
    if (value && typeof value.file === "string" && value.file.trim() &&
        Number.isInteger(value.line) && value.line! > 0 &&
        ["guard", "configuration", "scope"].includes(value.role ?? "")) {
      return [{ file: value.file, line: value.line!, role: value.role! }];
    }
    errors.push("candidateBasis entries require file, positive line, and role=guard|configuration|scope");
    return [];
  });
  if (input?.candidateBasis && !input.candidateDisposition) errors.push("candidateBasis requires candidateDisposition");
  if (input?.candidateDisposition === "guarded" && !basis.some((item) =>
      item.role === "guard" || item.role === "configuration")) {
    errors.push("guarded candidate requires a located guard or configuration in candidateBasis");
  }
  if (input?.candidateDisposition === "irrelevant" && !basis.some((item) =>
      item.role === "scope" || item.role === "configuration")) {
    errors.push("irrelevant candidate requires a located scope or configuration in candidateBasis");
  }
  // The value handed on is COERCED, so `recordObservation` never has to defend itself again.
  const cleaned: ObservationInput = {
    text,
    ...(hasLocation ? { location: { file: input.location!.file, line: Math.max(1, Math.floor(asNum(input.location!.line) ?? 1)) } } : {}),
    ...(files.length > 0 ? { files } : {}),
    ...(input?.how ? { how: asText(input.how) } : {}),
    ...(input?.executionIds?.length ? { executionIds: [...new Set(input.executionIds)] } : {}),
    ...(input?.surfaceId ? { surfaceId: asText(input.surfaceId) } : {}),
    ...(input?.findingId ? { findingId: asText(input.findingId) } : {}),
    ...(input?.candidateDisposition ? { candidateDisposition: input.candidateDisposition } : {}),
    ...(input?.candidateKind ? { candidateKind: input.candidateKind } : {}),
    ...(input?.candidateCapability ? { candidateCapability: input.candidateCapability } : {}),
    ...(basis.length > 0 ? { candidateBasis: basis } : {}),
  };
  return errors.length === 0 ? { ok: true, value: cleaned, warnings: [] } : { ok: false, errors };
}

function nextObservationId(snapshot: TreeSnapshot): string {
  let max = 0;
  for (const o of snapshot.observations) {
    const m = /^O-(\d+)$/.exec(o.id);
    if (m) max = Math.max(max, Number(m[1]));
  }
  return `O-${String(max + 1).padStart(4, "0")}`;
}

/**
 * Record one observation.
 *
 * The ROUND is taken from the loop, not from the caller: an observation is only useful to a later round
 * if the reader can tell WHEN it was made, and a model that forgets to pass the round would produce a
 * record it cannot place in the run's history.
 */
export function recordObservation(
  projectRoot: string,
  input: ObservationInput,
  round?: number,
  at = nowIso(),
): Result<SecObservation> {
  const validated = validateObservation(input);
  if (!validated.ok) return { ok: false, errors: validated.errors };
  const knownExecutions = new Set(readExecutions(projectRoot).map((record) => record.id));
  const unknownExecutions = (input.executionIds ?? []).filter((id) => !knownExecutions.has(id));
  if (unknownExecutions.length > 0) return { ok: false, errors: [`unknown execution IDs: ${unknownExecutions.join(", ")}`] };
  if (validated.value.candidateDisposition && validated.value.location &&
      !sourceCoordinateExists(projectRoot, validated.value.location.file, validated.value.location.line)) {
    return { ok: false, errors: ["candidateDisposition must cite an existing source file and line"] };
  }
  const candidateFingerprint = validated.value.candidateDisposition && validated.value.location
    ? sourceLineFingerprint(projectRoot, validated.value.location.file, validated.value.location.line) : undefined;
  if (validated.value.candidateDisposition && !candidateFingerprint) {
    return { ok: false, errors: ["candidateDisposition could not fingerprint the cited source line"] };
  }
  const candidateContextFingerprints = validated.value.candidateDisposition && validated.value.location
    ? [...new Set([validated.value.location.file, ...(validated.value.candidateBasis ?? []).map((item) => item.file)])]
      .map((file) => ({ file, fingerprint: sourceFileFingerprint(projectRoot, file) })) : [];
  if (validated.value.candidateDisposition && ((validated.value.candidateBasis ?? []).some((item) =>
      !sourceCoordinateExists(projectRoot, item.file, item.line)) ||
      candidateContextFingerprints.some((item) => !item.fingerprint))) {
    return { ok: false, errors: ["candidateBasis must cite existing project lines and all candidate context files must be readable"] };
  }
  const observationFiles = [...new Set(validated.value.location
    ? [validated.value.location.file] : validated.value.files ?? [])];
  const sourceFingerprints = observationFiles.flatMap((file) => {
    if (isOriginalArtifactFile(projectRoot, file)) return [];
    const fingerprint = sourceFileFingerprint(projectRoot, file);
    return fingerprint ? [{ file, fingerprint }] : [];
  });
  const snapshot = loadSec(projectRoot).snapshot;

  // A DUPLICATE OBSERVATION IS NOT PROGRESS.
  //
  // This used to accept anything, and `evaluateRound` counts progress as "the observation count went up" —
  // so a model with nothing to say could re-record the same note every round and the PLATEAU would never
  // fire. The same fact written twice also inflates the log the next round has to fold and read.
  //
  // Refusing it here (with the id it already has) answers the model usefully and lets the round be scored
  // honestly: nothing was added, so nothing was produced. opencode's goal reviewer treats "the same reason
  // as the round before" as a STALL for the same reason.
  const existing = snapshot.observations.find(
    (o) =>
      o.text.trim() === validated.value.text.trim() &&
      (o.location?.file ?? "") === (validated.value.location?.file ?? "") &&
      (o.location?.line ?? 0) === (validated.value.location?.line ?? 0) &&
      o.candidateDisposition === validated.value.candidateDisposition &&
      o.candidateKind === validated.value.candidateKind &&
      o.candidateCapability === validated.value.candidateCapability &&
      JSON.stringify(o.executionIds ?? []) === JSON.stringify(validated.value.executionIds ?? []) &&
      o.candidateFingerprint === candidateFingerprint &&
      JSON.stringify(o.sourceFingerprints ?? []) === JSON.stringify(sourceFingerprints) &&
      JSON.stringify(o.candidateBasis ?? []) === JSON.stringify(validated.value.candidateBasis ?? []) &&
      JSON.stringify(o.candidateContextFingerprints ?? []) === JSON.stringify(candidateContextFingerprints),
  );
  if (existing) {
    return {
      ok: true,
      value: existing,
      warnings: [
        `Already recorded as ${existing.id} (round ${existing.round}) — nothing new was written, so this round did not advance the record.`,
        `If you meant to add a fact, say what is DIFFERENT about it; if you meant to correct it, that is not the tool for it.`,
      ],
    };
  }

  const observation: SecObservation = {
    id: nextObservationId(snapshot),
    at,
    round: round ?? snapshot.loop?.round ?? 0,
    text: validated.value.text,
    ...(validated.value.location ? { location: validated.value.location } : {}),
    ...(validated.value.files && validated.value.files.length > 0 ? { files: [...validated.value.files] } : {}),
    ...(sourceFingerprints.length > 0 ? { sourceFingerprints } : {}),
    ...(validated.value.how ? { how: validated.value.how } : {}),
    ...(validated.value.executionIds?.length ? { executionIds: [...new Set(validated.value.executionIds)] } : {}),
    ...(validated.value.surfaceId ? { surfaceId: validated.value.surfaceId } : {}),
    ...(validated.value.findingId ? { findingId: validated.value.findingId } : {}),
    ...(validated.value.candidateDisposition ? { candidateDisposition: validated.value.candidateDisposition } : {}),
    ...(validated.value.candidateKind ? { candidateKind: validated.value.candidateKind } : {}),
    ...(validated.value.candidateCapability ? { candidateCapability: validated.value.candidateCapability } : {}),
    ...(candidateFingerprint ? { candidateFingerprint } : {}),
    ...(validated.value.candidateBasis ? { candidateBasis: validated.value.candidateBasis } : {}),
    ...(candidateContextFingerprints.length > 0 ? { candidateContextFingerprints: candidateContextFingerprints as Array<{ file: string; fingerprint: string }> } : {}),
  };
  if (!appendSecEvent(projectRoot, { type: "observation_recorded", at, observation })) {
    return { ok: false, errors: ["the observation could not be written to the log"] };
  }
  return { ok: true, value: observation, warnings: [] };
}

export interface RecallHit {
  id: string;
  kind: "observation" | "finding" | "surface";
  round: number;
  /** One line: what it is, with the location when there is one. */
  line: string;
  /** Where to check it, when known. */
  location?: { file: string; line: number };
}

/**
 * Search what this run has established, across all three record kinds.
 *
 * WHY IT SEARCHES OBSERVATIONS TOO. The findings and clearances are already in the brief; what is
 * missing is everything in between. A round asking "did anybody look at the session store" needs the
 * observation that says somebody did, not just the finding it did not produce.
 *
 * Matching is plain case-insensitive substring over the record's text plus its ids and paths — NOT a
 * semantic search. Semantic matching would need embeddings and would sometimes return something
 * plausibly related instead of something actually recorded, and in an audit that difference is the
 * difference between a lead and a fabrication.
 */
export function recallRecords(snapshot: TreeSnapshot, query: string, limit = 20): RecallHit[] {
  const q = asText(query).trim().toLowerCase();
  if (q === "") return [];
  const terms = q.split(/\s+/).filter(Boolean);
  const hits: RecallHit[] = [];
  const matches = (haystack: string): boolean => {
    const h = haystack.toLowerCase();
    return terms.every((t) => h.includes(t));
  };
  const where = (loc?: { file: string; line: number }): { location?: { file: string; line: number } } =>
    loc ? { location: loc } : {};

  for (const o of snapshot.observations) {
    const hay = [o.text, o.id, o.how ?? "", o.location?.file ?? "", ...(o.files ?? []), ...(o.executionIds ?? []), o.surfaceId ?? "", o.findingId ?? ""].join(" ");
    if (!matches(hay)) continue;
    hits.push({ id: o.id, kind: "observation", round: o.round, line: clip(o.text, 200), ...where(o.location) });
  }
  for (const f of snapshot.findings) {
    const hay = [f.title, f.id, f.category, f.reasoning ?? "", f.location?.file ?? "", f.artifactLocation?.file ?? "", f.artifactLocation?.address ?? "", f.binaryVerificationId ?? "", ...(f.executionIds ?? []), f.evidence ?? ""].join(" ");
    if (!matches(hay)) continue;
    hits.push({
      id: f.id,
      kind: "finding",
      round: f.round,
      line: `[${f.severity ?? "unrated"}] ${f.category} — ${clip(f.title, 160)}`,
      ...where(f.location),
    });
  }
  for (const x of snapshot.surfaces) {
    // THE GUARD LOCATION COUNTS AS THE SURFACE'S PATH. A clearance is a fact about a LINE, and
    // "who already cleared session.c" is one of the most useful questions a later round can ask.
    const hay = [
      x.title,
      x.id,
      x.kind,
      x.clearedReason ?? "",
      x.location?.file ?? "",
      x.guardLocation?.file ?? "",
      ...(x.categories ?? []),
    ].join(" ");
    if (!matches(hay)) continue;
    hits.push({
      id: x.id,
      kind: "surface",
      round: x.round,
      line: `[${x.kind}/${x.status}] ${clip(x.title, 160)}${x.clearedReason ? ` — ${clip(x.clearedReason, 100)}` : ""}`,
      ...where(x.location ?? x.guardLocation),
    });
  }
  // Newest first: a round asking "what do we know about X" usually wants the most recent state.
  return hits.sort((a, b) => b.round - a.round || a.id.localeCompare(b.id)).slice(0, Math.max(1, limit));
}

/** Everything recorded about one id, for `sec_show` — the full record the brief had to truncate. */
export function showRecord(
  snapshot: TreeSnapshot,
  id: string,
): { kind: "observation" | "finding" | "surface"; text: string } | null {
  const key = asText(id).trim().toUpperCase();
  const o = snapshot.observations.find((x) => x.id.toUpperCase() === key);
  if (o) {
    return {
      kind: "observation",
      text: [
        `${o.id} · 第 ${o.round} 轮`,
        o.location ? `位置：${o.location.file}:${o.location.line}` : "",
        !o.location && o.files && o.files.length > 0 ? `文件：${o.files.join(", ")}` : "",
        o.surfaceId ? `来自攻击面：${o.surfaceId}` : "",
        o.findingId ? `来自发现：${o.findingId}` : "",
        o.how ? `怎么得到的：${o.how}` : "",
        o.executionIds?.length ? `执行证据：${o.executionIds.join(", ")}` : "",
        o.candidateDisposition ? `候选结论：${o.candidateKind}${o.candidateCapability ? `(${o.candidateCapability})` : ""} · ${o.candidateDisposition}` : "",
        ...(o.candidateBasis ?? []).map((item) => `结论依据：${item.role} ${item.file}:${item.line}`),
        "",
        o.text,
      ]
        .filter((l) => l !== "")
        .join("\n"),
    };
  }
  const f = snapshot.findings.find((x) => x.id.toUpperCase() === key);
  if (f) {
    const chain =
      f.path && f.path.length > 0
        ? f.path
            .map((st, i) => `${i + 1}. ${st.file ? `${st.file}${st.line ? `:${st.line}` : ""} — ` : ""}${st.detail}`)
            .join("\n")
        : "";
    return {
      kind: "finding",
      text: [
        `${f.id} · ${f.severity ?? "未定级"} · ${f.category} · 第 ${f.round} 轮`,
        `认证：${f.preAuth === true ? "认证前" : f.preAuth === false ? "需要认证" : "未判断"}`,
        f.location ? `位置：${f.location.file}:${f.location.line}` : "",
        f.artifactLocation ? `交付物位置：${f.artifactLocation.file}@${f.artifactLocation.address} sha256=${f.artifactLocation.sha256}${f.artifactLocation.symbol ? ` symbol=${f.artifactLocation.symbol}` : ""}` : "",
        f.binaryVerificationId ? `二进制逐跳核验：${f.binaryVerificationId}（内部路径；外部入口另证）` : "",
        f.executionIds?.length ? `执行证据：${f.executionIds.join(", ")}` : "",
        "",
        `**${f.title}**`,
        f.reasoning ? `\n推理：\n${f.reasoning}` : "",
        f.evidence ? `\n物证：${f.evidence}` : "",
        f.poc ? `\nPoC：\n${f.poc}` : "",
        chain ? `\n调用链：\n${chain}` : "",
        f.blockers && f.blockers.length > 0 ? `\n前提：\n${f.blockers.map((b) => `- ${b}`).join("\n")}` : "",
        f.pursuitClosed ? `\n追索已结束：${f.pursuitClosed}` : "",
        f.verification
          ? `\n验证：${f.verification.confirmed ? "已复现" : "未复现"} — ${f.verification.command}（退出码 ${f.verification.exitCode ?? "超时"}）\n${clip(f.verification.output, 2000)}`
          : "",
      ]
        .filter((l) => l !== "")
        .join("\n"),
    };
  }
  const x = snapshot.surfaces.find((y) => y.id.toUpperCase() === key);
  if (x) {
    return {
      kind: "surface",
      text: [
        `${x.id} · ${x.kind} · ${x.status} · 第 ${x.round} 轮`,
        x.location ? `位置：${x.location.file}:${x.location.line}` : "",
        x.categories && x.categories.length > 0 ? `类别：${x.categories.join(", ")}` : "",
        `尝试次数：${x.attempts ?? 0}${x.status === "digging" ? ` · dig ${x.digRounds ?? 0}` : ""}`,
        "",
        `**${x.title}**`,
        x.clearedReason ? `\n结论：${x.clearedReason}` : "",
        x.guardLocation ? `守卫位置：${x.guardLocation.file}:${x.guardLocation.line}` : "",
        x.findingId ? `关联发现：${x.findingId}` : "",
      ]
        .filter((l) => l !== "")
        .join("\n"),
    };
  }
  return null;
}

// -----------------------------------------------------------------
// DEPENDENCIES — the order of an audit is not its enumeration order
// -----------------------------------------------------------------
//
// Measured on a real finding: the decisive question was "does the guard read the same parameter the
// handler does?". Four other questions were built on that premise and could not have been answered
// before it — a flat list made them parallel, and every round spent on them was spent on a premise
// nobody had checked.

/**
 * The prerequisites of an item that are not yet \`cleared\`.
 *
 * \`cleared\` is the bar, not \`examined\`: an item that produced a finding, or that was merely looked at,
 * has not answered anything. The number this returns is what the brief prints, so "blocked" is always
 * a fact the model can act on.
 */
export function unsatisfiedRequires(snapshot: TreeSnapshot, item: SecSurface): string[] {
  const req = item.requires ?? [];
  if (req.length === 0) return [];
  const byId = new Map(snapshot.surfaces.map((s) => [s.id, s]));
  return req.filter((id) => {
    const dep = byId.get(id);
    if (!dep) return true; // the answer it was supposed to give is not in the record
    return !hasAnswered(dep);
  });
}

/**
 * Has this item ANSWERED the question a dependent one rests on?
 *
 * NOT "is it cleared". The commonest outcome of analysing an item is a FINDING, and recording one sets
 * the item to `examined` — never `cleared`. Requiring `cleared` therefore deadlocked the chain at the
 * exact moment the prerequisite produced something interesting: the dependent stayed blocked, and the
 * prerequisite had left the candidate pool, so nothing could ever unblock it. Measured by audit.
 *
 * The bar is "it is no longer being worked": `cleared` (a negative answer), or `examined` (a finding, or
 * an explicit conclusion recorded by the operator). Both are conclusions with an artifact; `open` and
 * `digging` are not.
 */
export function hasAnswered(item: SecSurface): boolean {
  return item.status === "cleared" || item.status === "examined";
}

/**
 * Is this item BLOCKED — one or more prerequisites unanswered?
 *
 * A missing prerequisite (an id that no longer exists) counts as unsatisfied: the answer it was
 * supposed to give is not in the record, so the dependent question still rests on nothing.
 */
export function isBlocked(snapshot: TreeSnapshot, item: SecSurface): boolean {
  return unsatisfiedRequires(snapshot, item).length > 0;
}

/**
 * Would adding \`requires\` to \`id\` create a CYCLE?
 *
 * Refused at write time, and that is the only place it can be refused: a cycle never unblocks, so every
 * item in it would sit in the queue forever — and it would look exactly like an item that is simply
 * waiting its turn. The check is a reachability walk from the proposed prerequisites: if any of them
 * already depends (transitively) on \`id\`, the edge closes a loop.
 */
export function wouldCycle(snapshot: TreeSnapshot, id: string, requires: readonly string[]): string | null {
  if (requires.includes(id)) return id;
  const byId = new Map(snapshot.surfaces.map((s) => [s.id, s]));
  const seen = new Set<string>();
  const walk = (from: string): string | null => {
    if (from === id) return from;
    if (seen.has(from)) return null;
    seen.add(from);
    for (const next of byId.get(from)?.requires ?? []) {
      const hit = walk(next);
      if (hit) return hit;
    }
    return null;
  };
  for (const r of requires) {
    const hit = walk(r);
    if (hit) return hit;
  }
  return null;
}

// -----------------------------------------------------------------
// THE WRAP-UP — the round before a stop must land what it read
// -----------------------------------------------------------------
//
// ARTEX's settlement prompt (\`agent/wrapup.go\`) exists because a run cut short leaves work on the table: when
// \`MaxTurns\` or \`MaxDuration\` fires, the SDK injects "land what you have identified before you end". The same
// loss happens here with no SDK involved — the plateau stops the run, and whatever the model read in its last
// round but did not record is simply gone.
//
// So the round BEFORE the stop says so. It is a warning, not a truncation: the round is an ordinary round, and
// a productive one resets the counter. What it adds is the knowledge that this is the last chance to write
// something down, plus the two things that still count: a finding, or an observation.

/**
 * The wrap-up block, when a stop is ONE unproductive round away.
 *
 * Two signals, because a run can stop for two different reasons:
 *   * the plateau — \`plateauWindow - 1\` unproductive rounds have already accumulated;
 *   * the round cap — this is the last round \`maxRounds\` allows.
 *
 * Empty otherwise; an empty string is "no warning", which is different from "no room to write it".
 */
export function renderWrapUp(loop: AuditLoopState | null | undefined): string {
  // TAKES THE LOOP, NOT THE SNAPSHOT. The snapshot's loop is the state BEFORE this tick settled a round, so a
  // check against it fired one round late — the warning has to be computed from the state the dispatch is
  // being decided on, which is `current`.
  if (!loop) return "";
  const roundsLeft = loop.maxRounds > 0 ? loop.maxRounds - loop.round : Number.POSITIVE_INFINITY;
  const stallsLeft = loop.plateauWindow - loop.stallRounds;
  const lastRound = roundsLeft <= 1;
  const oneAway = stallsLeft <= 1;
  if (!lastRound && !oneAway) return "";

  const why = lastRound
    ? `这是本次运行的**最后一轮**（轮数上限 ${loop.maxRounds}）`
    : `**再一轮没有产出，这个运行就停了**（已连续 ${loop.stallRounds} 个空轮，上限 ${loop.plateauWindow}）`;

  const lines: string[] = [];
  lines.push("--- WRAP-UP ---");
  lines.push(`  ${why}。`);
  lines.push("");
  lines.push("**这一轮结束前，把已经读到的东西落地。** 没写下来的东西，随着这一轮一起消失 —— 下一轮不存在。");
  lines.push("");
  lines.push("两种都算落地，不要因为「还没完全证实」就什么都不写：");
  lines.push("  - **`sec_finding`** —— 有物证的一跳就够立一条（`file:line` 或摘录）；部分链也可以记，");
  lines.push("    剩下的用 `assumptions` 标 `[假设]`，报告会把它算作「未证实」而不是当成结论。");
  lines.push("  - **`sec_observe`** —— 这一轮读到的事实，哪怕没结论。下一轮用不上，但**人**能用上。");
  // A research run has a THIRD kind of landing, and it is the one that keeps the work continuous: where the
  // run got to and what is still open. Without this line the last round writes findings and forgets its own
  // direction — so a later `resume` starts intelligent about the code and blank about the research.
  if (loop.research || Array.isArray(loop.goals)) {
    lines.push("  - **`sec_research`** —— 研究方向、为什么、下一步、还没解决的问题。");
    lines.push("    这是运行停下来时唯一能说明「研究到哪了」的东西；不写，`resume` 之后方向就没了。");
  }
  lines.push("");
  lines.push("如果这个运行有目标，现在检查一遍：`sec_update` 不能替你封目标，但一条满足条件的 finding 会。");
  lines.push("--- END WRAP-UP ---");
  return lines.join("\n");
}

// -----------------------------------------------------------------
// GOALS — the finish line, computed rather than claimed
// -----------------------------------------------------------------
//
// ARTEX's goal system, transplanted. Its law is that a goal is a FINAL VERIFIABLE RESULT — "recon",
// "analysis", "exploitation steps" are explicitly forbidden as goals because none of them can be checked
// as done. Its `prove_goal` tool is guarded fail-closed: a fact proves a goal only when it is VERIFIED and
// its confidence is "observed", and an unverified capability leaves the goal open.
//
// loopsec goes one step further and removes the tool. The model records FINDINGS; whether a goal is met is
// computed here from the finding's own fields. A model cannot seal a goal by asserting it, which is a
// stronger guarantee than a guarded tool — there is nothing to call.

/**
 * Is this finding enough to satisfy the goal?
 *
 * EVERY CLAUSE IS A MEASURED FAILURE MODE, not a preference:
 *
 *   impact        a goal of "command execution" is not met by an arbitrary file read
 *   preAuth       a post-auth RCE is not a pre-auth RCE
 *   assumptions   the contract's 纪律: a chain resting on a [假设] hop is not a conclusion
 *   blockers      a gated finding is a NEAR MISS — "real but not yet reachable" — and reaching the goal is
 *                 exactly the thing the gate prevents
 *   count         one goal may ask for more than one instance
 *   reproduced    only when the goal itself asked for proof
 */
function locatedChain(f: SecFinding): boolean {
  return (f.path?.length ?? 0) >= 2 && f.path!.every((step) =>
    typeof step.file === "string" && step.file.trim() !== "" &&
    typeof step.line === "number" && Number.isInteger(step.line) && step.line > 0);
}

function executionForSnapshot(projectRoot: string, snapshot: TreeSnapshot | undefined,
  executionId: string): ExecutionRecord | undefined {
  if (!snapshot?.loop) return readExecutions(projectRoot).find((item) => item.id === executionId);
  const matching = listRuns(projectRoot).filter((run) => {
    const loop = loadSecIn(projectRoot, run.dir)?.snapshot.loop;
    return loop?.startedAt === snapshot.loop!.startedAt && loop?.objective === snapshot.loop!.objective &&
      loop?.projectStamp === snapshot.loop!.projectStamp;
  });
  return matching.length === 1 ? readExecutions(projectRoot, matching[0]!.dir).find((item) => item.id === executionId) : undefined;
}

function reproducedWithCurrentProvenance(f: SecFinding, projectRoot?: string, snapshot?: TreeSnapshot): boolean {
  const verification = f.verification;
  if (verification?.verdict !== "reproduced" || verification.proofEligible === false) return false;
  if (!projectRoot) return true;
  if (verification.targetFingerprint && f.location &&
      sourceFileFingerprint(projectRoot, f.location.file) !== verification.targetFingerprint) return false;
  if (!verification.executionId) return true;
  const execution = executionForSnapshot(projectRoot, snapshot, verification.executionId);
  if (!execution) return false;
  // Old passive Pi bash records could infer target hashes from words in the command.
  // readExecutions now masks those hashes; a historical reproduced verdict cannot
  // outlive the provenance rule that produced it.
  return execution.source !== "pi-bash" ||
    (execution.inputHashes.length > 0 && !execution.outputTruncated && Boolean(execution.programSha256));
}

function verifyPathEdge(projectRoot: string, from: SecFindingStep, to: SecFindingStep): HopVerification {
  const link = from.toNext;
  if (!link || !from.file || !from.line || !to.file || !to.line) {
    return { status: "unknown", reason: "缺少可定位的路径边" };
  }
  const source = { file: from.file, line: from.line };
  const target = { file: to.file, line: to.line };
  if (link.kind === "storage" && link.transfer?.product === "php-session-value") {
    const stored = verifyPhpSessionValueHop(projectRoot, source, target, link.carrier, link.transfer);
    return stored.status === "supported"
      ? { status: "unknown", reason: `${stored.reason}；尚未独立证明后续 HTTP 入口可达且复用同一 session ID` }
      : stored;
  }
  return link.kind === "flow" && link.transfer?.product === "auth-state"
    ? verifyAuthBypassFlowHop(projectRoot, source, target, link.carrier, link.transfer)
    : link.kind === "flow" ? verifyLocalFlowHop(projectRoot, source, target, link.carrier)
    : link.kind === "storage" ? verifyStoredFileHop(projectRoot, source, target, link.carrier, link.transfer)
      : link.kind === "trigger" ? verifyDeferredCallHop(projectRoot, source, target, link.carrier, link.transfer)
        : verifyDirectCallHop(projectRoot, source, target, link.carrier);
}

/** Reuse the source path verifier for each source-to-source hop in a witnessed goal. */
export function verifyGoalProofSourceHop(projectRoot: string, hop: GoalProofHop): HopVerification {
  if (hop.from.kind !== "source" || hop.to.kind !== "source" || !hop.sourceEdge?.carrier) {
    return { status: "unknown", reason: "缺少源码起止位置或 carrier/kind" };
  }
  const edge = hop.sourceEdge;
  return verifyPathEdge(projectRoot,
    { detail: hop.relation, file: hop.from.file, line: hop.from.line,
      toNext: { kind: edge.kind, status: "supported", carrier: edge.carrier,
        evidenceIds: hop.evidenceIds, note: hop.relation,
        ...(edge.transfer ? { transfer: edge.transfer } : {}) } },
    { detail: hop.relation, file: hop.to.file, line: hop.to.line });
}

function intermediateImpactAt(f: SecFinding, snapshot: TreeSnapshot, step: SecFindingStep): string | undefined {
  const impacts = new Set((f.chainOf ?? []).flatMap((id) => {
    const part = snapshot.findings.find((item) => item.id === id);
    return part && [part.location, part.path?.at(-1)].some((anchor) =>
      anchor?.file === step.file && anchor?.line === step.line) ? [part.impact] : [];
  }));
  return impacts.size === 1 ? [...impacts][0] : undefined;
}

function verifyIntermediateHandoff(projectRoot: string, from: SecFindingStep, to: SecFindingStep,
  impact: string, received: string): HopVerification {
  const link = from.toNext;
  if (!link || !from.file || !from.line || !to.file || !to.line) {
    return { status: "unknown", reason: "缺少可定位的能力交接边" };
  }
  if (link.kind === "storage" && impact === "file-write" && link.transfer?.product === "file-content") {
    return verifyPathEdge(projectRoot, from, to);
  }
  if (link.kind === "flow") {
    return verifyProducedValueHop(projectRoot, { file: from.file, line: from.line },
      { file: to.file, line: to.line }, impact, received, link.carrier, link.transfer);
  }
  return { status: "unknown", reason: `尚无 ${impact} 经 ${link.kind ?? "call"} 交给下一跳的产物规则` };
}

/** Every adjacent transition needs independent, located evidence at both ends. */
function goalPathGaps(f: SecFinding, snapshot: TreeSnapshot, projectRoot?: string): string[] {
  if (f.artifactLocation && projectRoot) {
    const proof = f.binaryVerificationId ? readBinaryVerifications(projectRoot).find((item) => item.id === f.binaryVerificationId) : undefined;
    if (!proof || proof.claim.file !== f.artifactLocation.file || proof.claim.sha256 !== f.artifactLocation.sha256 ||
        !binaryProofContainsAddress(proof, f.artifactLocation.address) ||
        !artifactHashMatches(projectRoot, f.artifactLocation.file, f.artifactLocation.sha256)) {
      return ["二进制地址链缺少当前原文件哈希匹配的 B-id 独立核验结果"];
    }
    if (proof.status !== "supported") return [`二进制逐跳核验 ${proof.status}：${proof.note}`];
    return ["二进制内部直接调用与参数传递已独立核验；外部请求入口、认证边界和实际执行效果仍需分别证明"];
  }
  if (!locatedChain(f)) return ["缺少从入口到结果的可定位完整路径"];
  const gaps: string[] = [];
  if (projectRoot) {
    const first = f.path![0]!;
    const entry = verifyStaticAttackerInput(projectRoot,
      { file: first.file!, line: first.line! }, first.toNext?.carrier ?? "");
    if (entry.status !== "supported") gaps.push(`攻击者输入来源未证实：${entry.reason}`);
  }
  const at = (location: { file?: string; line?: number } | undefined, step: SecFindingStep): boolean =>
    Boolean(location?.file && location.line && location.file === step.file && location.line === step.line &&
      (!projectRoot || sourceCoordinateExists(projectRoot, location.file, location.line)));
  let terminalReceived: string | undefined;
  let previousReceived: string | undefined;
  for (let index = 0; index < f.path!.length - 1; index++) {
    const from = f.path![index]!;
    const to = f.path![index + 1]!;
    const link = from.toNext;
    if (!link || link.status !== "supported" || !link.carrier?.trim() || !link.note?.trim()) {
      gaps.push(`第 ${index + 1}→${index + 2} 跳缺少已证实的数据或能力传递`);
      previousReceived = undefined;
      continue;
    }
    const intermediate = previousReceived && link.carrier !== previousReceived
      ? intermediateImpactAt(f, snapshot, from) : undefined;
    const transformed = Boolean(projectRoot && previousReceived && intermediate &&
      verifyIntermediateHandoff(projectRoot, from, to, intermediate, previousReceived).status === "supported");
    if (previousReceived && link.carrier !== previousReceived && !transformed) {
      gaps.push(`第 ${index}→${index + 1} 跳收到 ${previousReceived}，下一跳却传递 ${link.carrier}；缺少变量变换证据`);
    }
    const fromEvidence: string[] = [];
    const toEvidence: string[] = [];
    let invalidEvidence = false;
    for (const id of link.evidenceIds ?? []) {
      const observation = snapshot.observations.find((item) => item.id === id);
      const component = snapshot.findings.find((item) => item.id === id && item.id !== f.id &&
        !item.pursuitClosed && (item.assumptions ?? []).length === 0 && (item.blockers ?? []).length === 0);
      if (projectRoot && (observation || component) && !sourceEvidenceExists(snapshot, projectRoot, id)) {
        invalidEvidence = true;
      }
      const locations = observation?.location ? [observation.location] :
        component ? [component.location, ...(component.path ?? [])] : [];
      const atFrom = locations.some((location) => at(location, from));
      const atTo = locations.some((location) => at(location, to));
      const atTrigger = Boolean(link.transfer?.trigger && locations.some((location) =>
        location?.file === link.transfer!.trigger!.file && location?.line === link.transfer!.trigger!.line));
      if (!atFrom && !atTo && !atTrigger) invalidEvidence = true;
      if (atFrom) fromEvidence.push(id);
      if (atTo) toEvidence.push(id);
    }
    if (invalidEvidence || !fromEvidence.some((left) => toEvidence.some((right) => left !== right))) {
      gaps.push(`第 ${index + 1}→${index + 2} 跳缺少两端可定位的独立证据`);
    }
    if (link.transfer?.trigger && !link.evidenceIds.some((id) => {
      const observation = snapshot.observations.find((item) => item.id === id);
      return Boolean(observation?.location && observation.location.file === link.transfer!.trigger!.file &&
        observation.location.line === link.transfer!.trigger!.line &&
        (!projectRoot || sourceEvidenceExists(snapshot, projectRoot, id)));
    })) gaps.push(`第 ${index + 1}→${index + 2} 跳缺少独立的触发点证据`);
    if (projectRoot && from.file && from.line && to.file && to.line) {
      const kind = link.kind ?? "call";
      const verified = verifyPathEdge(projectRoot, from, to);
      if (verified.status !== "supported") gaps.push(`第 ${index + 1}→${index + 2} 跳${kind === "storage" ? "写入到读取" : kind === "trigger" ? "后续事件触发" : ""}源码关系未证实：${verified.reason}`);
      previousReceived = verified.status === "supported" ? verified.received : undefined;
      if (index === f.path!.length - 2) terminalReceived = verified?.received;
    }
  }
  // Every outcome needs a checked effect. An unsupported impact stays open.
  if (projectRoot && f.impact && !terminalReceived) gaps.push("终点缺少上一跳传入的载体");
  if (projectRoot && terminalReceived && f.impact) {
    const last = f.path!.at(-1)!;
    const terminal = verifyTerminalImpact(projectRoot, { file: last.file!, line: last.line! }, f.impact, terminalReceived);
    if (terminal.status !== "supported") gaps.push(`终点能力未证实：${terminal.reason}`);
    else if (f.impact === "file-read") {
      const disclosure = verifyFileReadDisclosure(projectRoot, { file: last.file!, line: last.line! });
      if (disclosure.status !== "supported") gaps.push(`读取内容返回给请求者未证实：${disclosure.reason}`);
    }
  }
  return gaps;
}

function pathTransitionText(step: SecFindingStep): string {
  const link = step.toNext!;
  const transfer = link.transfer
    ? `；产物 ${link.transfer.product}，对象 ${link.transfer.object}，消费 ${link.transfer.consumption}` +
      (link.transfer.trigger ? `，触发 ${link.transfer.trigger.file}:${link.transfer.trigger.line}` : "")
    : "";
  return `→ ${link.kind ?? "call"}/${link.status}: ${link.carrier} — ${link.note}${transfer} [${link.evidenceIds.join(", ")}]`;
}

function bypassChain(f: SecFinding, snapshot?: TreeSnapshot, projectRoot?: string): boolean {
  if (f.authPath !== "bypass" || !locatedChain(f) || !snapshot || !projectRoot || (f.chainOf?.length ?? 0) < 2) return false;
  const parts = f.chainOf!.map((id) => snapshot.findings.find((item) => item.id === id));
  const anchoredAt = (part?: SecFinding): number[] => {
    if (!part) return [];
    const anchors = [part.location, part.path?.at(-1)].filter((item) => item?.file && item.line);
    return f.path!.flatMap((step, index) => anchors.some((anchor) =>
      step.file === anchor!.file && step.line === anchor!.line) ? [index] : []);
  };
  return parts.some((part) => {
    if (!part || part.impact !== "auth-bypass" || part.preAuth !== true || part.pursuitClosed ||
        (part.assumptions ?? []).length > 0 || (part.blockers ?? []).length > 0) return false;
    const bypassAt = anchoredAt(part)[0];
    if (bypassAt === undefined || bypassAt === 0) return false;
    const incoming = verifyPathEdge(projectRoot, f.path![bypassAt - 1]!, f.path![bypassAt]!);
    if (incoming.status !== "supported" || !incoming.received ||
        verifyTerminalImpact(projectRoot, { file: f.path![bypassAt]!.file!, line: f.path![bypassAt]!.line! },
          "auth-bypass", incoming.received).status !== "supported") return false;
    if (bypassAt >= f.path!.length - 1 || verifyIntermediateHandoff(projectRoot,
      f.path![bypassAt]!, f.path![bypassAt + 1]!, "auth-bypass", incoming.received).status !== "supported") return false;
    // The terminal component need not independently have RCE impact. For example, a file write plus a
    // consumer may only become RCE in the combined finding; it still needs an anchored final step.
    return parts.some((sink) => sink && sink.id !== part.id &&
      !sink.pursuitClosed && (sink.assumptions ?? []).length === 0 && (sink.blockers ?? []).length === 0 &&
      anchoredAt(sink).includes(f.path!.length - 1) && f.path!.length - 1 > bypassAt);
  });
}

function goalRequiredVia(goal: SecGoal, snapshot?: TreeSnapshot): string[] {
  if (goal.via?.length) return goal.via;
  if (!snapshot?.loop?.goals?.some((item) => item.id === goal.id)) return [];
  const requirements = objectiveRequirements(snapshot.loop.objective);
  if (requirements.needsRce && !reachesTheBar(goal.impact)) return [];
  return requirements.via.filter((impact) => impact !== goal.impact);
}

function goalNeedsMechanism(goal: SecGoal, snapshot?: TreeSnapshot): boolean {
  return goal.requireMechanism === true || goalRequiredVia(goal, snapshot).length > 0 ||
    /完整链|攻击链|利用链|调用链|链子|exploit chain|complete chain|end.to.end path/i
      .test(`${goal.text} ${snapshot?.loop?.objective ?? ""}`);
}

function needsDirectAnonymousEntry(goal: SecGoal, f: SecFinding): boolean {
  if (f.authPath === "bypass") return false;
  return goal.preAuth === true || goal.authPath === "direct" ||
    (goal.authPath === "either" && f.preAuth === true);
}

function goalProofAnchorKey(anchor: GoalProofAnchor): string {
  return anchor.kind === "runtime" ? `runtime:${anchor.executionId}`
    : anchor.kind === "source" ? `source:${anchor.file}:${anchor.sha256}:${anchor.line}`
      : `binary:${anchor.file}:${anchor.sha256}:${anchor.address.toLowerCase()}:${anchor.symbol ?? ""}`;
}

function goalProofAnchorCurrent(projectRoot: string, anchor: GoalProofAnchor, proof: WitnessedGoalProof): boolean {
  if (!anchor || typeof anchor !== "object") return false;
  if (anchor.kind === "runtime") return Boolean(executionEvidence(projectRoot, anchor.executionId));
  if (anchor.kind === "source") return sourceFileFingerprint(projectRoot, anchor.file) === anchor.sha256 &&
    sourceCoordinateExists(projectRoot, anchor.file, anchor.line);
  if (anchor.kind !== "binary" || !/^0x[0-9a-f]+$/i.test(anchor.address)) return false;
  return proof.artifacts.some((item) => item.file === anchor.file && item.sha256 === anchor.sha256) &&
    artifactHashMatches(projectRoot, anchor.file, anchor.sha256);
}

function analyzerShowsAddress(projectRoot: string, run: ExecutionRecord, address: string): boolean {
  if (!/^0x[0-9a-f]+$/i.test(address)) return false;
  const digits = address.slice(2).replace(/^0+/, "") || "0";
  const tool = path.basename(run.resolvedProgram ?? run.program).toLowerCase();
  const output = run.source === "mcp-tool" ? readMcpEvidenceOutput(projectRoot, run) : run.output;
  if (!output) return false;
  if (tool === "pycdas") {
    const offset = Number.parseInt(digits, 16);
    return Number.isSafeInteger(offset) && new RegExp(`^\\s*${offset}\\s+[A-Z_]+`, "m").test(output);
  }
  return new RegExp(`(?:^|\\n)\\s*(?:0x)?0*${digits}(?=\\s|:)`, "im").test(output) ||
    run.source === "mcp-tool" && new RegExp(`(?:["'](?:address|ea|offset)["']\\s*:\\s*["']?0x0*${digits})(?=["',}\\s])`, "im").test(output);
}

export function goalProofEvidenceCovers(projectRoot: string, snapshot: TreeSnapshot, id: string,
  anchor: GoalProofAnchor): boolean {
  if (anchor.kind === "runtime") return id === anchor.executionId && Boolean(executionEvidence(projectRoot, id));
  if (/^B-\d+$/.test(id)) {
    const binary = binaryEvidence(projectRoot, id);
    return Boolean(binary && anchor.kind === "binary" && binary.claim.file === anchor.file &&
      binary.claim.sha256 === anchor.sha256 && binaryProofContainsAddress(binary, anchor.address));
  }
  if (/^H-\d+$/.test(id)) {
    const matches = readCompiledHops(projectRoot).filter((item) => item.id === id);
    const hop = matches.length === 1 ? matches[0] : undefined;
    const addresses = hop?.kind === "elf" || hop?.kind === "pe"
      ? [hop.claim.from, hop.claim.at, hop.claim.to]
      : hop?.kind === "pyc" && /^\d+$/.test(hop.claim.at)
        ? [`0x${Number(hop.claim.at).toString(16)}`]
        : hop?.kind === "dotnet" && /^IL_[0-9a-f]+$/i.test(hop.claim.at)
          ? [`0x${hop.claim.at.slice(3)}`] : [];
    return Boolean(hop && compiledHopCurrent(projectRoot, hop) && anchor.kind === "binary" &&
      hop.claim.file === anchor.file && hop.claim.sha256 === anchor.sha256 &&
      ((hop.kind === "elf" || hop.kind === "pe") || anchor.symbol === hop.claim.from) &&
      addresses.some((address) => Number.parseInt(address.slice(2), 16) ===
        Number.parseInt(anchor.address.slice(2), 16)));
  }
  if (/^E-\d+$/.test(id)) {
    const execution = executionEvidence(projectRoot, id)?.record;
    // ida_execute_python accepts arbitrary agent-authored Python. Its output is
    // useful, artifact-bound analysis, but a printed address is not an independent
    // machine check of the path endpoint.
    if (execution?.source === "mcp-tool") return false;
    return Boolean(execution && execution.inputHashes.some((item) =>
      item.file === anchor.file && item.sha256 === anchor.sha256) &&
      (anchor.kind === "source" ? execution.output.includes(`${anchor.file}:${anchor.line}`)
        : executionAnalyzedArtifact(projectRoot, execution, anchor) && analyzerShowsAddress(projectRoot, execution, anchor.address)));
  }
  const observation = snapshot.observations.find((item) => item.id === id);
  if (!observation || !observationProvenance(projectRoot, observation).valid) return false;
  if (anchor.kind === "source") return observation.location?.file === anchor.file &&
    observation.location.line === anchor.line && observation.sourceFingerprints?.some((item) =>
      item.file === anchor.file && item.fingerprint === anchor.sha256) === true;
  return observationProvenance(projectRoot, observation).artifacts.some((item) =>
    item.file === anchor.file && item.sha256 === anchor.sha256) &&
    observation.text.toLowerCase().includes(anchor.address.toLowerCase());
}

/** Exact live ELF identity is required for a cross-file ELF hop or verified deployment goal. */
export function runtimeIdentityGapForProof(projectRoot: string, snapshot: TreeSnapshot,
  goal: SecGoal, proof: WitnessedGoalProof): string | undefined {
  const manifest = readTargetManifest(projectRoot);
  const elfArtifacts = proof.artifacts.filter((item) => manifest?.artifacts.some((artifact) =>
    artifact.kind === "elf" && artifact.file === item.file && artifact.sha256 === item.sha256));
  const crossesElf = proof.hops.some((hop) => {
    if (hop.from.kind === "runtime" || hop.to.kind === "runtime" || hop.from.file === hop.to.file) return false;
    const fromFile = hop.from.file;
    const toFile = hop.to.file;
    return elfArtifacts.some((item) => item.file === fromFile || item.file === toFile);
  });
  if (!crossesElf && !(elfArtifacts.length > 0 && goal.publicReach &&
      goalExposureMode(goal, snapshot) === "verified")) return undefined;
  const identity = proof.runtimeIdentity;
  const receipt = identity ? runtimeIdentitiesForSnapshot(projectRoot, snapshot).find((item) => item.id === identity.id) : undefined;
  if (proof.version < 3 || !identity?.verifiedAtWitness || !receipt || !runtimeIdentityBytesCurrent(projectRoot, receipt) ||
      receipt.claim.host !== proof.target.connectedIp || receipt.claim.port !== proof.target.port ||
      identity.pid !== receipt.claim.pid || identity.processStartTicks !== receipt.processStartTicks ||
      identity.socketInode !== receipt.socketInode || elfArtifacts.some((item) => !identity.bindings.some((binding) =>
        binding.file === item.file && binding.sha256 === item.sha256 &&
        proof.artifacts.some((artifact) => artifact.file === item.file && artifact.deployedPath === binding.deployedPath)))) {
    return "跨 ELF 或真实部署目标缺少与本次目标连接同一进程的 R-id 运行时产物身份";
  }
  return undefined;
}

function sameHexAddress(left: string, right: string): boolean {
  try { return BigInt(left) === BigInt(right); } catch { return false; }
}

/** B-id proves ordered direct calls and rdi forwarding, not merely that two addresses appeared in disassembly. */
function binaryHopMechanismChecked(projectRoot: string, hop: WitnessedGoalProof["hops"][number]): boolean {
  if (hop.from.kind !== "binary" || hop.to.kind !== "binary" ||
      hop.from.file !== hop.to.file || hop.from.sha256 !== hop.to.sha256) return false;
  const from = hop.from;
  const to = hop.to;
  // A B-id may be recorded after the effect witness. Exact original hash and ordered
  // coordinates attach the later independent check without rerunning a live exploit.
  return readBinaryVerifications(projectRoot).some((candidate) => {
    const proof = candidate.id ? binaryEvidence(projectRoot, candidate.id) : undefined;
    if (!proof || proof.claim.file !== from.file || proof.claim.sha256 !== from.sha256) return false;
    const ordered = [proof.claim.source.at, ...proof.claim.calls.flatMap((call) => [call.at, call.target])];
    return ordered.some((address, index) => sameHexAddress(address, from.address) &&
      ordered.slice(index + 1).some((next) => sameHexAddress(next, to.address)));
  });
}

interface WitnessedGoalAssessment { gaps: string[]; mechanismGaps: string[]; effectWitnessed: boolean }

/** One evidence route for source, binary and runtime work; no model-supplied verdict is trusted. */
function witnessedGoalGaps(goal: SecGoal, f: SecFinding, snapshot: TreeSnapshot,
  projectRoot: string): WitnessedGoalAssessment | undefined {
  const attempts = goalProofsForSnapshot(projectRoot, snapshot).filter((item) =>
    item.goalId === goal.id && item.findingId === f.id);
  // A later failed probe does not erase an earlier current, independently witnessed result.
  const proof = attempts.filter((item) => witnessedGoalProofCurrent(projectRoot, item)).at(-1) ?? attempts.at(-1);
  if (!proof) return undefined;
  const gaps: string[] = [];
  const mechanismGaps: string[] = [];
  const effectWitnessed = proof.impact === goal.impact && f.impact === goal.impact &&
    witnessedGoalProofCurrent(projectRoot, proof) &&
    (goal.impact.startsWith("rce") ? proof.challengeKind !== "callback" :
      goal.impact === "ssrf" && proof.challengeKind === "callback");
  if (proof.version === 1) gaps.push(`历史 GP v1 ${proof.id} 保留为运行效果记录；需按当前逐跳标准重新核验后才能判目标达成`);
  if (f.impact !== goal.impact || proof.impact !== f.impact) gaps.push("效果类型与目标或记录时的发现不一致");
  const declaredTcpPort = /\b(\d{1,5})\s*\/\s*tcp\b/i.exec(goal.text)?.[1];
  if (declaredTcpPort && Number(declaredTcpPort) !== proof.target.port) {
    gaps.push("动态见证的目标端口与声明目标不一致");
  }
  if (!f.artifactLocation) gaps.push("发现尚未锚定原始编译产物的哈希和地址");
  else if (!proof.artifacts.some((item) => item.file === f.artifactLocation!.file &&
      item.sha256 === f.artifactLocation!.sha256) || !proof.hops.some((hop) =>
      [hop.from, hop.to].some((anchor) => anchor.kind === "binary" &&
        anchor.file === f.artifactLocation!.file && anchor.sha256 === f.artifactLocation!.sha256 &&
        anchor.address.toLowerCase() === f.artifactLocation!.address.toLowerCase() &&
        (anchor.symbol === undefined || anchor.symbol === f.artifactLocation!.symbol)))) {
    gaps.push("动态见证没有覆盖发现所锚定的原始二进制地址");
  }
  if (goal.impact.startsWith("rce") && proof.challengeKind === "callback") {
    gaps.push("普通回连只证明目标侧网络效果；RCE 需要随机命令输出挑战");
  } else if (!goal.impact.startsWith("rce") && proof.challengeKind !== "callback") {
    gaps.push("命令执行挑战与目标的效果类型不一致");
  } else if (proof.challengeKind === "callback" && goal.impact !== "ssrf") {
    gaps.push("普通网络回连目前只支持 SSRF 目标验收");
  }
  if (!witnessedGoalProofCurrent(projectRoot, proof)) gaps.push(`动态见证 ${proof.id} 不成功或原始产物已变化：${proof.reason}`);
  if (f.pursuitClosed || (f.assumptions ?? []).length || (f.blockers ?? []).length) gaps.push("发现仍有关闭状态、假设或未打开的门");
  if (goal.preAuth !== undefined && f.preAuth !== goal.preAuth) gaps.push("发现的认证位置与目标不符");
  if (proof.authMode === "direct" && (f.preAuth !== true || f.authPath === "bypass")) gaps.push("直接认证前路径尚未由发现字段确认");
  if (proof.authMode === "bypass") {
    if (f.authPath !== "bypass") gaps.push("认证绕过路径尚未由发现字段确认");
    if (!(f.chainOf ?? []).some((id) => snapshot.findings.some((part) =>
      part.id === id && part.impact === "auth-bypass" && part.preAuth === true &&
      !part.pursuitClosed && !(part.assumptions ?? []).length && !(part.blockers ?? []).length &&
      locatedEvidenceExists(snapshot, projectRoot, part.id))) ||
        !proof.hops.some((hop) => hop.capability === "auth-bypass")) {
      gaps.push("认证绕过发现尚未连接到当前动态路径");
    }
  }
  if (goal.authPath === "direct" && proof.authMode !== "direct" ||
      goal.authPath === "bypass" && proof.authMode !== "bypass") gaps.push("见证的认证路径与目标不符");
  if (goal.publicReach && f.publicReach !== true) gaps.push("外部可达性仍未由发现确认");
  if (!Array.isArray(proof.authEvidenceIds) || proof.authEvidenceIds.length === 0 ||
      proof.authEvidenceIds.some((id) => !locatedEvidenceExists(snapshot, projectRoot, id)) ||
      !proof.authEvidenceIds.some((id) => /^O-\d+$/.test(id) && artifactEvidenceStamps(snapshot, projectRoot, id).some((stamp) =>
        proof.artifacts.some((item) => item.file === stamp.file && item.sha256 === stamp.sha256)))) {
    gaps.push("认证边界缺少当前原始产物与 E/B 分析绑定的 O-id 观察");
  }
  const linkProofs = proof.version >= 2 ? linksForSnapshot(projectRoot, snapshot) : [];
  if (!Array.isArray(proof.hops) || proof.hops.length === 0 || proof.hops.length > 24) gaps.push("没有可核对的结构化路径跳");
  else for (const [index, hop] of proof.hops.entries()) {
    if (!goalProofAnchorCurrent(projectRoot, hop.from, proof) || !goalProofAnchorCurrent(projectRoot, hop.to, proof)) {
      gaps.push(`第 ${index + 1} 跳的原始锚点已变化或无法定位`); continue;
    }
    if (index > 0 && goalProofAnchorKey(proof.hops[index - 1]!.to) !== goalProofAnchorKey(hop.from)) {
      gaps.push(`第 ${index}→${index + 1} 跳没有连接`);
    }
    const currentIds = Array.isArray(hop.evidenceIds) && hop.evidenceIds.every((id) =>
      locatedEvidenceExists(snapshot, projectRoot, id));
    const fromIds = currentIds ? hop.evidenceIds.filter((id) =>
      (hop.from.kind === "source" || /^(?:B|E|H)-\d+$/.test(id)) &&
      goalProofEvidenceCovers(projectRoot, snapshot, id, hop.from)) : [];
    const toIds = currentIds ? hop.evidenceIds.filter((id) =>
      (hop.to.kind === "source" || /^(?:B|E|H)-\d+$/.test(id)) &&
      goalProofEvidenceCovers(projectRoot, snapshot, id, hop.to)) : [];
    if (!currentIds || fromIds.length === 0 || toIds.length === 0) {
      gaps.push(`第 ${index + 1} 跳缺少绑定两端原件的当前 B/H/E 核验`);
    }
    const from = hop.from;
    const to = hop.to;
    if (from.kind === "binary" && to.kind === "binary" &&
        from.file === to.file && from.sha256 === to.sha256 &&
        readTargetManifest(projectRoot)?.artifacts.some((artifact) => artifact.file === from.file &&
          artifact.sha256 === from.sha256 && artifact.kind === "elf") &&
        !binaryHopMechanismChecked(projectRoot, hop)) {
      mechanismGaps.push(`第 ${index + 1} 跳 ${from.file}@${from.address}→${to.address} 缺少覆盖该边的当前 B-id 独立核验`);
    }
    if (proof.version >= 2 && hop.from.kind === "source" && hop.to.kind === "source") {
      const verified = verifyGoalProofSourceHop(projectRoot, hop);
      if (verified.status !== "supported") gaps.push(`第 ${index + 1} 跳源码传递未独立核验：${verified.reason}`);
    } else if (proof.version >= 2 && hop.from.kind !== "runtime" && hop.to.kind !== "runtime" &&
        hop.from.file !== hop.to.file) {
      const link = linkProofs.find((item) => item.id === hop.linkVerificationId);
      if (!link || hop.to.kind !== "binary" || !linkVerificationCurrent(projectRoot, link) ||
          !linkMatchesAnchors(link, hop.from, hop.to)) {
        gaps.push(`第 ${index + 1} 跳缺少当前原件的跨文件 L-id 连接核验`);
      } else if (link.claim.kind === "elf-symbol-bind" && hop.from.kind === "binary") {
        const source = hop.from;
        const symbol = link.claim.symbol;
        if (!hop.evidenceIds.some((id) => {
            const binary = binaryEvidence(projectRoot, id);
            return Boolean(binary && binary.claim.file === source.file &&
              binary.claim.sha256 === source.sha256 &&
              "importedFunction" in binary.claim.terminal &&
              binary.claim.terminal.importedFunction === symbol &&
              binaryProofContainsAddress(binary, source.address));
          })) gaps.push(`第 ${index + 1} 跳 ELF 符号连接已有 L-id，但调用点缺少对应 B-id`);
      }
    }
  }
  const identityGap = runtimeIdentityGapForProof(projectRoot, snapshot, goal, proof);
  if (identityGap) gaps.push(identityGap);
  const via = goalRequiredVia(goal, snapshot);
  if (via.length > 0) {
    let previous = -1;
    for (const impact of via) {
      const next = proof.hops.findIndex((hop, index) => index > previous && hop.capability === impact);
      if (next < 0 || !(f.chainOf ?? []).some((id) => snapshot.findings.some((part) =>
        part.id === id && part.impact === impact && !part.pursuitClosed &&
        !(part.assumptions ?? []).length && !(part.blockers ?? []).length &&
        locatedEvidenceExists(snapshot, projectRoot, part.id)))) {
        gaps.push(`中间能力 ${impact} 未连接到动态路径`);
      } else previous = next;
    }
  }
  if (goal.publicReach && goalExposureMode(goal, snapshot) === "verified") {
    for (const axis of ["deployment", "baseline"] as const) {
      const coverage = snapshot.loop?.research?.coverage?.find((item) => item.axis === axis);
      if (coverage?.status !== "assessed" || checkedCoverage(snapshot, [coverage], projectRoot).length > 0 ||
          coverage.evidenceIds.some((id) => !locatedEvidenceExists(snapshot, projectRoot, id))) {
        gaps.push(`${axis} 缺少当前可定位的部署证据`);
      }
    }
  }
  return { gaps, mechanismGaps, effectWitnessed };
}

function sourceGoalSatisfiedBy(goal: SecGoal, f: SecFinding, requireReproduced: boolean,
  snapshot?: TreeSnapshot, projectRoot?: string): boolean {
  if (f.impact !== goal.impact) return false;
  if (f.pursuitClosed) return false;
  // A live goal run needs a source-to-result trace. A matching label and an isolated sink line are leads.
  const liveGoal = snapshot?.loop?.goals?.some((item) => item.id === goal.id) === true;
  if (liveGoal && (!projectRoot || goalPathGaps(f, snapshot!, projectRoot).length > 0 || f.path!.some((step) =>
    !sourceCoordinateExists(projectRoot, step.file!, step.line!)))) return false;
  const via = goalRequiredVia(goal, snapshot);
  if (via.length > 0) {
    if (!snapshot || !locatedChain(f) || (f.chainOf?.length ?? 0) < 2) return false;
    if (projectRoot && f.path!.some((step) => !sourceCoordinateExists(projectRoot, step.file!, step.line!))) return false;
    const parts = f.chainOf!.map((id) => snapshot.findings.find((item) => item.id === id));
    const eligible = (part?: SecFinding): part is SecFinding => Boolean(part && !part.pursuitClosed &&
      (part.assumptions ?? []).length === 0 && (part.blockers ?? []).length === 0);
    const positions = (part: SecFinding): number[] => {
      const anchors = [part.location, part.path?.at(-1)].filter((item) => item?.file && item.line);
      return f.path!.flatMap((step, index) => anchors.some((anchor) =>
        step.file === anchor!.file && step.line === anchor!.line) ? [index] : []);
    };
    let previous = -1;
    const used = new Set<string>();
    for (const impact of via) {
      const match = parts.flatMap((part) => eligible(part) &&
        (part.impact === impact || (impact === "rce" && reachesTheBar(part.impact))) && !used.has(part.id)
        ? positions(part).filter((index) => index > previous && index < f.path!.length - 1)
          .map((index) => ({ part, index })) : [])[0];
      if (!match || match.index === 0) return false;
      if (projectRoot) {
        const incoming = verifyPathEdge(projectRoot, f.path![match.index - 1]!, f.path![match.index]!);
        if (incoming.status !== "supported" || !incoming.received ||
            verifyTerminalImpact(projectRoot,
              { file: f.path![match.index]!.file!, line: f.path![match.index]!.line! }, impact,
              incoming.received).status !== "supported") return false;
        if (verifyIntermediateHandoff(projectRoot, f.path![match.index]!,
          f.path![match.index + 1]!, impact, incoming.received).status !== "supported") return false;
      }
      previous = match.index;
      used.add(match.part.id);
    }
    if (!parts.some((part) => eligible(part) && !used.has(part.id) &&
      positions(part).includes(f.path!.length - 1))) return false;
  }
  if (goal.preAuth !== undefined && f.preAuth !== goal.preAuth) return false;
  if (liveGoal && projectRoot && needsDirectAnonymousEntry(goal, f) &&
      verifyStaticAnonymousEntry(projectRoot, { file: f.path![0]!.file!, line: f.path![0]!.line! }).status !== "supported") return false;
  if (goal.publicReach) {
    if (f.publicReach !== true || !locatedChain(f) || !snapshot) return false;
    if (goalExposureMode(goal, snapshot) === "assumed" && projectRoot &&
        verifyStaticPublicEntry(projectRoot, { file: f.path![0]!.file!, line: f.path![0]!.line! }).status !== "supported") return false;
    if (goalExposureMode(goal, snapshot) === "verified") {
      const deployment = snapshot.loop?.research?.coverage?.find((item) => item.axis === "deployment");
      const baseline = snapshot.loop?.research?.coverage?.find((item) => item.axis === "baseline");
      if (deployment?.status !== "assessed" || checkedCoverage(snapshot, [deployment]).length > 0 ||
          baseline?.status !== "assessed" || checkedCoverage(snapshot, [baseline]).length > 0) return false;
      if (projectRoot && (deployment.evidenceIds.some((id) => !sourceEvidenceExists(snapshot, projectRoot, id)) ||
          baseline.evidenceIds.some((id) => !sourceEvidenceExists(snapshot, projectRoot, id)))) return false;
    }
    if (projectRoot && (f.path!.some((step) => !step.file || !step.line || !sourceCoordinateExists(projectRoot, step.file, step.line)) ||
        (f.location && !sourceCoordinateExists(projectRoot, f.location.file, f.location.line)))) return false;
  }
  if (goal.authPath === "direct" && f.preAuth !== true) return false;
  if (goal.authPath === "bypass" && !bypassChain(f, snapshot, projectRoot)) return false;
  if (goal.authPath === "either" && !((f.preAuth === true && f.authPath !== "bypass") || bypassChain(f, snapshot, projectRoot))) return false;
  if ((f.assumptions ?? []).length > 0) return false;
  if ((f.blockers ?? []).length > 0) return false;
  if (requireReproduced && !reproducedWithCurrentProvenance(f, projectRoot, snapshot)) return false;
  return true;
}

export interface GoalEvidenceEvaluation {
  met: boolean;
  route: "source" | "witnessed-runtime" | "unmet";
  runtimeGaps?: string[];
  mechanismGaps?: string[];
  effectWitnessed?: boolean;
  mechanismVerified?: boolean;
}

/** One decision point for the existing source adapter and the witnessed compiled-target adapter. */
export function evaluateGoalEvidence(goal: SecGoal, finding: SecFinding, requireReproduced: boolean,
  snapshot?: TreeSnapshot, projectRoot?: string): GoalEvidenceEvaluation {
  const assessment = snapshot && projectRoot ? witnessedGoalGaps(goal, finding, snapshot, projectRoot) : undefined;
  const mechanismRequired = goalNeedsMechanism(goal, snapshot);
  const runtimeGaps = assessment ? [...assessment.gaps,
    ...(mechanismRequired ? assessment.mechanismGaps : [])] : undefined;
  const detail = assessment ? { effectWitnessed: assessment.effectWitnessed,
    mechanismVerified: assessment.mechanismGaps.length === 0 && assessment.gaps.length === 0,
    mechanismGaps: assessment.mechanismGaps } : {};
  if (runtimeGaps?.length === 0) return { met: true, route: "witnessed-runtime", runtimeGaps: [], ...detail };
  if (sourceGoalSatisfiedBy(goal, finding, requireReproduced, snapshot, projectRoot)) {
    return { met: true, route: "source", ...(runtimeGaps ? { runtimeGaps } : {}), ...detail };
  }
  return { met: false, route: "unmet", ...(runtimeGaps ? { runtimeGaps } : {}), ...detail };
}

export function goalSatisfiedBy(goal: SecGoal, f: SecFinding, requireReproduced: boolean,
  snapshot?: TreeSnapshot, projectRoot?: string): boolean {
  return evaluateGoalEvidence(goal, f, requireReproduced, snapshot, projectRoot).met;
}

/** The findings that satisfy this goal, in record order. */
/**
 * HOW CLOSE THE RUN ACTUALLY GOT — the fact the old stop message threw away.
 *
 * Measured on a real run: 25 rounds, `0/1 目标达成`, stopped on the goal-distance plateau with
 * "轮次在推进、记录在增长，但离终点没有更近一步". What the run had actually established was a `high`,
 * `rce-arbitrary`, `preAuth: true` finding whose pursuit had been closed with a four-way refutation
 * ("docstore 只听回环，对外不可达 —— 架构性门槛，不是可绕过的校验"). That is a RESULT. The message read as
 * "nothing happened", which is false, and the operator cannot tell a dead end from a shrug.
 *
 * So the closest approach is computed and printed: a finding that matches the goal's `impact` and auth
 * position is one step from it no matter how many gates are still open, and a CLOSED pursuit on that
 * finding is the run's own verdict about the step.
 */
export interface GoalApproach {
  finding: SecFinding;
  /** impact AND auth position match the goal: only the gates are still open. */
  matchesTarget: boolean;
  /** How many gates are left on it. Zero with a match would mean the goal is met. */
  blockers: number;
  /** The pursuit was closed on it — the run's own verdict about the remaining step. */
  closed?: string;
  /**
   * EVERY way it still falls short, in the goal's own terms.
   *
   * Without this the printout was misleading: a finding in the WRONG auth position with zero blockers read as
   * "最接近 · 0 个门", which says "this should already be met" when in fact it cannot satisfy the goal at all.
   */
  gaps: string[];
}

// ==================================================================================================
// THE RESEARCH MEMORY
// ==================================================================================================

/**
 * One round's update to the research memory.
 *
 * Semantics, chosen so a round cannot silently grow the prompt without bound:
 *   direction / why / next   replaced when given (a decision is a statement about NOW)
 *   open / model             replaced when given (current state: write the whole list you hold)
 *   ruledOut                 appended and deduped (a growing log of dead ends, each with its reason)
 *   dropOpen                 removed from `open` (a question that got answered or stopped mattering)
 */
export interface ResearchPatch {
  direction?: string;
  why?: string;
  next?: string;
  /** One evidence-linked judgement and task proposal for the next round. */
  handoff?: Omit<GoalRoundHandoff, "round" | "evidenceFiles">;
  open?: string[];
  model?: string[];
  ruledOut?: { text: string; reason: string }[];
  dropOpen?: string[];
  /**
   * Required IN SPIRIT when `direction` changes: why the old line is finished.
   *
   * The operator's complaint was that a line ended by moving on rather than by being closed: "发现了一个口子，
   * 然后执行没发现就结束了". A direction change without a closure reason is that failure written down, so it is
   * warned about loudly (never refused — refusing would leave the run pointed at a dead line with no way out).
   */
  closedThread?: string;
  /** Upsert goal audit coverage by axis. Closed items must cite recorded evidence. */
  coverage?: GoalCoverageItem[];
  /** Upsert candidate chains by ID. Leaving an active line requires a disposition. */
  threads?: GoalThread[];
  activeThread?: string;
}

/** Keep the memory readable in a prompt: a research state is a summary, not an archive. */
const RESEARCH_LIMITS = { open: 12, model: 24, ruledOut: 40, line: 240 } as const;

function cleanLines(value: unknown, limit: number): string[] {
  const list = Array.isArray(value) ? value : [];
  const out: string[] = [];
  for (const item of list) {
    const line = asText(item).replace(/\s+/g, " ").trim();
    if (!line) continue;
    if (out.includes(line)) continue;
    out.push(clip(line, RESEARCH_LIMITS.line));
    if (out.length >= limit) break;
  }
  return out;
}

const COVERAGE_AXES: readonly GoalCoverageAxis[] = ["entry", "auth", "flow", "sink", "deployment", "baseline"];

function executionEvidence(projectRoot: string, id: string): { record: ExecutionRecord; artifacts: { file: string; sha256: string }[] } | undefined {
  if (!/^E-\d+$/.test(id)) return undefined;
  const record = uniqueExecution(projectRoot, id);
  if (!record || record.exitCode !== 0 || record.timedOut || record.outputTruncated ||
      !(record.source === "mcp-tool"
        ? record.toolName && record.toolCallId && record.toolProfileSha256 && record.toolImplementationSha256 &&
          readMcpEvidenceOutput(projectRoot, record)?.trim()
        : record.programSha256 && (record.output.trim() || record.artifacts.length > 0))) return undefined;
  const manifest = readTargetManifest(projectRoot);
  const artifacts = record.inputHashes.filter((input) => manifest?.artifacts.some((item) =>
    item.file === input.file && item.sha256 === input.sha256 && artifactHashMatches(projectRoot, input.file, input.sha256)));
  return artifacts.length > 0 ? { record, artifacts } : undefined;
}

function binaryResult(projectRoot: string, id: string): BinaryPathVerification | undefined {
  if (!/^B-\d+$/.test(id)) return undefined;
  const record = readBinaryVerifications(projectRoot).find((item) => item.id === id);
  return record && artifactHashMatches(projectRoot, record.claim.file, record.claim.sha256)
    ? record : undefined;
}

function binaryEvidence(projectRoot: string, id: string): BinaryPathVerification | undefined {
  const record = binaryResult(projectRoot, id);
  return record?.status === "supported" ? record : undefined;
}

export type EvidenceGrade = "passive" | "artifact-bound" | "independent-link" | "runtime-identity" | "runtime-effect" | "legacy";
/** A grade describes what a record establishes; it is not the finding's severity. */
export function evidenceGrade(snapshot: TreeSnapshot, projectRoot: string, id: string): EvidenceGrade {
  if (/^E-\d+$/.test(id)) return executionEvidence(projectRoot, id) ? "artifact-bound" : "passive";
  if (/^B-\d+$/.test(id)) return binaryEvidence(projectRoot, id) ? "independent-link" : "passive";
  if (/^L-\d+$/.test(id)) return linksForSnapshot(projectRoot, snapshot)
    .some((link) => link.id === id && linkVerificationCurrent(projectRoot, link)) ? "independent-link" : "passive";
  if (/^J-\d+$/.test(id)) {
    const matches = readJvmVerifications(projectRoot).filter((item) => item.id === id);
    return matches.length === 1 && jvmVerificationCurrent(projectRoot, matches[0]!)
      ? "independent-link" : "passive";
  }
  if (/^H-\d+$/.test(id)) {
    const matches = readCompiledHops(projectRoot).filter((item) => item.id === id);
    return matches.length === 1 && compiledHopCurrent(projectRoot, matches[0]!)
      ? "independent-link" : "passive";
  }
  if (/^R-\d+$/.test(id)) return runtimeIdentitiesForSnapshot(projectRoot, snapshot)
    .some((item) => item.id === id && runtimeIdentityBytesCurrent(projectRoot, item)) ? "runtime-identity" : "passive";
  if (/^GP-[a-f0-9]{16}$/.test(id)) {
    const proof = goalProofsForSnapshot(projectRoot, snapshot).find((item) => item.id === id);
    return proof?.version === 1 ? "legacy" : proof && witnessedGoalProofCurrent(projectRoot, proof)
      ? "runtime-effect" : "passive";
  }
  return "passive";
}

type SourceStamp = { file: string; fingerprint: string };
type ArtifactStamp = { file: string; sha256: string };

function isOriginalArtifactFile(projectRoot: string, file: string): boolean {
  return Boolean(readTargetManifest(projectRoot)?.artifacts.some((item) => item.file === file));
}

/** An observation may cite source lines, an original artifact through E-ids, or both. */
function observationProvenance(projectRoot: string, observation: SecObservation): {
  valid: boolean; sources: SourceStamp[]; artifacts: ArtifactStamp[];
} {
  const files = [...new Set(observation.location ? [observation.location.file] : observation.files ?? [])];
  const sourceStamps = observation.sourceFingerprints ?? [];
  const executionStamps = (observation.executionIds ?? []).flatMap((id) =>
    executionEvidence(projectRoot, id)?.artifacts ?? []);
  const sources: SourceStamp[] = [];
  const artifacts: ArtifactStamp[] = [];
  const valid = files.length > 0 && files.every((file) => {
    const recorded = sourceStamps.find((stamp) => stamp.file === file);
    if (!isOriginalArtifactFile(projectRoot, file) && recorded &&
        sourceFileFingerprint(projectRoot, file) === recorded.fingerprint &&
        sourceCoordinateExists(projectRoot, file, observation.location?.file === file ? observation.location.line : undefined)) {
      sources.push(recorded);
      return true;
    }
    if (observation.location) return false; // A file:line is a source coordinate, never a binary address.
    const artifact = executionStamps.find((stamp) => stamp.file === file &&
      artifactHashMatches(projectRoot, stamp.file, stamp.sha256));
    if (!artifact) return false;
    artifacts.push(artifact);
    return true;
  });
  return { valid, sources, artifacts };
}

function artifactEvidenceStamps(snapshot: TreeSnapshot, projectRoot: string, id: string): { file: string; sha256: string }[] {
  if (/^H-\d+$/.test(id)) {
    const matches = readCompiledHops(projectRoot).filter((item) => item.id === id);
    return matches.length === 1 && compiledHopBytesCurrent(projectRoot, matches[0]!)
      ? [{ file: matches[0]!.claim.file, sha256: matches[0]!.claim.sha256 }] : [];
  }
  if (/^J-\d+$/.test(id)) {
    const matches = readJvmVerifications(projectRoot).filter((item) => item.id === id);
    return matches.length === 1 && jvmVerificationBytesCurrent(projectRoot, matches[0]!)
      ? [{ file: matches[0]!.claim.file, sha256: matches[0]!.claim.sha256 }] : [];
  }
  if (/^R-\d+$/.test(id)) {
    const item = runtimeIdentitiesForSnapshot(projectRoot, snapshot).find((receipt) => receipt.id === id);
    return item && runtimeIdentityBytesCurrent(projectRoot, item)
      ? item.claim.artifacts.map((artifact) => ({ file: artifact.file, sha256: artifact.sha256 })) : [];
  }
  if (/^L-\d+$/.test(id)) {
    const link = linksForSnapshot(projectRoot, snapshot).find((item) => item.id === id);
    return link && linkVerificationCurrent(projectRoot, link)
      ? [link.claim.from, link.claim.to].filter((anchor) => anchor.kind === "binary")
        .map((anchor) => ({ file: anchor.file, sha256: anchor.sha256 })) : [];
  }
  if (/^GP-[a-f0-9]{16}$/.test(id)) {
    const proof = goalProofsForSnapshot(projectRoot, snapshot).find((item) => item.id === id);
    return proof && witnessedGoalProofCurrent(projectRoot, proof) ? proof.artifacts : [];
  }
  const binary = binaryResult(projectRoot, id);
  if (binary) return [{ file: binary.claim.file, sha256: binary.claim.sha256 }];
  const observation = snapshot.observations.find((item) => item.id === id);
  if (observation) {
    const provenance = observationProvenance(projectRoot, observation);
    return provenance.valid ? provenance.artifacts : [];
  }
  const finding = snapshot.findings.find((item) => item.id === id);
  if (finding?.artifactLocation && locatedEvidenceExists(snapshot, projectRoot, id)) {
    return [{ file: finding.artifactLocation.file, sha256: finding.artifactLocation.sha256 }];
  }
  const surface = snapshot.surfaces.find((item) => item.id === id);
  if (surface?.artifactLocation && artifactHashMatches(projectRoot,
      surface.artifactLocation.file, surface.artifactLocation.sha256)) {
    return [{ file: surface.artifactLocation.file, sha256: surface.artifactLocation.sha256 }];
  }
  return executionEvidence(projectRoot, id)?.artifacts ?? [];
}

function recordedEvidence(snapshot: TreeSnapshot, id: string, projectRoot?: string): boolean {
  if (/^GP-[a-f0-9]{16}$/.test(id)) return Boolean(projectRoot &&
    goalProofsForSnapshot(projectRoot, snapshot).some((proof) => proof.id === id && witnessedGoalProofCurrent(projectRoot, proof)));
  if (/^B-\d+$/.test(id)) return Boolean(projectRoot && binaryResult(projectRoot, id));
  if (/^H-\d+$/.test(id)) return Boolean(projectRoot && readCompiledHops(projectRoot)
    .some((proof) => proof.id === id && compiledHopBytesCurrent(projectRoot, proof)));
  if (/^J-\d+$/.test(id)) return Boolean(projectRoot && readJvmVerifications(projectRoot)
    .some((proof) => proof.id === id && jvmVerificationBytesCurrent(projectRoot, proof)));
  if (/^L-\d+$/.test(id)) return Boolean(projectRoot && linksForSnapshot(projectRoot, snapshot)
    .some((link) => link.id === id && linkVerificationCurrent(projectRoot, link)));
  if (/^R-\d+$/.test(id)) return Boolean(projectRoot && runtimeIdentitiesForSnapshot(projectRoot, snapshot)
    .some((item) => item.id === id && runtimeIdentityBytesCurrent(projectRoot, item)));
  if (/^E-\d+$/.test(id)) return Boolean(projectRoot && executionEvidence(projectRoot, id));
  if (snapshot.observations.some((o) => o.id === id && (o.location || (o.files?.length ?? 0) > 0))) return true;
  if (snapshot.findings.some((f) => f.id === id && (f.location || f.artifactLocation || f.evidence || (f.path?.length ?? 0) > 0))) return true;
  return snapshot.surfaces.some((s) => s.id === id && (s.status === "examined" || s.status === "cleared"));
}

function checkedCoverage(snapshot: TreeSnapshot, items: GoalCoverageItem[], projectRoot?: string): string[] {
  const errors: string[] = [];
  const seen = new Set<string>();
  for (const item of items) {
    if (!COVERAGE_AXES.includes(item.axis)) errors.push(`unknown coverage axis: ${item.axis}`);
    if (seen.has(item.axis)) errors.push(`coverage axis repeated: ${item.axis}`);
    seen.add(item.axis);
    if (!["open", "assessed", "excluded", "blocked"].includes(item.status)) errors.push(`invalid coverage status: ${item.axis}`);
    if (item.status !== "open" && !item.note?.trim()) errors.push(`${item.axis} needs a disposition note`);
    if ((item.status === "assessed" || item.status === "excluded") &&
        (!item.evidenceIds?.length || item.evidenceIds.some((id) =>
          (/^GP-/.test(id) && item.axis !== "entry" && item.axis !== "sink") ||
          (/^B-/.test(id) && (item.axis !== "flow" && item.axis !== "sink" ||
            !projectRoot || !binaryEvidence(projectRoot, id))) ||
          (/^[HJ]-/.test(id) && item.axis !== "flow" && item.axis !== "sink") ||
          (/^L-/.test(id) && item.axis !== "flow") ||
          (/^R-/.test(id) && item.axis !== "deployment" && item.axis !== "baseline") ||
          ((item.axis === "deployment" || item.axis === "baseline") && /^E-/.test(id)) ||
          !recordedEvidence(snapshot, id, projectRoot)))) {
      errors.push(`${item.axis} needs matching located evidence (B/H/J only support flow/sink, not entry, auth or deployment)`);
    }
  }
  return errors;
}

function checkedThreads(snapshot: TreeSnapshot, previous: GoalThread[], threads: GoalThread[], activeThread?: string, projectRoot?: string): string[] {
  const errors: string[] = [];
  const ids = new Set<string>();
  for (const thread of threads) {
    if (!/^T-\d+$/.test(thread.id) || ids.has(thread.id)) errors.push(`thread id must be unique T-number: ${thread.id}`);
    ids.add(thread.id);
    if (!thread.hypothesis?.trim()) errors.push(`${thread.id} needs a hypothesis`);
    if (!["open", "parked", "closed"].includes(thread.status)) errors.push(`${thread.id} has an invalid status`);
    if (thread.status !== "open" && !thread.closure?.trim()) errors.push(`${thread.id} needs a closure or parking reason`);
    if (thread.evidenceIds?.some((id) => !recordedEvidence(snapshot, id, projectRoot))) errors.push(`${thread.id} cites unknown evidence`);
    if (thread.status === "open" && !thread.next?.trim()) errors.push(`${thread.id} needs a concrete next step`);
    for (const hop of thread.hops ?? []) {
      if (!hop.from?.trim() || !hop.to?.trim() || hop.from === hop.to) errors.push(`${thread.id} has an invalid hop endpoint`);
      if (!["supported", "missing", "refuted"].includes(hop.status)) errors.push(`${thread.id} has an invalid hop status`);
      if (!hop.note?.trim()) errors.push(`${thread.id} hop ${hop.from} → ${hop.to} needs a note`);
      if (hop.evidenceIds?.some((id) => !recordedEvidence(snapshot, id, projectRoot)) ||
          (hop.status !== "missing" && !hop.evidenceIds?.length)) {
        errors.push(`${thread.id} hop ${hop.from} → ${hop.to} needs located evidence`);
      }
      if (projectRoot && hop.status !== "missing" && hop.evidenceIds?.some((id) => /^B-\d+$/.test(id) &&
          binaryResult(projectRoot, id)?.status !== hop.status)) {
        errors.push(`${thread.id} hop ${hop.from} → ${hop.to} cites a B-id with the wrong verdict`);
      }
      if (projectRoot && hop.status !== "missing" && hop.evidenceIds?.some((id) => /^H-\d+$/.test(id) &&
          readCompiledHops(projectRoot).find((item) => item.id === id)?.status !== hop.status)) {
        errors.push(`${thread.id} hop ${hop.from} → ${hop.to} cites an H-id with the wrong verdict`);
      }
      if (projectRoot && hop.status !== "missing" && hop.evidenceIds?.some((id) => /^J-\d+$/.test(id) &&
          readJvmVerifications(projectRoot).find((item) => item.id === id)?.status !== hop.status)) {
        errors.push(`${thread.id} hop ${hop.from} → ${hop.to} cites a J-id with the wrong verdict`);
      }
    }
    if (thread.status === "closed" && thread.hops?.some((hop) => hop.status === "missing")) {
      errors.push(`${thread.id} still has a missing hop; park it or resolve the hop before closing`);
    }
  }
  for (const old of previous) {
    if (old.status === "open" && !threads.some((thread) => thread.id === old.id)) errors.push(`${old.id} is open; close or park it before removing it`);
  }
  if (activeThread && !threads.some((thread) => thread.id === activeThread && thread.status === "open")) {
    errors.push(`activeThread ${activeThread} must name an open thread`);
  }
  return errors;
}

/** Only changes to evidence-linked claims advance audit progress; prose and task wording are memory. */
function researchEvidenceSignature(coverage: GoalCoverageItem[], threads: GoalThread[]): string {
  const ids = (values: string[]): string[] => [...new Set(values)].sort();
  const axes = coverage.filter((item) => item.evidenceIds.length > 0)
    .map((item) => [item.axis, item.status, ids(item.evidenceIds)])
    .sort((a, b) => String(a[0]).localeCompare(String(b[0])));
  const chains = threads.filter((thread) => thread.evidenceIds.length > 0 ||
    (thread.hops ?? []).some((hop) => hop.evidenceIds.length > 0))
    .map((thread) => [thread.id, thread.status, ids(thread.evidenceIds),
      (thread.hops ?? []).map((hop) => [hop.from, hop.to, hop.status, ids(hop.evidenceIds)])
        .sort((a, b) => String(a[0]).localeCompare(String(b[0])) || String(a[1]).localeCompare(String(b[1])))])
    .sort((a, b) => String(a[0]).localeCompare(String(b[0])));
  return JSON.stringify([axes, chains]);
}

/**
 * Merge a patch into the run's research memory and write it to the log.
 *
 * This is the ONE write path for research state, so "每轮结束时更新研究状态" has a single implementation and a
 * single event type — a later round cannot be looking at a stale copy while a newer one exists elsewhere.
 *
 * Warnings, not refusals: a decision without a reason is weaker but still a decision, and refusing it would
 * leave the run with NO direction when the model is mid-thought. The warning says what is missing; the record
 * keeps what was said.
 */
export function recordResearch(
  projectRoot: string,
  patch: ResearchPatch,
  at = nowIso(),
): Result<SecResearch> {
  const snapshot = loadSec(projectRoot).snapshot;
  const loop = snapshot.loop;
  if (!loop) {
    return { ok: false, errors: ["no run in this project — start one before recording research state"] };
  }
  const prev: SecResearch = loop.research ?? { at, round: loop.round, open: [], model: [], ruledOut: [] };
  const warnings: string[] = [];

  let handoff = prev.handoff;
  if (patch.handoff !== undefined) {
    const currentRecord = [...snapshot.roundRecords].reverse().find((record) => record.round === loop.round);
    if (loop.awaitingRound !== loop.round || !currentRecord || currentRecord.kind === "goal") {
      return { ok: false, errors: ["handoff requires an active work round; goal declaration and paused runs have no round result to hand over"] };
    }
    const input = patch.handoff;
    const status = asText(input.status).trim();
    const summary = asText(input.summary).replace(/\s+/g, " ").trim();
    let nextTask = asText(input.nextTask).replace(/\s+/g, " ").trim();
    const declaredNext = patch.next !== undefined ? asText(patch.next).replace(/\s+/g, " ").trim() : "";
    if (declaredNext && declaredNext !== nextTask) {
      nextTask = declaredNext;
      warnings.push("handoff.nextTask was aligned to research.next; one next-round action is stored.");
    }
    const evidenceIds = Array.isArray(input.evidenceIds)
      ? [...new Set(input.evidenceIds.map((id) => asText(id).trim()).filter(Boolean))] : [];
    const missing = cleanLines(input.missing, 8);
    const errors: string[] = [];
    if (!["advanced", "refuted", "unresolved", "blocked"].includes(status)) errors.push("handoff.status must be advanced|refuted|unresolved|blocked");
    if (summary.length < 8) errors.push("handoff.summary needs a concrete round result (at least 8 characters)");
    if (nextTask.length < 6) errors.push("handoff.nextTask needs a concrete next action (at least 6 characters)");
    if (evidenceIds.length > 8) errors.push("handoff.evidenceIds accepts at most 8 located records");
    if ((status === "advanced" || status === "refuted") && evidenceIds.length === 0) {
      errors.push("an advanced or refuted handoff needs located evidence IDs");
    }
    if ((status === "unresolved" || status === "blocked") && missing.length === 0) {
      errors.push("an unresolved or blocked handoff must name the missing fact or condition");
    }
    if ((status === "advanced" || status === "refuted") && evidenceIds.length > 0 &&
        !evidenceIds.some((id) => (binaryResult(projectRoot, id)?.round ??
          readCompiledHops(projectRoot).find((item) => item.id === id)?.round ??
          readJvmVerifications(projectRoot).find((item) => item.id === id)?.round ??
          executionEvidence(projectRoot, id)?.record.round ??
          snapshot.observations.find((item) => item.id === id)?.round ??
          snapshot.findings.find((item) => item.id === id)?.round ??
          snapshot.surfaces.find((item) => item.id === id)?.round) === loop.round)) {
      errors.push("an advanced or refuted handoff needs at least one evidence record from this round");
    }
    const invalidEvidence = evidenceIds.filter((id) =>
      !recordedEvidence(snapshot, id, projectRoot) || !locatedEvidenceExists(snapshot, projectRoot, id));
    if (invalidEvidence.length > 0) errors.push(
      `handoff.evidenceIds needs locatable evidence; cannot locate ${invalidEvidence.join(", ")}: cite current source coordinates or original-bound E/B/H/J evidence`,
    );
    if ((status === "advanced" || status === "refuted") && evidenceIds.some((id) => /^B-\d+$/.test(id) &&
        binaryResult(projectRoot, id)?.status !== (status === "advanced" ? "supported" : "refuted"))) {
      errors.push(`handoff ${status} cannot cite a B-id whose result is not ${status === "advanced" ? "supported" : "refuted"}`);
    }
    if ((status === "advanced" || status === "refuted") && evidenceIds.some((id) => /^H-\d+$/.test(id) &&
        readCompiledHops(projectRoot).find((item) => item.id === id)?.status !==
        (status === "advanced" ? "supported" : "refuted"))) {
      errors.push(`handoff ${status} cannot cite an H-id whose result is not ${status === "advanced" ? "supported" : "refuted"}`);
    }
    if ((status === "advanced" || status === "refuted") && evidenceIds.some((id) => /^J-\d+$/.test(id) &&
        readJvmVerifications(projectRoot).find((item) => item.id === id)?.status !==
        (status === "advanced" ? "supported" : "refuted"))) {
      errors.push(`handoff ${status} cannot cite a J-id whose result is not ${status === "advanced" ? "supported" : "refuted"}`);
    }
    const files = [...new Set(evidenceIds.flatMap((id) => handoffSourceFiles(snapshot, projectRoot, id)))];
    const evidenceFiles = files.map((file) => ({ file, fingerprint: sourceFileFingerprint(projectRoot, file) }));
    const evidenceArtifacts = evidenceIds.flatMap((id) => artifactEvidenceStamps(snapshot, projectRoot, id));
    if (evidenceFiles.some((item) => !item.fingerprint)) errors.push("handoff source files need current whole-file fingerprints");
    if (errors.length > 0) return { ok: false, errors };
    handoff = { status: status as GoalRoundHandoff["status"], summary: clip(summary, RESEARCH_LIMITS.line),
      evidenceIds, evidenceFiles: evidenceFiles.map((item) => ({ file: item.file, fingerprint: item.fingerprint! })),
      ...(evidenceArtifacts.length > 0 ? { evidenceArtifacts } : {}),
      missing, nextTask: clip(nextTask, RESEARCH_LIMITS.line), round: loop.round };
  }

  const direction = patch.direction !== undefined ? asText(patch.direction).replace(/\s+/g, " ").trim() : prev.direction;
  const why = patch.why !== undefined ? asText(patch.why).replace(/\s+/g, " ").trim() : prev.why;
  const next = patch.next !== undefined && asText(patch.next).trim() ? asText(patch.next).replace(/\s+/g, " ").trim()
    : patch.handoff !== undefined ? handoff?.nextTask : prev.next;
  if (next && !why) {
    warnings.push(
      "你定了下一步但没有说为什么 —— 下一轮只看到「做什么」，看不到「凭什么」，于是它无法反对这个判断。`why` 是决策依据，不是旁白。",
    );
  }

  // REPLACE semantics for the two "current state" lists: what you hold now is what the next round reads.
  const open = patch.open !== undefined ? cleanLines(patch.open, RESEARCH_LIMITS.open) : [...prev.open];
  const model = patch.model !== undefined ? cleanLines(patch.model, RESEARCH_LIMITS.model) : [...prev.model];
  const coverage = [...(prev.coverage ?? [])];
  const coverageRefreshErrors: string[] = [];
  for (const item of patch.coverage ?? []) {
    const index = coverage.findIndex((previous) => previous.axis === item.axis);
    const old = index >= 0 ? coverage[index] : undefined;
    const oldNeedsRefresh = Boolean(old && (old.status === "assessed" || old.status === "excluded") &&
      (((old.sourceFingerprints?.length ?? 0) === 0 && (old.artifactFingerprints?.length ?? 0) === 0) ||
        old.sourceFingerprints?.some((stamp) => sourceFileFingerprint(projectRoot, stamp.file) !== stamp.fingerprint) ||
        old.artifactFingerprints?.some((stamp) => !artifactHashMatches(projectRoot, stamp.file, stamp.sha256))));
    if (oldNeedsRefresh &&
        (item.status === "assessed" || item.status === "excluded") &&
        !item.evidenceIds.some((id) => (binaryResult(projectRoot, id)?.round ??
          executionEvidence(projectRoot, id)?.record.round ??
          snapshot.observations.find((observation) => observation.id === id)?.round ??
          snapshot.findings.find((finding) => finding.id === id)?.round ??
          snapshot.surfaces.find((surface) => surface.id === id)?.round) === loop.round)) {
      coverageRefreshErrors.push(`${item.axis} source changed; record fresh located evidence before reassessing it`);
    }
    if ((item.status === "assessed" || item.status === "excluded") &&
        item.evidenceIds.some((id) => {
          const observation = snapshot.observations.find((entry) => entry.id === id);
          return observation?.sourceFingerprints?.some((stamp) =>
            sourceFileFingerprint(projectRoot, stamp.file) !== stamp.fingerprint);
        })) {
      coverageRefreshErrors.push(`${item.axis} cites an observation from changed source; record it again after review`);
    }
    const files = [...new Set(item.evidenceIds.flatMap((id) => evidenceSourceFiles(snapshot, id)))];
    const sourceFingerprints = files.flatMap((file) => {
      const fingerprint = sourceFileFingerprint(projectRoot, file);
      return fingerprint ? [{ file, fingerprint }] : [];
    });
    const artifactFingerprints = item.evidenceIds.flatMap((id) => artifactEvidenceStamps(snapshot, projectRoot, id));
    const stamped = { ...item, ...(sourceFingerprints.length > 0 ? { sourceFingerprints } : {}),
      ...(artifactFingerprints.length > 0 ? { artifactFingerprints } : {}) };
    if (index >= 0) coverage[index] = stamped;
    else coverage.push(stamped);
  }
  const threads = [...(prev.threads ?? [])];
  for (const item of patch.threads ?? []) {
    const index = threads.findIndex((previous) => previous.id === item.id);
    if (index >= 0) threads[index] = item;
    else threads.push(item);
  }
  const requestedActive = patch.activeThread !== undefined ? patch.activeThread.trim() : prev.activeThread;
  const activeThread = requestedActive && threads.some((thread) => thread.id === requestedActive && thread.status === "open")
    ? requestedActive : undefined;
  const structuredErrors = [
    ...coverageRefreshErrors,
    ...checkedCoverage(snapshot, coverage, projectRoot),
    ...checkedThreads(snapshot, prev.threads ?? [], threads, requestedActive, projectRoot),
  ];
  if (prev.activeThread && prev.activeThread !== requestedActive &&
      threads.some((thread) => thread.id === prev.activeThread && thread.status === "open")) {
    structuredErrors.push(`close or park ${prev.activeThread} before switching activeThread`);
  }
  const implicitThread = !prev.activeThread ? nextGoalThread(snapshot) : null;
  if (prev.direction && direction && prev.direction !== direction && implicitThread &&
      threads.some((thread) => thread.id === implicitThread.id && thread.status === "open")) {
    structuredErrors.push(`park or close ${implicitThread.id} before changing research direction`);
  }
  if (structuredErrors.length > 0) return { ok: false, errors: structuredErrors };

  // APPEND semantics for dead ends — deduped by text so repeating one is a no-op, not a duplicate.
  const ruledOut = [...prev.ruledOut];
  for (const item of Array.isArray(patch.ruledOut) ? patch.ruledOut : []) {
    const text = asText(item?.text).replace(/\s+/g, " ").trim();
    const reason = asText(item?.reason).replace(/\s+/g, " ").trim();
    if (!text) continue;
    if (!reason) {
      warnings.push(`「${clip(text, 60)}」被排除了但没说为什么 —— 一条没有理由的排除，下一轮会重新走一遍。`);
    }
    if (ruledOut.some((r) => r.text === text)) continue;
    ruledOut.push({ text: clip(text, RESEARCH_LIMITS.line), reason: clip(reason, RESEARCH_LIMITS.line), at });
  }
  // Trim from the FRONT: the oldest dead ends are the least likely to be re-walked.
  while (ruledOut.length > RESEARCH_LIMITS.ruledOut) ruledOut.shift();

  const dropped = cleanLines(patch.dropOpen, 20);
  const openAfter = dropped.length > 0 ? open.filter((q) => !dropped.some((d) => q.includes(d) || d.includes(q))) : open;

  // A NO-OP UPDATE IS NOT PROGRESS — AND IT IS NOT WRITTEN.
  //
  // `judgeRound` counts "the research memory was updated this round" as production, which is right: revising a
  // direction is real work. But a model that re-sends the same direction and the same next step every round
  // would then be productive forever while learning nothing — and the thread it is "digging" would never be
  // declared dry. So an update that changes nothing is answered honestly and skipped.
  const sameAsBefore =
    (direction ?? "") === (prev.direction ?? "") &&
    (why ?? "") === (prev.why ?? "") &&
    (next ?? "") === (prev.next ?? "") &&
    JSON.stringify(openAfter) === JSON.stringify(prev.open) &&
    JSON.stringify(model) === JSON.stringify(prev.model) &&
    JSON.stringify(coverage) === JSON.stringify(prev.coverage ?? []) &&
    JSON.stringify(threads) === JSON.stringify(prev.threads ?? []) &&
    (activeThread ?? "") === (prev.activeThread ?? "") &&
    JSON.stringify(handoff) === JSON.stringify(prev.handoff) &&
    // BY CONTENT, not by length: adding one dead end while the trim drops the oldest keeps the length the
    // same, and a length check would call that "nothing changed" and skip a real edit.
    JSON.stringify(ruledOut) === JSON.stringify(prev.ruledOut);
  if (sameAsBefore) {
    return {
      ok: true,
      value: prev,
      warnings: [
        "研究状态一个字都没变，所以没有写入 —— 这一轮在记录上算「没有进展」。",
        "这不是惩罚。如果你的判断确实没变，那说明这一轮读的东西没有说服你任何方向；把它写成一条 `sec_observe`（读到的事实）或 `ruledOut`（试过不通，为什么），或者让 `next` 具体到下一轮真的要做的那一件事。",
      ],
    };
  }

  const evidenceMoved = researchEvidenceSignature(coverage, threads) !==
    researchEvidenceSignature(prev.coverage ?? [], prev.threads ?? []);

  if (prev.direction && direction && prev.direction !== direction) {
    const closed = asText(patch.closedThread).replace(/\s+/g, " ").trim();
    // 12, not 20: a complete Chinese closure reason is often a dozen characters ("线二的最后一跳是架构边界").
    // Length thresholds have punished Chinese prompts four times in this codebase; the floor only has to exclude
    // junk like "ok" or "done".
    if (closed.length < 12) {
      // THE THREAD THAT "ENDED" BY MOVING ON. This is the operator's complaint, exactly: 发现了一个口子,
      // 执行没发现就结束. A direction change without a closure reason means the old line was abandoned at its
      // hardest point, and the next round starts over somewhere easier — so the opening is never dug out.
      warnings.push(
        `换方向了但没有说清上一条为什么走到底。\n  之前：${clip(prev.direction, 100)}\n  现在：${clip(direction, 100)}\n` +
          `**「执行了但没发现」不是走到底。** 走到底只有三种：假设成立（补物证）、被彻底证伪（说清最后一跳为什么不通）、` +
          `或者在某个门上需要别人给东西（sec_goal block= / sec_finding blockers）。\n` +
          `下次换方向时传 \`closedThread=\"为什么上一条结束了\"\` —— 报告会留下这次转向的依据。`,
      );
    } else {
      warnings.push(
        `研究方向已改变（上一条已交待）：\n  之前：${clip(prev.direction, 100)}\n  现在：${clip(direction, 100)}\n` +
          `  结束理由：${clip(closed, 160)}`,
      );
    }
  }

  const research: SecResearch = {
    at,
    ...(evidenceMoved ? { evidenceRound: loop.round }
      : prev.evidenceRound !== undefined ? { evidenceRound: prev.evidenceRound } : {}),
    round: loop.round,
    ...(direction ? { direction: clip(direction, RESEARCH_LIMITS.line) } : {}),
    ...(why ? { why: clip(why, RESEARCH_LIMITS.line) } : {}),
    ...(next ? { next: clip(next, RESEARCH_LIMITS.line) } : {}),
    ...(handoff ? { handoff } : {}),
    // THREAD DEPTH — counted in ROUNDS, not in updates.
    //
    // The first version incremented on every write, so a model that refined its memory twice inside ONE round
    // got "你还在这条线上（第 3 轮）" on the line's second round. The label exists to tell the model how deep it
    // is; a label that counts API calls instead of rounds makes "depth" meaningless exactly when the model is
    // working hardest.
    threadRound:
      !direction
        ? prev.threadRound
        : prev.direction !== direction
          ? 1
          : prev.round === loop.round
            ? (prev.threadRound ?? 1) // same round, another refinement: still that round
            : (prev.threadRound ?? 1) + 1,
    open: openAfter,
    model,
    ruledOut,
    ...(coverage.length > 0 ? { coverage } : {}),
    ...(threads.length > 0 ? { threads } : {}),
    ...(activeThread ? { activeThread } : {}),
  };

  if (!appendSecEvent(projectRoot, { type: "research_updated", at, research })) {
    return { ok: false, errors: ["the research state could not be written to the log"] };
  }
  return { ok: true, value: research, warnings };
}

/**
 * HOW FIRMLY A FINDING IS ESTABLISHED — derived, never stored, so a record cannot claim a state its own
 * evidence contradicts.
 *
 * rejected  — a closed pursuit: the run PROVED this cannot be reached. A result, and re-walking it is waste.
 * blocked   — an open gate remains, so the run cannot settle it alone.
 * confirmed — no gate, no unproven assumption, an artifact behind it (and a reproduction when the goal demands
 *             one).
 * suspected — everything else: a lead with evidence that is not yet nailed down.
 */
export function findingEvidenceState(f: SecFinding, requireReproduced = false): EvidenceState {
  // DEFENSIVE AT THE BOUNDARY, like every other coercion in this codebase: an exported predicate that THROWS
  // on a missing argument escapes as "Extension error" in a tool call, and the honest answer for a finding
  // nobody can hand it is the weakest state, not a crash.
  if (!f || typeof f !== "object") return "suspected";
  if (f.pursuitClosed) return "rejected";
  const gates = (f.blockers ?? []).length;
  if (gates > 0) return "blocked";
  if ((f.assumptions ?? []).length > 0) return "suspected";
  if (f.artifactLocation && !f.location && f.verification?.verdict !== "reproduced") return "suspected";
  if (requireReproduced && f.verification?.verdict !== "reproduced") return "suspected";
  // An artifact is the floor for "confirmed": without a location or an excerpt there is nothing to check.
  const hasArtifact = Boolean(f.location) || Boolean(f.artifactLocation) || Boolean(f.evidence);
  return hasArtifact ? "confirmed" : "suspected";
}

export interface EvidenceCounts {
  confirmed: number;
  suspected: number;
  rejected: number;
  blocked: number;
  total: number;
}

export function evidenceCounts(snapshot: TreeSnapshot, requireReproduced = false): EvidenceCounts {
  const counts: EvidenceCounts = { confirmed: 0, suspected: 0, rejected: 0, blocked: 0, total: 0 };
  for (const f of snapshot.findings) {
    counts[findingEvidenceState(f, requireReproduced)] += 1;
    counts.total += 1;
  }
  return counts;
}

/** Which findings are in one state. Used by the brief, which names them rather than only counting them. */
export function findingsInState(
  snapshot: TreeSnapshot,
  state: EvidenceState,
  requireReproduced = false,
): SecFinding[] {
  return snapshot.findings.filter((f) => findingEvidenceState(f, requireReproduced) === state);
}

/**
 * The finding nearest to this goal, or null when nothing shares its impact class.
 *
 * Ordering: a match on impact AND auth position first (that is what the goal asks for), then fewer gates,
 * then worse severity, then newer. A closed pursuit does NOT disqualify a finding here — it is exactly what
 * the reader needs to see, and hiding it would turn "this door is bricked up" into "nobody found a door".
 */
export function approachForGoalFinding(snapshot: TreeSnapshot, goal: SecGoal,
  f: SecFinding, projectRoot?: string): GoalApproach {
    const evaluation = evaluateGoalEvidence(goal, f, goal.requireReproduced === true, snapshot, projectRoot);
    const authOk = goal.preAuth === undefined || f.preAuth === goal.preAuth;
    const blockers = (f.blockers ?? []).length;
    const gaps: string[] = [];
    if (!authOk) {
      gaps.push(
        goal.preAuth === true
          ? "认证位置不符：目标要无认证可达，它是认证后"
          : goal.preAuth === false
            ? "认证位置不符：目标要认证后，它是无认证可达"
            : "认证位置未评估",
      );
    }
    if (goal.publicReach && (f.publicReach !== true || !locatedChain(f))) gaps.push("公网入口或逐跳位置未证实");
    if (goal.publicReach && goalExposureMode(goal, snapshot) === "assumed" && projectRoot && locatedChain(f)) {
      const entry = verifyStaticPublicEntry(projectRoot, { file: f.path![0]!.file!, line: f.path![0]!.line! });
      if (entry.status !== "supported") gaps.push(`静态公网入口未证实：${entry.reason}`);
    }
    if (projectRoot && locatedChain(f) && needsDirectAnonymousEntry(goal, f)) {
      const anonymous = verifyStaticAnonymousEntry(projectRoot, { file: f.path![0]!.file!, line: f.path![0]!.line! });
      if (anonymous.status !== "supported") gaps.push(`认证前入口未证实：${anonymous.reason}`);
    }
    if (snapshot.loop?.goals?.some((item) => item.id === goal.id)) {
      if (!projectRoot) gaps.push("未提供项目根目录，源码链无法独立核验");
      gaps.push(...goalPathGaps(f, snapshot, projectRoot));
    }
    if (goal.publicReach && goalExposureMode(goal, snapshot) === "verified" && !snapshot.loop?.research?.coverage?.some((item) =>
      item.axis === "deployment" && item.status === "assessed" && checkedCoverage(snapshot, [item]).length === 0)) {
      gaps.push("部署可达性缺少可定位证据");
    }
    if (goal.publicReach && goalExposureMode(goal, snapshot) === "verified" && !snapshot.loop?.research?.coverage?.some((item) =>
      item.axis === "baseline" && item.status === "assessed" && checkedCoverage(snapshot, [item]).length === 0)) {
      gaps.push("版本基线缺少可定位证据");
    }
    if (goal.authPath === "bypass" && !bypassChain(f, snapshot, projectRoot)) gaps.push("未连接认证绕过到终点");
    if (goal.authPath === "either" && !(f.preAuth === true && f.authPath !== "bypass") && !bypassChain(f, snapshot, projectRoot)) gaps.push("认证前或绕过路径未成立");
    const via = goalRequiredVia(goal, snapshot);
    if (via.length > 0 && !goalSatisfiedBy({ ...goal, publicReach: false, authPath: undefined,
      preAuth: undefined, requireReproduced: false }, f, false, snapshot, projectRoot)) {
      gaps.push(`中间能力 ${via.join("、")} 到终点的完整连接未证实`);
    }
    if (blockers > 0) gaps.push(`${blockers} 个门未开`);
    if ((f.assumptions ?? []).length > 0) gaps.push(`${(f.assumptions ?? []).length} 条 [假设] 未证实`);
    if (goal.requireReproduced === true && !reproducedWithCurrentProvenance(f, projectRoot, snapshot)) {
      gaps.push("复现证据缺少当前可核验的来源或断言（目标要求 PoC）");
    }
    const runtimeGaps = evaluation.runtimeGaps;
    const visibleGaps = evaluation.met ? [] : runtimeGaps &&
      (gaps.length === 0 || runtimeGaps.length < gaps.length) ? runtimeGaps
      : gaps.length > 0 ? gaps : ["目标尚缺可核验的证据条件"];
    return {
      finding: f,
      matchesTarget: authOk,
      blockers,
      gaps: visibleGaps,
      ...(f.pursuitClosed ? { closed: f.pursuitClosed } : {}),
    };
}

export function closestToGoal(snapshot: TreeSnapshot, goal: SecGoal, projectRoot?: string): GoalApproach | null {
  const sameImpact = snapshot.findings.filter((f) => f.impact === goal.impact);
  if (sameImpact.length === 0) return null;
  const scored = sameImpact.map((f) => approachForGoalFinding(snapshot, goal, f, projectRoot));
  scored.sort(
    (a, b) =>
      Number(b.matchesTarget) - Number(a.matchesTarget) ||
      a.blockers - b.blockers ||
      a.gaps.length - b.gaps.length ||
      (a.finding.severity ? severityRank(a.finding.severity) : 9) - (b.finding.severity ? severityRank(b.finding.severity) : 9) ||
      b.finding.round - a.finding.round ||
      a.finding.id.localeCompare(b.finding.id),
  );
  return scored[0] ?? null;
}

/** Immediate source-check feedback for a newly recorded or corrected goal finding. */
export function findingGoalFeedback(projectRoot: string, findingId: string): string[] {
  const snapshot = loadSec(projectRoot).snapshot;
  const goals = snapshot.loop?.goals;
  if (!goals?.length) return [];
  const finding = snapshot.findings.find((item) => item.id === findingId);
  if (!finding) return [];
  return goals.flatMap((goal) => {
    if (finding.impact !== goal.impact) return [];
    const state = goalStates(snapshot, [goal], projectRoot)[0];
    if (state?.matched.includes(findingId)) return [`${goal.id}: ${findingId} 已通过目标的证据与路径核验。`];
    const own = approachForGoalFinding(snapshot, goal, finding, projectRoot);
    const first = finding.path?.[0];
    const firstLine = first?.file && first.line && sourceCoordinateExists(projectRoot, first.file, first.line)
      ? splitLines(fs.readFileSync(path.resolve(projectRoot, first.file), "utf8"))[first.line - 1]
      : undefined;
    return [`${goal.id}: ${findingId} 尚未达成目标；${own.gaps.slice(0, 4).join("；") || "仍有待核实条件"}。`,
      ...(firstLine ? [`路径起点 ${first!.file}:${first!.line} 的实际源码：${clip(firstLine.trim(), 160)}`] : []),
      ...(readTargetManifest(projectRoot)?.artifacts.length ? [
        "若目标是编译产物且可运行，先为发现记录原始 artifactLocation；跨产物边可用 sec_link_verify 取 L-id，再用 sec_dynamic_verify 连接当前原件、认证边界、结构化路径和目标侧随机效果见证。PoC 自己打印成功不能满足目标。",
      ] : []),
      "请按未证实原因修正 path 或证据。请求字段的赋值语句可以作为攻击者输入起点；路由注册另作入口证据。"];
  });
}

/**
 * The one-paragraph version of "what did this run do", for the moment it STOPS.
 *
 * The report is the deliverable, but the operator is looking at a notification, and a bare reason line
 * ("目标距离停滞") reads as "nothing happened" even when the run established three findings and refuted four
 * routes. Compact on purpose: rounds, what it produced, what it ruled out, and how far it got.
 */
export function renderStopSummary(snapshot: TreeSnapshot, projectRoot?: string): string[] {
  const findings = snapshot.findings;
  const progress = surfaceProgress(snapshot);
  const rounds = secRunRounds(snapshot).length;
  const sevCounts = ["critical", "high", "medium", "low"]
    .map((sv) => `${sv} ${findings.filter((f) => f.severity === sv).length}`)
    .filter((x) => !x.endsWith(" 0"))
    .join(" / ");
  const out: string[] = [];
  out.push(
    `${rounds} 轮 · 发现 ${findings.length} 条${sevCounts ? `（${sevCounts}）` : ""} · 判定有守卫 ${progress.cleared} 处 · 观察 ${snapshot.observations.length} 条`,
  );
  const goals = Array.isArray(snapshot.loop?.goals) ? snapshot.loop!.goals! : [];
  for (const st of goalStates(snapshot, goals, projectRoot)) {
    const g = st.goal;
    // A SETTLED-BY-DECISION GOAL IS NOT "NOT REACHED".
    //
    // Both branches used to fall through to the same "未达成 · 没有任何发现属于..." line, which hid the
    // decision AND its reason: an abandoned goal had been given up deliberately with an argument, and a
    // blocked one is waiting on the operator. Reporting either as an ordinary miss is the same failure the
    // report's goal section already avoids.
    if (g.state === "abandoned") {
      out.push(`目标 ${g.id} ⊘ 已放弃：${clip(g.abandonedReason ?? "(未记录理由)", 140)}`);
      continue;
    }
    if (g.state === "inconclusive") {
      out.push(`目标 ${g.id} ? 未证实：${clip(g.inconclusiveReason ?? "(未记录理由)", 140)}`);
      continue;
    }
    if (g.state === "blocked" && !st.met) {
      out.push(`目标 ${g.id} ⏸ 被阻塞，需要操作者：${clip(g.blockedReason ?? "(未记录需要什么)", 140)}`);
      continue;
    }
    if (st.met) {
      out.push(`目标 ${g.id} ✅ 由 ${st.matched.join(", ")} 达成`);
      continue;
    }
    const approach = closestToGoal(snapshot, g, projectRoot);
    if (approach) {
      out.push(
        `目标 ${g.id} 未达成 · 最接近：${describeApproach(approach)}` +
          (approach.closed ? `（追索已关闭：${clip(approach.closed, 120)}）` : ""),
      );
    } else {
      out.push(`目标 ${g.id} 未达成 · 没有任何发现属于 ${g.impact} 这一类`);
    }
  }
  const excluded = findings.filter((f) => f.pursuitClosed);
  if (excluded.length > 0) {
    out.push(
      `已排除的路 ${excluded.length} 条：` +
        excluded
          .slice(0, 3)
          .map((f) => `${f.id}（${clip(f.pursuitClosed ?? "", 70)}）`)
          .join("；") +
        (excluded.length > 3 ? ` 等` : ""),
    );
  }
  const never = snapshot.surfaces.filter((s) => s.status === "open" && (s.attempts ?? 0) === 0);
  if (never.length > 0) {
    out.push(
      snapshot.loop?.deep
        ? `子问题还有 ${never.length} 条没回答`
        : `攻击面还有 ${never.length} 条没分析`,
    );
  }
  return out;
}

/** One line for a report or a stop reason. */
export function describeApproach(a: GoalApproach): string {
  const f = a.finding;
  const bits = [
    `${f.id} [${f.severity ?? "unrated"}] ${f.impact ?? "(no impact)"}`,
    f.preAuth === true ? "preAuth" : f.preAuth === false ? "post-auth" : "auth 未评估",
  ];
  // WHAT IS STILL MISSING, not just how many gates: "0 个门" on a finding that cannot satisfy the goal at all
  // reads as "it should already be met".
  const gaps = a.gaps.filter(Boolean);
  if (gaps.length > 0) bits.push(`还差：${gaps.join("、")}`);
  else bits.push("门已全开（未达成的目标不在此发现上）");
  return bits.join(" · ");
}

export function goalMatches(snapshot: TreeSnapshot, goal: SecGoal, projectRoot?: string): SecFinding[] {
  const requireReproduced = goal.requireReproduced === true;
  return snapshot.findings.filter((f) => goalSatisfiedBy(goal, f, requireReproduced, snapshot, projectRoot));
}

export interface GoalState {
  goal: SecGoal;
  /** Met as of the CURRENT record — recomputed, never read from `goal.metBy`. */
  met: boolean;
  /** The findings that satisfy it now. */
  matched: string[];
  /** How many more would be needed. */
  shortBy: number;
}

/**
 * The state of every goal, recomputed from the findings.
 *
 * RECOMPUTED, NOT READ, and that is the same rule as the verification verdict: an abandoned or reopened
 * finding must be able to UNSET a goal it no longer satisfies. Reading `goal.metBy` would make a goal met
 * forever once stated, and a run whose evidence was withdrawn would still report success.
 *
 * \`abandoned\` is the one state that IS read, because giving up is a decision the record cannot contradict —
 * there is no evidence that "un-abandons" a goal, and inventing one would let the loop silently resume it.
 */
export function goalStates(snapshot: TreeSnapshot, goals: readonly SecGoal[], projectRoot?: string): GoalState[] {
  return goals.map((goal) => {
    const matched = goalMatches(snapshot, goal, projectRoot).map((f) => f.id);
    const met = goal.state === "abandoned" || goal.state === "inconclusive" ? false : matched.length >= Math.max(1, goal.count);
    return { goal, met, matched, shortBy: Math.max(0, Math.max(1, goal.count) - matched.length) };
  });
}

/**
 * Has every goal been settled — met, or abandoned with a reason?
 *
 * An empty list is NOT settled: that is the declaration round, where nothing has been asked for yet. Treating
 * it as settled would complete the run before it declared what it was for.
 */
export function allGoalsSettled(states: readonly GoalState[]): boolean {
  if (states.length === 0) return false;
  // `blocked` is NOT settled: the goal still needs the operator, and completing there would report success on
  // something nobody reached.
  return states.every((st) => st.met || st.goal.state === "abandoned" || st.goal.state === "inconclusive");
}

/** A recorded coordinate must still point into the current source tree at evaluation time. */
function sourceCoordinateExists(projectRoot: string, file: string, line?: number): boolean {
  try {
    const root = fs.realpathSync(projectRoot);
    const target = fs.realpathSync(path.resolve(projectRoot, file));
    const relative = path.relative(root, target);
    if (relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) return false;
    const stat = fs.statSync(target);
    if (!stat.isFile()) return false;
    if (line === undefined) return true;
    if (!Number.isInteger(line) || line < 1) return false;
    return sourceLineFingerprint(projectRoot, file, line) !== undefined;
  } catch {
    return false;
  }
}

function sourceEvidenceExists(snapshot: TreeSnapshot, projectRoot: string, id: string): boolean {
  const observation = snapshot.observations.find((item) => item.id === id);
  if (observation) {
    const files = [...new Set(observation.location ? [observation.location.file] : observation.files ?? [])];
    const stamps = observation.sourceFingerprints ?? [];
    return files.length > 0 && files.every((file) => !isOriginalArtifactFile(projectRoot, file)) &&
      stamps.length === files.length && files.every((file) =>
      stamps.some((stamp) => stamp.file === file && sourceFileFingerprint(projectRoot, file) === stamp.fingerprint)) &&
      (observation.location
        ? sourceCoordinateExists(projectRoot, observation.location.file, observation.location.line)
        : files.every((file) => sourceCoordinateExists(projectRoot, file)));
  }
  const finding = snapshot.findings.find((item) => item.id === id);
  if (finding) {
    const files = [...new Set(evidenceSourceFiles(snapshot, id))];
    const stamps = finding.sourceFingerprints ?? [];
    return files.length > 0 && stamps.length === files.length && files.every((file) =>
      stamps.some((stamp) => stamp.file === file && sourceFileFingerprint(projectRoot, file) === stamp.fingerprint)) &&
      (finding.location
        ? sourceCoordinateExists(projectRoot, finding.location.file, finding.location.line)
        : (finding.path?.length ?? 0) > 0 && finding.path!.every((step) =>
          step.file && step.line && sourceCoordinateExists(projectRoot, step.file, step.line)));
  }
  const surface = snapshot.surfaces.find((item) => item.id === id);
  return Boolean(surface?.location && surface.sourceFingerprints?.some((stamp) =>
    stamp.file === surface.location!.file && sourceFileFingerprint(projectRoot, stamp.file) === stamp.fingerprint) &&
    sourceCoordinateExists(projectRoot, surface.location.file, surface.location.line));
}

/** A binary execution is located by the current original artifact hash, never by prose alone. */
function locatedEvidenceExists(snapshot: TreeSnapshot, projectRoot: string, id: string): boolean {
  if (/^GP-[a-f0-9]{16}$/.test(id)) return Boolean(goalProofsForSnapshot(projectRoot, snapshot)
    .some((proof) => proof.id === id && witnessedGoalProofCurrent(projectRoot, proof)));
  if (/^B-\d+$/.test(id)) return Boolean(binaryResult(projectRoot, id));
  if (/^H-\d+$/.test(id)) {
    const matches = readCompiledHops(projectRoot).filter((item) => item.id === id);
    return matches.length === 1 && compiledHopBytesCurrent(projectRoot, matches[0]!);
  }
  if (/^J-\d+$/.test(id)) {
    const matches = readJvmVerifications(projectRoot).filter((item) => item.id === id);
    return matches.length === 1 && jvmVerificationBytesCurrent(projectRoot, matches[0]!);
  }
  if (/^L-\d+$/.test(id)) return Boolean(linksForSnapshot(projectRoot, snapshot)
    .some((link) => link.id === id && linkVerificationCurrent(projectRoot, link)));
  if (/^R-\d+$/.test(id)) return Boolean(runtimeIdentitiesForSnapshot(projectRoot, snapshot)
    .some((item) => item.id === id && runtimeIdentityBytesCurrent(projectRoot, item)));
  if (/^E-\d+$/.test(id)) return Boolean(executionEvidence(projectRoot, id));
  const observation = snapshot.observations.find((item) => item.id === id);
  if (observation) return observationProvenance(projectRoot, observation).valid;
  const finding = snapshot.findings.find((item) => item.id === id);
  if (finding?.artifactLocation) {
    const location = finding.artifactLocation;
    return artifactHashMatches(projectRoot, location.file, location.sha256) &&
      (finding.executionIds ?? []).some((executionId) => {
        const evidence = executionEvidence(projectRoot, executionId);
        return Boolean(evidence?.artifacts.some((item) => item.file === location.file && item.sha256 === location.sha256) &&
          (analyzerShowsAddress(projectRoot, evidence.record, location.address) ||
            (location.symbol && evidence.record.output.includes(location.symbol))));
      });
  }
  const surface = snapshot.surfaces.find((item) => item.id === id);
  if (surface?.artifactLocation) return artifactHashMatches(projectRoot,
    surface.artifactLocation.file, surface.artifactLocation.sha256);
  return sourceEvidenceExists(snapshot, projectRoot, id);
}

function evidenceSourceFile(snapshot: TreeSnapshot, id: string): string | undefined {
  return snapshot.observations.find((item) => item.id === id)?.location?.file ??
    snapshot.findings.find((item) => item.id === id)?.location?.file ??
    snapshot.surfaces.find((item) => item.id === id)?.location?.file;
}

function evidenceSourceFiles(snapshot: TreeSnapshot, id: string): string[] {
  const observation = snapshot.observations.find((item) => item.id === id);
  if (observation) return observation.location ? [observation.location.file] : observation.files ?? [];
  const finding = snapshot.findings.find((item) => item.id === id);
  if (finding) return [...new Set([finding.location?.file, ...(finding.path ?? []).map((step) => step.file)]
    .filter((file): file is string => Boolean(file)))];
  const surface = snapshot.surfaces.find((item) => item.id === id);
  return surface?.location ? [surface.location.file] : [];
}

/** Only source-backed files belong in evidenceFiles; artifact-backed files use SHA-256 stamps. */
function handoffSourceFiles(snapshot: TreeSnapshot, projectRoot: string, id: string): string[] {
  if (/^[EBHJ]-\d+$/.test(id)) return [];
  const observation = snapshot.observations.find((item) => item.id === id);
  if (observation) return observationProvenance(projectRoot, observation).sources.map((item) => item.file);
  if (snapshot.findings.some((finding) => finding.id === id && finding.artifactLocation)) return [];
  return evidenceSourceFiles(snapshot, id);
}

/** Source-derived review candidates, independent of the places the model chose to register. */
export function goalScanTerms(snapshot: TreeSnapshot): { impacts: string[]; observed: string[] } {
  const goals = snapshot.loop?.goals ?? [];
  const impacts = [...new Set(goals.flatMap((goal) => [goal.impact, ...goalRequiredVia(goal, snapshot)]))];
  const observed = snapshot.findings.filter((finding) => !finding.pursuitClosed)
    .flatMap((finding) => [finding.impact, finding.category].filter((value): value is string => Boolean(value)));
  return { impacts, observed };
}

/** Source-derived review candidates, independent of the places the model chose to register. */
export function goalSourceInventory(snapshot: TreeSnapshot, projectRoot: string, runDir?: string,
  verifyBytes = false): SourceInventory & { pending: SourceCandidate[]; exploratory: SourceCandidate[] } {
  const started = performance.now();
  const { impacts, observed } = goalScanTerms(snapshot);
  // Source files may change while a snapshot remains in memory. Rebuild the inventory so a new sink
  // cannot disappear behind a snapshot-keyed cache (and a removed sink cannot remain as a candidate).
  const base = verifyBytes ? sourceCandidateInventory(projectRoot, impacts, observed)
    : cachedRootSourceScan(projectRoot, impacts, observed, runDir);
  const inventory = mergeSourceScans(projectRoot, base, impacts, observed, runDir, verifyBytes);
  const dispositions = new Map<string, SecObservation>();
  const root = path.resolve(projectRoot);
  const coordinateKey = (file: string, line: number): string | undefined => {
    const relative = path.relative(root, path.resolve(root, file));
    if (relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) return undefined;
    return `${relative.split(path.sep).join("/")}\0${line}`;
  };
  for (const item of snapshot.observations) {
    if (!item.candidateDisposition || !item.candidateKind || !item.location) continue;
    const key = coordinateKey(item.location.file, item.location.line);
    if (key) dispositions.set(`${item.candidateKind}\0${item.candidateCapability ?? ""}\0${key}`, item);
  }
  const unresolved = inventory.candidates.filter((candidate) => {
    const disposition = dispositions.get(`${candidate.kind}\0${candidate.capability ?? ""}\0${candidate.file}\0${candidate.line}`);
    if (!disposition || disposition.candidateDisposition === "unknown" ||
        disposition.candidateFingerprint !== candidate.fingerprint) return true;
    const basis = disposition.candidateBasis ?? [];
    if (disposition.candidateDisposition === "guarded" &&
        !basis.some((item) => item.role === "guard" || item.role === "configuration")) return true;
    if (disposition.candidateDisposition === "irrelevant" &&
        !basis.some((item) => item.role === "scope" || item.role === "configuration")) return true;
    const contexts = disposition.candidateContextFingerprints ?? [];
    if (!contexts.some((item) => path.resolve(root, item.file) === path.resolve(root, candidate.file))) return true;
    if (basis.some((item) => !contexts.some((context) => path.resolve(root, context.file) === path.resolve(root, item.file)))) return true;
    return contexts.some((item) => sourceFileFingerprint(projectRoot, item.file) !== item.fingerprint);
  });
  const result = { ...inventory,
    pending: unresolved.filter((candidate) => candidate.kind !== "bridge" || candidate.mandatory),
    exploratory: unresolved.filter((candidate) => candidate.kind === "bridge" && !candidate.mandatory),
  };
  const dir = runDir === undefined ? secStateDir(projectRoot) : resolveRunDir(projectRoot, runDir);
  if (dir && snapshot.loop?.round) recordRoundMetric(dir, snapshot.loop.round,
    "source_inventory_ms", performance.now() - started);
  return result;
}

export interface GoalAuditReadiness {
  /** Reviewed means tracked work is closed and no known source blind spot remains. */
  status: "reviewed" | "pending" | "unreviewable";
  complete: boolean;
  gaps: string[];
  pending: string[];
  blindSpots: string[];
  /** Visible, out-of-scope-for-this-objective artifact work; does not certify it as reviewed. */
  deferred: string[];
  /** Current source files covered by root scan plus fresh shards. */
  sourceScannedFiles?: number;
}

function executionAnalyzedArtifact(projectRoot: string, run: ExecutionRecord,
  artifact: { file: string; sha256?: string }, catalog = loadToolCatalog(), targetKind?: string,
  verifyBytes = false): boolean {
  const kind = targetKind ?? readTargetManifest(projectRoot)?.artifacts.find((item) => item.file === artifact.file)?.kind;
  const archive = kind === "jar" || kind === "war" || kind === "apk";
  const usefulCapability = (capabilities: readonly string[]): boolean => archive
    ? capabilities.includes("bytecode.decompile")
    : kind === "class" || kind === "pyc" || kind === "dotnet"
      ? capabilities.some((name) => name === "bytecode.decompile" || name === "bytecode.disassemble")
      : capabilities.some((name) => name === "binary.disassemble" || name === "binary.decompile" ||
        name === "binary.cfg" || name === "binary.functions");
  if (run.source === "mcp-tool") {
    if (run.exitCode !== 0 || run.timedOut || run.outputTruncated || !run.toolName || !run.toolProfileId ||
        !run.toolProfileSha256 || !run.toolImplementationSha256 || !run.boundFromEvidenceId ||
        !run.sessionId || !run.toolInputSha256 ||
        !artifact.sha256 || !artifactHashMatches(projectRoot, artifact.file, artifact.sha256) ||
        !run.inputHashes.some((item) => item.file === artifact.file && item.sha256 === artifact.sha256) ||
        !readMcpEvidenceOutput(projectRoot, run)?.trim()) return false;
    const profile = loadMcpCatalog().profiles.find((item) => item.id === run.toolProfileId);
    if (!profile || !profile.queryTools.includes(run.toolName) || !usefulCapability(profile.capabilities) ||
        kind && !profile.artifactKinds.includes(kind)) return false;
    const open = uniqueExecution(projectRoot, run.boundFromEvidenceId);
    return Boolean(open?.source === "mcp-tool" && open.toolName === profile.openTool &&
      open.toolProfileId === profile.id && open.sessionId === run.sessionId && open.exitCode === 0 &&
      open.inputHashes.some((item) => item.file === artifact.file && item.sha256 === artifact.sha256) &&
      (!run.mcpInstanceId || !open.mcpInstanceId || run.mcpInstanceId === open.mcpInstanceId));
  }
  if (run.source !== "sec_exec" || !["inspect", "decompile"].includes(run.purpose) ||
      run.exitCode !== 0 || run.timedOut || !run.programSha256 ||
      !(run.output.trim() || run.artifacts.length > 0) || !artifact.sha256 ||
      !run.inputHashes.some((input) => input.file === artifact.file && input.sha256 === artifact.sha256) ||
      !artifactHashMatches(projectRoot, artifact.file, artifact.sha256)) return false;
  // Format identification, strings and import listings are useful leads, but they cannot
  // discharge a whole compiled artifact. An archive needs a recorded full decompilation
  // output, not one class or a tool's "done" line written to an untracked directory.
  if (archive && (run.purpose !== "decompile" || run.args.some((arg) =>
      arg === "--single-class" || arg.startsWith("--single-class=") ||
      arg === "--single-class-output" || arg.startsWith("--single-class-output=")) ||
      !executionArtifactManifestCurrent(projectRoot, run) || (run.artifactSourceCount ?? 0) === 0)) return false;
  if ((kind === "jar" || kind === "war") && (!archiveCoverageCurrent(projectRoot, run.archiveCoverage) ||
      run.archiveCoverage?.outputManifestSha256 !== run.artifactManifestSha256 ||
      run.archiveCoverage?.originalSha256 !== artifact.sha256)) return false;
  if (verifyBytes && (kind === "jar" || kind === "war") &&
      !mappedArchiveSourcesCurrent(projectRoot, run.archiveCoverage!, run.cwd)) return false;
  const registered = catalog.tools.some((tool) => tool.available && tool.resolvedPath &&
    tool.mode === "static" && tool.analysisRole === "primary" && usefulCapability(tool.capabilities) &&
    (!archive || run.artifactSourceCount! > 0) &&
    tool.artifactKinds.length > 0 && (!kind || tool.artifactKinds.includes(kind)) &&
    tool.resolvedPath === run.resolvedProgram &&
    run.args.some((arg) => {
      const original = path.resolve(projectRoot, artifact.file);
      if (!arg.startsWith("-") && path.resolve(run.cwd, arg) === original) return true;
      return (tool.inputOptions ?? []).some((option) => arg.startsWith(`${option}=`) &&
        path.resolve(run.cwd, arg.slice(option.length + 1)) === original);
    }));
  if (!registered) return false;
  if (run.args.some((arg) => ["--help", "--version", "-h", "-V"].includes(arg))) return false;
  try {
    const root = fs.realpathSync(projectRoot);
    const tool = fs.realpathSync(run.resolvedProgram!);
    const relative = path.relative(root, tool);
    // A target repository can contain an executable named "file" or "r2". Its name
    // and hash alone do not make its own output independent analysis evidence.
    if (relative === "" || relative !== ".." && !relative.startsWith(`..${path.sep}`) &&
        !path.isAbsolute(relative)) return false;
  } catch { return false; }
  return true;
}

const SCOPE_CATEGORY_SIGNALS: Record<string, readonly string[]> = {
  auth: ["auth", "authentication", "authorization", "access-control", "session", "permission", "idor", "csrf"],
  injection: ["injection", "sqli", "sql-injection", "nosqli", "nosql-injection", "command-injection",
    "template-injection", "ssti", "xss", "xxe", "ldap-injection", "expression-injection"],
  file: ["file", "file-read", "file-write", "file-upload", "arbitrary-file-read", "arbitrary-file-write",
    "path-traversal", "directory-traversal", "upload", "download", "lfi", "rfi"],
  serialization: ["serialization", "deserialization", "unsafe-deserialization", "object-injection", "marshal-load"],
  frontend: ["frontend", "xss", "dom-xss", "csrf", "open-redirect", "clickjacking"],
  configuration: ["configuration", "config", "misconfiguration", "secret-exposure", "default-credential", "cors", "tls"],
  "business-logic": ["business-logic", "workflow", "race-condition", "mass-assignment", "idor", "payment"],
  "memory-safety": ["memory-safety", "buffer-overflow", "use-after-free", "double-free", "format-string"],
  "input-parsing": ["input-parsing", "parser", "parser-bug", "decoder", "protocol-parser"],
  privilege: ["privilege", "permission", "auth-bypass", "privilege-escalation", "sudo"],
  "command-exec": ["command-exec", "rce", "rce-arbitrary", "rce-via-component", "rce-scheduled",
    "command-injection", "shell-exec", "code-execution"],
  dependency: ["dependency", "supply-chain", "package-vulnerability"],
};

/** A scope category needs an explicit structured class signal, not any unrelated located ID. */
export function scopeCategoryEvidenceMatches(snapshot: TreeSnapshot, id: string, category: string): boolean {
  const allowed = SCOPE_CATEGORY_SIGNALS[category];
  if (!allowed) return false;
  const finding = snapshot.findings.find((item) => item.id === id);
  const surface = snapshot.surfaces.find((item) => item.id === id && ["examined", "cleared"].includes(item.status));
  const observation = snapshot.observations.find((item) => item.id === id);
  const tags = finding ? [finding.category, finding.impact ?? ""] : surface ? surface.categories ?? [] :
    observation?.candidateCapability ? [observation.candidateCapability] : [];
  return tags.some((tag) => {
    const normalized = tag.toLowerCase().replaceAll("_", "-");
    return allowed.includes(normalized) ||
      (category === "auth" && normalized.startsWith("auth-")) ||
      (category === "file" && normalized.startsWith("file-")) ||
      (category === "command-exec" && normalized.startsWith("rce-"));
  });
}

/** A reached finding is a milestone; pending work and known tool blind spots are distinct. */
export function goalAuditReadiness(snapshot: TreeSnapshot, projectRoot?: string, runDir?: string,
  verifyBytes = false): GoalAuditReadiness {
  const started = performance.now();
  if (projectRoot) snapshot = surfaceSnapshotForEvidence(projectRoot, snapshot).snapshot;
  const loop = snapshot.loop;
  if (!loop || !Array.isArray(loop.goals)) return { status: "reviewed", complete: true, gaps: [], pending: [], blindSpots: [], deferred: [] };
  const required: GoalCoverageAxis[] = ["entry", "auth", "flow", "sink"];
  if (loop.goals.some((goal) => goal.publicReach && goalExposureMode(goal, snapshot) === "verified")) required.push("deployment", "baseline");
  const coverage = loop.research?.coverage ?? [];
  const inventory = projectRoot && loop.goals.length > 0 ? goalSourceInventory(snapshot, projectRoot, runDir, verifyBytes) : undefined;
  const gaps: string[] = [];
  const blindSpots: string[] = [];
  const deferred: string[] = [];
  if (tasksWaiting(snapshot).length > 0) gaps.push(`${tasksWaiting(snapshot).length} 个子任务仍待结果；任务完成不等于证据采纳`);
  if (projectRoot) {
    const toolCatalog = loadToolCatalog();
    const manifest = readTargetManifest(projectRoot, runDir);
    if (!manifest) {
      gaps.push("尚未建立源码与交付物目标清单；先调用 sec_target");
    } else {
      // Source-only projects are invalidated by source fingerprints below. Directory mtimes also
      // change when tests or generated source files are added; require manifest refresh only when
      // it tracks compiled artifacts or dependency files whose membership matters separately.
      const freshness = manifest.artifactCount > 0 || manifest.dependencyManifests?.length
        ? targetManifestFresh(projectRoot, manifest) : { fresh: true };
      if (!freshness.fresh) gaps.push(`目标清单已过期：${freshness.reason}；重新调用 sec_target`);
      if (manifest.truncated) blindSpots.push(`交付物清单未扫完：${manifest.reason ?? "达到扫描预算"}`);
      const executions = verifyBytes ? readExecutionsCanonical(projectRoot, runDir) : readExecutions(projectRoot, runDir);
      const binaryVerifications = readBinaryVerifications(projectRoot, runDir);
      const compiledHops = currentCompiledHops(projectRoot, runDir);
      const broad = broadAuditObjective(loop.objective);
      const declaredGoals = loop.goals;
      // Once a narrow goal has a current target-side witness, its declared original artifacts
      // identify the service being assessed. Other installed services remain visible but do not
      // block this objective merely because a manifest gave them a high generic priority.
      const witnessedFiles = new Set(goalProofsForSnapshot(projectRoot, snapshot)
        .filter((proof) => proof.status === "supported" && witnessedGoalProofCurrent(projectRoot, proof) &&
          declaredGoals.some((goal) => goal.id === proof.goalId && goal.impact === proof.impact) &&
          snapshot.findings.some((finding) => finding.id === proof.findingId && finding.impact === proof.impact))
        .flatMap((proof) => proof.artifacts.map((artifact) => artifact.file)));
      const outsideWitnessedScope = (file: string): boolean => !broad && witnessedFiles.size > 0 && !witnessedFiles.has(file);
      const dispositions = readArtifactDispositions(projectRoot, runDir).filter((item) => dispositionCurrent(projectRoot, manifest, item));
      const pendingArtifacts: typeof manifest.artifacts = [];
      const unavailableArtifacts: typeof manifest.artifacts = [];
      const deferredArtifacts: typeof manifest.artifacts = [];
      let excludedArtifacts = 0;
      for (const artifact of manifest.artifacts) {
        const analyzedBy = executions.find((record) =>
          record.inputHashes.some((input) => input.file === artifact.file &&
            input.sha256 === artifact.sha256) &&
          executionAnalyzedArtifact(projectRoot, record, artifact, toolCatalog, artifact.kind, verifyBytes));
        const mapped = artifact.sha256 && ["pyc", "dotnet", "elf", "pe"].includes(artifact.kind)
          ? compiledAnalysisForArtifact(projectRoot, artifact.file, artifact.sha256, runDir) : undefined;
        const unitCoverage = mapped ? compiledCoverageSummary(projectRoot, mapped.evidenceId, runDir) : undefined;
        const nativeCoverage = mapped && ["elf", "pe"].includes(artifact.kind)
          ? nativeCoverageFor(projectRoot, mapped.evidenceId, runDir) : undefined;
        const matchingHops = compiledHops.filter((proof) => proof.claim.file === artifact.file &&
          proof.claim.sha256 === artifact.sha256);
        if ((mapped || matchingHops.length > 0 || analyzedBy &&
            !["jar", "war", "apk", "class"].includes(artifact.kind)) &&
            !outsideWitnessedScope(artifact.file) &&
            (broad || artifact.priority <= 3)) {
          blindSpots.push(`${artifact.file} 已索引 ${mapped?.units ?? 0} 个分析器发现的单元` +
            `${unitCoverage ? `（已审阅 ${unitCoverage.assessed}、未解 ${unitCoverage.unresolved}、待审 ${unitCoverage.notReviewed}）` : ""}、` +
            `独立核验 ${matchingHops.length} 个调用点${analyzedBy ? `，局部分析 ${analyzedBy.id}` : ""}；` +
            `${nativeCoverage ? `可执行段仍有 ${nativeCoverage.unclassifiedBytes} 字节、${nativeCoverage.gapCount} 个未分类区间；` : ""}` +
            "未枚举代码、间接调用及运行时路径仍未证明覆盖");
        }
        if (analyzedBy?.archiveCoverage?.unmapped && ["jar", "war"].includes(artifact.kind)) {
          blindSpots.push(`${artifact.file} 的原件类级覆盖仍有 ${analyzedBy.archiveCoverage.unmapped}/${analyzedBy.archiveCoverage.classCount} 个类无法映射到反编译输出；查 archive-coverage/${analyzedBy.id}.jsonl`);
        }
        if (analyzedBy?.archiveCoverage?.nestedArchives && ["jar", "war"].includes(artifact.kind)) {
          blindSpots.push(`${artifact.file} 含 ${analyzedBy.archiveCoverage.nestedArchives} 个嵌套归档，尚未逐个核对其中类；查 archive-coverage/${analyzedBy.id}.jsonl`);
        }
        const examined = binaryVerifications.some((record) => record.status === "supported" &&
          record.claim.file === artifact.file && record.claim.sha256 === artifact.sha256 &&
          artifactHashMatches(projectRoot, artifact.file, artifact.sha256!)) ||
          matchingHops.length > 0 ||
          Boolean(unitCoverage && unitCoverage.discovered > 0 &&
            unitCoverage.assessed === unitCoverage.discovered) ||
          Boolean(analyzedBy);
        if (examined) continue;
        const disposition = dispositions.find((item) => item.role === artifact.role);
        if (disposition?.status === "excluded") { excludedArtifacts++; continue; }
        if (outsideWitnessedScope(artifact.file)) { deferredArtifacts.push(artifact); continue; }
        if (!broad && artifact.priority >= 4 && (disposition?.status === "deferred" ||
            artifact.role === "library" || artifact.role === "runtime")) {
          deferredArtifacts.push(artifact);
          continue;
        }
        if (!artifact.toolAvailable) unavailableArtifacts.push(artifact);
        else pendingArtifacts.push(artifact);
      }
      if (pendingArtifacts.length > 0) gaps.push(`${pendingArtifacts.length} 个编译产物尚无带输入指纹的工具分析记录或可核查的逐跳证据：${pendingArtifacts.slice(0, 4).map((item) => `${item.file} [${item.kind}]`).join("、")}${pendingArtifacts.length > 4 ? " 等" : ""}`);
      if (unavailableArtifacts.length > 0) blindSpots.push(`${unavailableArtifacts.length} 个编译产物缺少可用工具：${unavailableArtifacts.slice(0, 4).map((item) => `${item.file} → ${item.suggestedTool}`).join("、")}${unavailableArtifacts.length > 4 ? " 等" : ""}`);
      if (deferredArtifacts.length > 0) deferred.push(`${deferredArtifacts.length} 个依赖、其他服务或低优先级交付物按本次目标延后，未宣称已审计：${deferredArtifacts.slice(0, 4).map((item) => item.file).join("、")}${deferredArtifacts.length > 4 ? " 等" : ""}`);
      if (excludedArtifacts > 0) deferred.push(`${excludedArtifacts} 个编译产物依照已记录的成组排除依据不纳入本次目标`);
      const relevantBinary = manifest.artifacts.filter((artifact) => artifact.kind === "elf" &&
        (broad || artifact.priority <= 3) &&
        !outsideWitnessedScope(artifact.file) &&
        artifact.sha256);
      const uncheckedBinary = relevantBinary.filter((artifact) => !binaryVerifications.some((record) =>
        record.status === "supported" && record.claim.file === artifact.file && record.claim.sha256 === artifact.sha256 &&
        artifactHashMatches(projectRoot, artifact.file, artifact.sha256!)));
      if (uncheckedBinary.length > 0) {
        blindSpots.push(`${uncheckedBinary.length} 个目标 ELF 尚无当前哈希的独立地址逐跳结果：${uncheckedBinary.slice(0, 3).map((item) => item.file).join("、")}${uncheckedBinary.length > 3 ? " 等" : ""}；x86-64 ELF 直连路径可用 sec_binary_verify，未覆盖的路径仍为盲区`);
      } else if (relevantBinary.length > 0) {
        blindSpots.push("目标二进制至少一条内部直连路径已核验；其它路径、外部输入来源、认证门槛与实际执行效果仍需分别证明");
      }
      if (broad) {
        const plan = scopePlan(manifest, loop.objective);
        const reviews = readScopeReviews(projectRoot, runDir);
        const missing: string[] = [];
        for (const item of plan) {
          const review = reviews.find((entry) => entry.kind === item.kind && entry.name === item.name);
          if (!review) { missing.push(`${item.kind}:${item.name}`); continue; }
          const supported = review.evidenceIds.some((id) => {
            const files = /^E-/.test(id)
              ? executions.find((record) => record.id === id)?.inputHashes.map((input) => input.file) ?? []
              : /^H-/.test(id) ? readCompiledHops(projectRoot, runDir)
                .filter((proof) => proof.id === id && compiledHopBytesCurrent(projectRoot, proof))
                .map((proof) => proof.claim.file)
                : /^J-/.test(id) ? readJvmVerifications(projectRoot, runDir)
                  .filter((proof) => proof.id === id && jvmVerificationBytesCurrent(projectRoot, proof))
                  .map((proof) => proof.claim.file)
              : evidenceSourceFiles(snapshot, id);
            const located = /^E-/.test(id) ? executions.some((record) => record.id === id && record.exitCode === 0)
              : /^[HJ]-/.test(id) ? files.length > 0 : sourceEvidenceExists(snapshot, projectRoot, id);
            return located && (item.kind === "category"
              ? scopeCategoryEvidenceMatches(snapshot, id, item.name)
              : files.some((file) => (file.includes("/") ? file.split("/")[0] : ".") === item.name));
          });
          if (!supported) missing.push(`${item.kind}:${item.name} 缺少本模块的有效证据`);
        }
        if (missing.length > 0) gaps.push(`全面审计范围仍有 ${missing.length} 项未交代：${missing.slice(0, 5).join("、")}${missing.length > 5 ? " 等" : ""}；用 sec_scope 逐项记录`);
      }
    }
  }
  for (const axis of required) {
    const item = coverage.find((entry) => entry.axis === axis);
    if (projectRoot && inventory && !inventory.languageCoverage.some((language) => language.checks.length > 0) &&
        item?.status === "blocked" && item.note?.trim() && item.evidenceIds.length > 0 &&
        item.evidenceIds.every((id) => {
          const file = evidenceSourceFile(snapshot, id);
          return Boolean(file && sourceLanguageUnverifiable(file) && sourceEvidenceExists(snapshot, projectRoot, id));
        })) {
      blindSpots.push(`${axis} 无法由当前语言规则核查：${item.evidenceIds.map((id) => evidenceSourceFile(snapshot, id)).join("、")}`);
      continue;
    }
    const authMayBeExcluded = axis === "auth" && loop.goals.every((goal) =>
      goal.authPath === undefined && goal.preAuth === undefined);
    if (!item || (item.status !== "assessed" && !(authMayBeExcluded && item.status === "excluded"))) {
      gaps.push(`${axis} 未评估`);
    } else if (checkedCoverage(snapshot, [item], projectRoot).length > 0) {
      gaps.push(`${axis} 缺少可定位证据`);
    }
  }
  // An accepted goal path already independently verifies attacker input, entry, auth,
  // each handoff and the terminal against source or a witnessed runtime path. Requiring a different observation
  // ID for every coverage axis after that only rewards duplicate notes about the
  // same lines. Unmet goals still need distinct coverage evidence for negative claims.
  const verifiedGoal = Boolean(projectRoot && goalStates(snapshot, loop.goals, projectRoot).some((state) => state.met));
  for (const axis of required) {
    const item = coverage.find((entry) => entry.axis === axis);
    if (!item || item.status !== "assessed") continue;
    if (verifiedGoal && (axis === "entry" || axis === "auth" || axis === "flow" || axis === "sink")) continue;
    const otherIds = new Set(coverage.filter((entry) => entry.axis !== axis).flatMap((entry) => entry.evidenceIds));
    if (!item.evidenceIds.some((id) => !otherIds.has(id))) gaps.push(`${axis} 缺少独立证据`);
  }
  const entry = coverage.find((item) => item.axis === "entry");
  if (entry?.status === "assessed" && !snapshot.surfaces.some((item) => item.kind === "entrypoint")) {
    gaps.push("尚未列出入口攻击面");
  }
  const openSurfaces = snapshot.surfaces.filter((item) => item.status === "open" || item.status === "digging");
  if (openSurfaces.length > 0) gaps.push(`${openSurfaces.length} 个攻击面仍待评估`);
  const pendingThreads = (loop.research?.threads ?? []).filter((thread) => thread.status !== "closed");
  if (pendingThreads.length > 0) gaps.push(`${pendingThreads.length} 条候选链仍未结案`);
  const probesAllowed = projectRoot ? loadSettings(projectRoot).settings.allowCommandProbes : false;
  const openLeads = snapshot.findings.filter((finding) =>
    goalPursuitRelevant(snapshot, finding) &&
    finding.severity && severityRank(finding.severity) <= severityRank(PURSUIT_MIN_SEVERITY) &&
    !finding.pursuitClosed && depthReasons(finding, probesAllowed, authGateRelevant(snapshot)).length > 0);
  if (openLeads.length > 0) gaps.push(`${openLeads.length} 条高价值线索仍未结案：${openLeads.slice(0, 5).map((finding) => finding.id).join("、")}`);
  if (shouldCombine(snapshot)) gaps.push("已有新的发现组合待核对；先完成 combine 轮");
  if (inventory) {
    if (inventory.scannedFiles === 0 && !(projectRoot && readTargetManifest(projectRoot, runDir)?.artifactCount)) {
      blindSpots.push("源码候选点扫描未找到可读源文件，无法核对审计范围");
    }
    if (inventory.truncated) blindSpots.push(`源码候选点扫描未完成：${inventory.reason || "达到扫描预算"}`);
    const withoutVerifier = inventory.languageCoverage.filter((item) => item.checks.length === 0);
    if (withoutVerifier.length > 0) blindSpots.push(`语言逐跳核验未覆盖：${withoutVerifier.map((item) => `${item.language} ${item.files} 文件`).join("、")}`);
    if (inventory.unsupportedSourceFiles > 0) blindSpots.push(`未支持的源码语言 ${inventory.unsupportedSourceFiles} 文件：${inventory.unsupportedSourceSamples.slice(0, 4).join("、")}`);
    if (inventory.pending.length > 0) {
      const examples = inventory.pending.slice(0, 4).map((item) =>
        `${item.kind}${item.capability ? `(${item.capability})` : ""} ${item.file}:${item.line}`).join("、");
      gaps.push(`${inventory.pending.length} 个源码候选点未交代：${examples}${inventory.pending.length > 4 ? " 等" : ""}`);
    }
  }
  if (projectRoot) {
    for (const axis of required) {
      const item = coverage.find((entry) => entry.axis === axis);
      if (item && (item.status === "assessed" || item.status === "excluded") &&
          item.evidenceIds.some((id) => !locatedEvidenceExists(snapshot, projectRoot, id))) {
        gaps.push(`${axis} 引用的项目文件或行号未核实（编译产物 E-id 也需原文件哈希匹配）`);
      }
      if (item && (item.status === "assessed" || item.status === "excluded")) {
        const files = [...new Set(item.evidenceIds.filter((id) => !/^[EBHJ]-\d+$/.test(id))
          .flatMap((id) => evidenceSourceFiles(snapshot, id)))];
        const stamps = item.sourceFingerprints ?? [];
        const artifacts = item.evidenceIds.flatMap((id) => artifactEvidenceStamps(snapshot, projectRoot, id));
        const artifactStamps = item.artifactFingerprints ?? [];
        if ((files.length === 0 && artifacts.length === 0) || stamps.length !== files.length ||
            files.some((file) => !stamps.some((stamp) => stamp.file === file &&
              sourceFileFingerprint(projectRoot, file) === stamp.fingerprint)) ||
            artifacts.some((artifact) => !artifactStamps.some((stamp) => stamp.file === artifact.file &&
              stamp.sha256 === artifact.sha256 && artifactHashMatches(projectRoot, stamp.file, stamp.sha256)))) {
          gaps.push(`${axis} 来源源码已变化或缺少指纹，需重新核查编译产物指纹`);
        }
      }
    }
  }
  if (projectRoot && objectiveRequirements(loop.objective).publicReach) {
    for (const goal of loop.goals.filter((item) => item.publicReach)) {
      for (const finding of snapshot.findings.filter((item) => item.impact === goal.impact && item.publicReach)) {
        if (!finding.path?.every((step) =>
          step.file && step.line && sourceCoordinateExists(projectRoot, step.file, step.line)) ||
          (finding.location && !sourceCoordinateExists(projectRoot, finding.location.file, finding.location.line))) {
          gaps.push(`${finding.id} 公网调用链引用的项目文件或行号未核实`);
        }
      }
    }
  }
  const pending = gaps;
  const status = pending.length > 0 ? "pending" : blindSpots.length > 0 ? "unreviewable" : "reviewed";
  const result: GoalAuditReadiness = { status, complete: status === "reviewed", pending, blindSpots, deferred,
    gaps: [...pending, ...blindSpots], ...(inventory ? { sourceScannedFiles: inventory.scannedFiles } : {}) };
  if (projectRoot) {
    const dir = runDir === undefined ? secStateDir(projectRoot) : resolveRunDir(projectRoot, runDir);
    if (dir && runProjectionEnabled(path.join(dir, "tree.jsonl"))) {
      writeScopeProjection(dir, result);
      if (loop.round) recordRoundMetric(dir, loop.round, "readiness_ms", performance.now() - started);
    }
  }
  return result;
}

/** A blocked outcome must not park the whole run while source work can still advance. */
export function goalHasActionableSourceWork(snapshot: TreeSnapshot, projectRoot?: string): boolean {
  if (snapshot.surfaces.some((item) => item.status === "open" || item.status === "digging")) return true;
  if (snapshot.loop?.research?.threads?.some((item) => item.status !== "closed")) return true;
  if (snapshot.findings.some((item) => item.severity && severityRank(item.severity) <= severityRank(PURSUIT_MIN_SEVERITY) &&
      !item.pursuitClosed && depthReasons(item, false, authGateRelevant(snapshot)).length > 0)) return true;
  if (!projectRoot || !snapshot.loop?.goals?.length) return false;
  const inventory = goalSourceInventory(snapshot, projectRoot);
  if (inventory.pending.length > 0 || inventory.truncated) return true;
  // An unclassified source tree can still need human route/auth review. A pending compiled
  // artifact, however, is not itself actionable *source* work (the Graylog 50 MB loop).
  return inventory.scannedFiles > 0 && goalAuditReadiness(snapshot, projectRoot).pending.some((gap) =>
    /^(?:entry|auth|flow|sink) |源码候选点|攻击面|高价值线索|候选链/.test(gap));
}

function scopeGapForLanguage(gap: string, lang: ReportLanguage): string {
  if (lang === "zh") return gap;
  const axis = /^(entry|auth|flow|sink|deployment|baseline) (未评估|缺少可定位证据|缺少独立证据)$/.exec(gap);
  if (axis) return `${axis[1]} ${axis[2] === "未评估" ? "not assessed" : axis[2] === "缺少独立证据" ? "lacks distinct evidence" : "lacks located evidence"}`;
  const surfaces = /^(\d+) 个攻击面仍待评估$/.exec(gap);
  if (surfaces) return `${surfaces[1]} surface items remain open`;
  const threads = /^(\d+) 条候选链仍未结案$/.exec(gap);
  if (threads) return `${threads[1]} candidate chains remain unresolved`;
  const leads = /^(\d+) 条高价值线索仍未结案$/.exec(gap);
  if (leads) return `${leads[1]} high-value leads remain unresolved`;
  const sourceAxis = /^(entry|auth|flow|sink|deployment|baseline) 引用的项目文件或行号未核实$/.exec(gap);
  if (sourceAxis) return `${sourceAxis[1]} cites an unverified project source location`;
  const sourceFinding = /^(F-\d+) 公网调用链引用的项目文件或行号未核实$/.exec(gap);
  if (sourceFinding) return `${sourceFinding[1]} cites an unverified project source location`;
  if (gap === "尚未列出入口攻击面") return "no entrypoint has been enumerated";
  return gap;
}

/**
 * Is every goal either done, given up, or WAITING ON THE OPERATOR?
 *
 * The pause condition, taken from opencode's `blocked` verdict. One blocked goal among others that are still
 * open is normal — keep working the open ones. But when nothing else can advance, the run should stop and ASK
 * rather than spend its plateau on something it cannot do.
 */
export function allGoalsBlockedOrSettled(states: readonly GoalState[]): boolean {
  if (states.length === 0) return false;
  if (states.some((st) => st.met)) return false;
  const blocked = states.filter((st) => !st.met && st.goal.state === "blocked");
  if (blocked.length === 0) return false;
  return states.every((st) => st.goal.state === "abandoned" || st.goal.state === "inconclusive" || st.goal.state === "blocked");
}

/** What the operator has to provide, one line per blocked goal. */
export function blockedNeeds(states: readonly GoalState[]): string[] {
  return states
    .filter((st) => !st.met && st.goal.state === "blocked")
    .map((st) => `${st.goal.id}: ${st.goal.blockedReason ?? "(no reason recorded)"}`);
}


/** A one-line tally for the summary and the report: `2/3 goals met, 1 abandoned`. */
export function goalTally(states: readonly GoalState[], language: ReportLanguage = "zh"): string {
  // ZERO GOALS IS NOT "0/0 REACHED" — it is a run that never declared what it was for, and saying "0/0"
  // makes that look like a complete tally of nothing.
  if (states.length === 0) return language === "zh" ? "尚未声明目标" : "No goals declared";
  const met = states.filter((st) => st.met).length;
  const abandoned = states.filter((st) => !st.met && st.goal.state === "abandoned").length;
  const inconclusive = states.filter((st) => !st.met && st.goal.state === "inconclusive").length;
  if (language === "en") return `${met}/${states.length} goals met` + (abandoned > 0 ? `, ${abandoned} abandoned` : "") + (inconclusive > 0 ? `, ${inconclusive} inconclusive` : "");
  return `${met}/${states.length} 目标达成` + (abandoned > 0 ? `，${abandoned} 个放弃` : "") + (inconclusive > 0 ? `，${inconclusive} 个未证实` : "");
}

// -----------------------------------------------------------------
// DECLARING GOALS AND CONSTRAINTS — round 1 of a \`/goalsec\` run
// -----------------------------------------------------------------
//
// ARTEX does this in a separate LLM stage with its own editable prompt, and its rules are the valuable part:
//
//   * A GOAL IS A FINAL VERIFIABLE RESULT. "Information gathering, reconnaissance, endpoint scanning,
//     vulnerability analysis and verification processes, attack steps, result verification steps" are
//     FORBIDDEN as goals — none can be checked as done.
//   * CONSTRAINTS ARE EXTRACTED FIRST AND SEPARATELY (allow / deny), must be SELF-CONTAINED (a concrete
//     target, never "current target"), and must never be invented.
//
// Ported as a round with a tool, not as a separate model call: one conversation, one model, one turn. What
// makes it safe is that the goals are CHECKED MECHANICALLY afterwards (\`goalStates\`) — the model cannot
// declare a goal it can then seal by assertion, because the sealing is computed from findings.

/** Words that describe PROCESS. A goal containing one of these and no result word reads like a step. */
const PROCESS_WORDS = /侦察|扫描|枚举|信息收集|分析|验证|测试|利用过程|recon|scan|enumerat|analyz|assess|verif|test the|exploit step/i;
/** Words that describe an OUTCOME, which is what a goal must be. */
const RESULT_WORDS = /完整链|命令执行|执行命令|拿到|读取|写入|绕过|提升|接管|泄露|RCE|code execution|read|write|bypass|escalat|takeover|leak|achiev/i;

export interface GoalInput {
  text: string;
  impact: string;
  via?: string[];
  requireMechanism?: boolean;
  preAuth?: boolean;
  publicReach?: boolean;
  exposureMode?: "assumed" | "verified";
  authPath?: "direct" | "bypass" | "either";
  count?: number;
  /** Mentioning 复现 / PoC / 可复现 in the goal makes proof a requirement. */
  requireReproduced?: boolean;
}

/** Keep the operator's reachability requirements when a broad objective becomes findings-based goals. */
export function objectiveRequirements(objective: string): { publicReach: boolean; exposureMode: "assumed" | "verified"; authPath?: "direct" | "bypass" | "either"; needsRce: boolean; via: string[] } {
  const publicReach = /公网|互联网可达|internet-facing|(?:exposed|reachable) (?:to|from) (?:the )?internet|publicly (?:reachable|accessible)|public-facing|public endpoint|external(?:ly)? reachable/i.test(objective);
  const exposureMode = /真实环境|实际部署|线上实例|生产环境|live (?:instance|deployment)|deployed (?:host|instance)|production host/i.test(objective) ? "verified" : "assumed";
  const direct = /认证前|无认证|未认证|无需认证|pre.auth|unauthenticated|unauth/i.test(objective);
  const bypass = /认证绕过|绕过认证|auth(?:entication)?[ -]?bypass/i.test(objective);
  const rceMentioned = /\bRCE\b|代码执行|命令执行|code execution|remote command execution/i.test(objective);
  const rceAsSource = /(?:利用|通过|基于|借助|经由|经|沿|via|through|using)\s*(?:已发现的?|已有的?|现有的?|已知的?|existing|the)?\s*(?:rce|代码执行|命令执行)|(?:rce|代码执行|命令执行)\s*(?:达到|到|至|->|→|to|into)/i.test(objective);
  const needsRce = rceMentioned && !rceAsSource;
  const primitive = "ssrf|sqli|xss|xxe|file-read|file-write|auth-bypass|rce|文件读取|文件写入|文件读|文件写|认证绕过|代码执行|命令执行";
  const viaTerms = [
    ...objective.matchAll(new RegExp(`(?:利用|通过|基于|借助|经由|经|沿|via|through|using)\\s*(?:已发现的?|已有的?|现有的?|已知的?|existing|the)?\\s*(${primitive})`, "gi")),
    ...objective.matchAll(new RegExp(`(${primitive})\\s*(?:达到|到|至|->|→|to|into)`, "gi")),
  ];
  const translated: Record<string, string> = { "文件读取": "file-read", "文件写入": "file-write", "文件读": "file-read", "文件写": "file-write", "认证绕过": "auth-bypass", "代码执行": "rce", "命令执行": "rce" };
  const via = [...new Set(viaTerms.map((match) => translated[match[1]!] ?? match[1]!.toLowerCase()))];
  return { publicReach, exposureMode, ...(direct || bypass ? { authPath: direct && bypass ? "either" : bypass ? "bypass" : "direct" } : {}), needsRce, via };
}

function goalExposureMode(goal: SecGoal, snapshot?: TreeSnapshot): "assumed" | "verified" {
  return goal.exposureMode ?? objectiveRequirements(snapshot?.loop?.objective ?? "").exposureMode;
}

export function goalDeclarationNeeded(snapshot: TreeSnapshot): boolean {
  const goals = snapshot.loop?.goals;
  if (!Array.isArray(goals)) return false;
  if (goals.length === 0) return true;
  return objectiveRequirements(snapshot.loop!.objective).needsRce && !goals.some((goal) => reachesTheBar(goal.impact));
}

export interface ConstraintInput {
  kind: "allow" | "deny";
  text: string;
}

/**
 * A constraint must name something concrete.
 *
 * ARTEX's rule, and it earns its place: "只允许测试当前目标" survives into a later round as a sentence that
 * points at nothing — the reader no longer knows what "current" was. A path, a host, a quoted literal or a
 * class word is the minimum that keeps the boundary meaningful.
 */
const CONCRETE = /\/[A-Za-z0-9_.\-/]*|\b[a-z0-9-]+\.(?:[a-z]{2,}|local|internal)\b|["'\u201c][^"'\u201d]{2,}["'\u201d]|\b(?:sql|rce|xss|ssrf|admin|db|database|prod|production|write|delete|爆破|端口|数据库|生产)\b/i;

export function validateGoalInput(input: GoalInput, id: string): Result<GoalInput> {
  const errors: string[] = [];
  const warnings: string[] = [];
  const text = asText(input?.text).trim();
  // SIX, not ten. The point is to exclude junk ("x", "done"), not to enforce prose — and a complete Chinese
  // goal is often six to eight characters ("读出一个受限文件"). Same lesson as the observation threshold.
  if (text.length < 6) errors.push("text is required — one sentence describing the RESULT you are after");
  const impact = asText(input?.impact).trim();
  if (!/^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/.test(impact) || impact.length > 64) {
    errors.push("impact must be a stable lowercase slug, e.g. ssrf, file-read or rce-arbitrary");
  }
  const via = input?.via ?? [];
  if (!Array.isArray(via) || via.length > 8 || via.some((item) =>
    typeof item !== "string" || !/^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/.test(item) || item.length > 64)) {
    errors.push("via must contain at most 8 lowercase impact slugs");
  }
  if (input?.publicReach !== undefined && typeof input.publicReach !== "boolean") errors.push("publicReach must be boolean when supplied");
  if (input?.requireMechanism !== undefined && typeof input.requireMechanism !== "boolean") errors.push("requireMechanism must be boolean when supplied");
  if (input?.exposureMode !== undefined && input.exposureMode !== "assumed" && input.exposureMode !== "verified") errors.push("exposureMode must be assumed or verified");
  if (input?.authPath !== undefined && input.authPath !== "direct" && input.authPath !== "bypass" && input.authPath !== "either") {
    errors.push("authPath must be direct, bypass or either");
  }
  // A PROCESS is not a goal: it can never be checked as done, which is the whole point of a goal.
  if (text.length > 0 && PROCESS_WORDS.test(text) && !RESULT_WORDS.test(text)) {
    warnings.push(
      `"${clip(text, 60)}" 读起来像**过程**而不是结果。目标是「什么算交付」——「完整链 / 拿到 X / 绕过 Y」，` +
        `不是「侦察 / 扫描 / 分析 / 验证」。它仍被记录了，但不会因为「做过」而达成。`,
    );
  }
  void id;
  return errors.length === 0
    ? { ok: true, value: { ...input, text, impact, ...(via.length > 0 ? { via: [...new Set(via)] } : {}) }, warnings }
    : { ok: false, errors };
}

export function validateConstraintInput(input: ConstraintInput): Result<ConstraintInput> {
  const errors: string[] = [];
  const warnings: string[] = [];
  if (input?.kind !== "allow" && input?.kind !== "deny") errors.push('kind must be "allow" or "deny"');
  const text = asText(input?.text).trim();
  // Likewise: "不碰数据库" is a complete constraint.
  if (text.length < 6) errors.push("text is required — say what may or may not be done");
  // SELF-CONTAINED: a deictic boundary is a boundary that expires.
  if (/\b当前|当前目标|这个目标|该目标|current target|the target\b/i.test(text) && !CONCRETE.test(text)) {
    warnings.push(
      `"${clip(text, 60)}" 用了指示词。一轮之后没人知道「当前」指的是什么 —— 把具体路径 / 主机 / 类名写进去。`,
    );
  }
  if (text.length > 0 && !CONCRETE.test(text)) {
    warnings.push(`"${clip(text, 60)}" 没有具体的路径 / 主机 / 类名，这条边界很难被遵守或核对。`);
  }
  return errors.length === 0 ? { ok: true, value: { ...input, text }, warnings } : { ok: false, errors };
}

function nextGoalId(goals: readonly SecGoal[]): string {
  let max = 0;
  for (const g of goals) {
    const m = /^G-(\d+)$/.exec(g.id);
    if (m) max = Math.max(max, Number(m[1]));
  }
  return `G-${String(max + 1).padStart(4, "0")}`;
}

function nextConstraintId(list: readonly SecConstraint[]): string {
  let max = 0;
  for (const c of list) {
    const m = /^C-(\d+)$/.exec(c.id);
    if (m) max = Math.max(max, Number(m[1]));
  }
  return `C-${String(max + 1).padStart(4, "0")}`;
}

/**
 * Record one goal.
 *
 * THE GOAL RUN MUST ALREADY BE DECLARING — \`loop.goals\` present. A plain \`/loopsec\` sweep has no finish
 * line, so accepting a goal there would attach a contract to a run that was started without one, and the
 * operator would watch a sweep complete on a goal they never asked for.
 */
export function recordGoal(projectRoot: string, input: GoalInput, at = nowIso()): Result<SecGoal> {
  const snapshot = loadSec(projectRoot).snapshot;
  const loop = snapshot.loop;
  if (!loop) return { ok: false, errors: ["no run in this project — start one with /goalsec \"<objective>\""] };
  if (!Array.isArray(loop.goals)) {
    return {
      ok: false,
      errors: [
        "this run has no goals — it is a /loopsec sweep, which has no finish line beyond the plateau.",
        "Start it with `/goalsec \"<objective>\"` if you want goals to define the finish.",
      ],
    };
  }
  const id = nextGoalId(loop.goals);
  const validated = validateGoalInput(input, id);
  if (!validated.ok) return { ok: false, errors: validated.errors };
  const text = validated.value.text;
  const requirements = objectiveRequirements(loop.objective);
  const outcomeGoal = !requirements.needsRce || reachesTheBar(validated.value.impact);
  const authPath = outcomeGoal ? requirements.authPath ?? input.authPath : input.authPath;
  const publicReach = outcomeGoal && (requirements.publicReach || input.publicReach === true);
  const via = [...new Set([...(validated.value.via ?? []), ...(outcomeGoal ? requirements.via : [])])];
  const requireMechanism = input.requireMechanism === true || via.length > 0 ||
    /完整链|攻击链|利用链|调用链|链子|exploit chain|complete chain|end.to.end path/i.test(`${text} ${loop.objective}`);
  // A goal that asks for proof says so in its own words; that is the only signal available, and requiring a
  // probe unconditionally would make a goal unreachable in a project that forbids them.
  const requireReproduced =
    input.requireReproduced === true || /复现|可复现|PoC|poc|reproduc|proof/i.test(text);
  const goal: SecGoal = {
    id,
    at,
    text,
    impact: validated.value.impact,
    ...(authPath === "direct" ? { preAuth: true }
      : authPath === "either" || authPath === "bypass" ? {}
        : typeof input.preAuth === "boolean" ? { preAuth: input.preAuth } : {}),
    ...(publicReach ? { publicReach: true } : {}),
    ...(publicReach ? { exposureMode: input.exposureMode ?? requirements.exposureMode } : {}),
    ...(authPath ? { authPath } : {}),
    ...(via.length > 0 ? { via } : {}),
    ...(requireMechanism ? { requireMechanism: true } : {}),
    count: typeof input.count === "number" && Number.isFinite(input.count) ? Math.max(1, Math.floor(input.count)) : 1,
    ...(requireReproduced ? { requireReproduced: true } : {}),
    state: "open",
  };
  if (!appendSecEvent(projectRoot, { type: "goal_recorded", at, goal })) {
    return { ok: false, errors: ["the goal could not be written to the log"] };
  }
  return { ok: true, value: goal, warnings: validated.warnings };
}

/** Give a goal up, with a reason. The reason is what the report prints instead of a result. */
export function abandonGoal(projectRoot: string, id: string, reason: string, at = nowIso()): Result<SecGoal> {
  const key = asText(id).trim().toUpperCase();
  const text = asText(reason).trim();
  const snapshot = loadSec(projectRoot).snapshot;
  const goal = (snapshot.loop?.goals ?? []).find((g) => g.id === key);
  if (!goal) {
    const known = (snapshot.loop?.goals ?? []).map((g) => g.id).join(", ") || "(none declared)";
    return { ok: false, errors: [`${key || "(no id)"} is not a goal of this run. Declared: ${known}`] };
  }
  if (text.length < 20) {
    return {
      ok: false,
      errors: [
        `reason must be at least 20 characters (got ${text.length}). Say WHY the goal is unreachable: ` +
          `"整条导出路径在构建时被剔除，源码里不存在这条链" — not "done".`,
      ],
    };
  }
  if (goal.state === "abandoned") return { ok: false, errors: [`${key} is already abandoned`] };
  const next: SecGoal = { ...goal, state: "abandoned", abandonedReason: text };
  if (!appendSecEvent(projectRoot, { type: "goal_updated", at, id: key, goal: next })) {
    return { ok: false, errors: ["the goal could not be written to the log"] };
  }
  return {
    ok: true,
    value: next,
    warnings: [
      "A goal given up is still SETTLED — the run may finish — but the report prints this reason as the outcome, not a result.",
    ],
  };
}

/** Settle an unmet goal as unproven while preserving the reason and scope gaps. */
export function concludeGoalInconclusive(projectRoot: string, id: string, reason: string, at = nowIso()): Result<SecGoal> {
  const key = asText(id).trim().toUpperCase();
  const explanation = asText(reason).trim();
  const canonical = loadSecCanonical(projectRoot);
  if (canonical.readError || canonical.torn || canonical.malformed) return { ok: false,
    errors: ["the current audit journal is unreadable or incomplete; repair it before settling a goal"] };
  const snapshot = canonical.snapshot;
  const goal = (snapshot.loop?.goals ?? []).find((item) => item.id === key);
  if (!goal) return { ok: false, errors: [`${key || "(no id)"} is not a goal of this run`] };
  if (explanation.length < 20) return { ok: false, errors: ["reason must explain the unresolved evidence or scope in at least 20 characters"] };
  if (goal.state === "abandoned" || goal.state === "inconclusive") return { ok: false, errors: [`${key} is already settled`] };
  const state = goalStates(snapshot, [goal], projectRoot)[0];
  if (state?.met) return { ok: false, errors: [`${key} is already proven by ${state.matched.join(", ")}; correct the finding first if its evidence is wrong`] };
  const audit = goalAuditReadiness(snapshot, projectRoot, undefined, true);
  if (audit.pending.length > 0) return { ok: false, errors: [
    `cannot conclude ${key} inconclusive while the audit scope is still open: ${audit.pending.slice(0, 6).join("; ")}. ` +
    "Continue source review, or pause the run when evidence cannot advance; unreviewed scope is not an inconclusive security result.",
  ] };
  const next: SecGoal = { ...goal, state: "inconclusive", inconclusiveReason: explanation };
  if (!appendSecEvent(projectRoot, { type: "goal_updated", at, id: key, goal: next })) {
    return { ok: false, errors: ["the goal could not be written to the log"] };
  }
  const nearest = closestToGoal(snapshot, goal, projectRoot);
  return { ok: true, value: next, warnings: [
    audit.status === "unreviewable"
      ? `The goal remains UNPROVEN and the run will pause with known tool blind spots: ${audit.blindSpots.join("; ")}`
      : "The goal remains UNPROVEN. The final report retains unresolved chain hops.",
    ...(nearest ? [`Nearest chain: ${describeApproach(nearest)}`] : []),
  ] };
}

/** Pause a goal that needs a specific operator-owned input; resume clears this state. */
export function blockGoal(projectRoot: string, id: string, reason: string, at = nowIso()): Result<SecGoal> {
  const key = asText(id).trim().toUpperCase();
  const text = asText(reason).trim();
  const snapshot = loadSec(projectRoot).snapshot;
  const goal = (snapshot.loop?.goals ?? []).find((g) => g.id === key);
  if (!goal) {
    const known = (snapshot.loop?.goals ?? []).map((g) => g.id).join(", ") || "(none declared)";
    return { ok: false, errors: [`${key || "(no id)"} is not a goal of this run. Declared: ${known}`] };
  }
  if (text.length < 20) {
    return {
      ok: false,
      errors: [
        `reason must be at least 20 characters (got ${text.length}). Say WHAT YOU NEED: ` +
          `"需要一个挂着 /api 的实例，以及一个普通用户账号，才能验证这条链的最后一跳" — not "stuck".`,
      ],
    };
  }
  if (goal.state === "met") return { ok: false, errors: [`${key} is met — nothing is blocked`] };
  if (goal.state === "abandoned") return { ok: false, errors: [`${key} is abandoned — nothing is blocked`] };
  // `met` is COMPUTED from the findings, not stored on the goal, so the stored state above cannot see it —
  // without this a model could block a goal it had already satisfied and pause the run for nothing.
  const satisfaction = goalStates(snapshot, [goal], projectRoot)[0];
  if (satisfaction?.met) {
    return {
      ok: false,
      errors: [
        `${key} is ALREADY satisfied by ${satisfaction.matched.join(", ")} — nothing is blocked. ` +
          `If the evidence does not hold, fix the finding instead (sec_update), do not block.`,
      ],
    };
  }
  if (goal.publicReach && goalExposureMode(goal, snapshot) === "assumed" &&
      goalHasActionableSourceWork(snapshot, projectRoot)) {
    return { ok: false, errors: [
      `${key} uses a static public-exposure premise and source work remains. Continue reviewing open surfaces, source candidates and chain hops; park a single gated path in sec_research instead of blocking the entire goal. A live host is not required for this goal.`,
    ] };
  }
  const next: SecGoal = { ...goal, state: "blocked", blockedReason: text };
  if (!appendSecEvent(projectRoot, { type: "goal_updated", at, id: key, goal: next })) {
    return { ok: false, errors: ["the goal could not be written to the log"] };
  }
  return {
    ok: true,
    value: next,
    warnings: [
      "The run will PAUSE and name this, rather than burning rounds on something it cannot do. Resume after you provide it.",
    ],
  };
}

/** Record one constraint. Injected into every brief and printed in the report. */
export function recordConstraint(projectRoot: string, input: ConstraintInput, at = nowIso()): Result<SecConstraint> {
  const snapshot = loadSec(projectRoot).snapshot;
  if (!snapshot.loop) return { ok: false, errors: ["no run in this project"] };
  const validated = validateConstraintInput(input);
  if (!validated.ok) return { ok: false, errors: validated.errors };
  const constraint: SecConstraint = {
    id: nextConstraintId(snapshot.loop.constraints ?? []),
    kind: validated.value.kind,
    text: validated.value.text,
  };
  if (!appendSecEvent(projectRoot, { type: "constraint_recorded", at, constraint })) {
    return { ok: false, errors: ["the constraint could not be written to the log"] };
  }
  return { ok: true, value: constraint, warnings: validated.warnings };
}

// -----------------------------------------------------------------
// THE GOAL DECLARATION ROUND — round 1 of a \`/goalsec\` run
// -----------------------------------------------------------------
//
// The rules are ARTEX's (\`agent/goals.go\`), and the phrasing is kept close on purpose — it is the part that
// took them a rewrite to get right:
//
//   * A GOAL IS A FINAL VERIFIABLE RESULT.
//   * NOT goals: information gathering, reconnaissance, endpoint scanning; vulnerability analysis and
//     verification processes; attack steps and exploitation means; result verification steps.
//   * CONSTRAINTS ARE EXTRACTED FIRST AND SEPARATELY, self-contained, never invented.
//
// What differs is that these goals are CHECKED MECHANICALLY afterwards (\`goalStates\`), so the brief can say
// exactly what will satisfy each one — which is more useful than "make sure it really is done".
/** Prepend the wrap-up warning to a brief, after its first line (the round banner). */
function withWrapUp(brief: string, warning?: string): string {
  const w = warning;
  if (!w) return brief;
  const nl = brief.indexOf("\n");
  if (nl < 0) return brief + "\n\n" + w;
  return brief.slice(0, nl + 1) + "\n" + w + "\n" + brief.slice(nl + 1);
}

export function renderSecGoalBrief(
  snapshot: TreeSnapshot,
  objective: string,
  round: number,
  /** The loop the DISPATCH is being decided on — `snapshot.loop` is one settle behind it. */
  loop: AuditLoopState | null | undefined = snapshot.loop,
): string {
  const lines: string[] = [];
  const declared = snapshot.loop?.goals ?? [];
  const constraints = snapshot.loop?.constraints ?? [];
  lines.push(`[SEC ROUND ${round} — GOAL DECLARATION]`);
  lines.push("");
  lines.push(`Objective: ${objective}`);
  lines.push("");
  const required = objectiveRequirements(objective);
  if (required.needsRce && !declared.some((goal) => reachesTheBar(goal.impact))) {
    lines.push("**原目标要求 RCE 结果：至少声明一条 RCE impact 目标。其它漏洞若只是利用链起点，不能单独替代终点。**");
  }
  if (required.via.length > 0) lines.push(`**原目标指定的链路起点**：${required.via.join("、")}；结果目标会自动要求这些中间能力通过 chainOf 和逐跳 path 连接到终点。`);
  if (required.publicReach || required.authPath) {
    lines.push(`**原目标的路径条件**：${required.publicReach ? "公网入口必须有可定位证据；" : ""}${required.authPath ? `认证路径=${required.authPath}。` : ""}这些条件会自动附在结果目标上。`);
  }
  lines.push("");
  lines.push("这一轮**不分析代码**。这一轮决定「**什么算完**」——之后每一轮都朝这里走，跑完也按这个收尾。");
  // A REPEATED DECLARATION ROUND IS A DEADLOCK SOMEBODY SHOULD SEE. The loop cannot leave this phase until a
  // goal exists, so a model that keeps reading code instead of declaring burns rounds — and the plateau would
  // eventually stop it with a reason about the project, when the truth is that it never said what it was for.
  // THE LIVE LOOP, not the snapshot: the settle that just advanced the stall counter happened in this same
  // tick, so reading the snapshot would report the count from before it.
  const declarationStalls = loop?.stallRounds ?? 0;
  if (declarationStalls >= 1) {
    lines.push("");
    lines.push("**这个运行还没有任何目标，已经连续 " + declarationStalls + " 轮没有产出。** 没有目标就没有终点线，循环不会离开这一轮。");
    lines.push("现在只需要一件事：用 `sec_goal` 写下「什么算完成」。不确定就先写最接近的那条 —— 之后可以 `abandon`。");
  }
  lines.push("");
  lines.push("--- 目标 = 最终可核验的结果 ---");
  lines.push("**目标不是过程。**以下内容**禁止**作为目标：");
  lines.push("  - 信息收集、侦察、端点扫描");
  lines.push("  - 漏洞分析与验证过程");
  lines.push("  - 攻击步骤、利用手段");
  lines.push("  - 结果验证步骤");
  lines.push("");
  lines.push("一条目标要能被**记录在案的东西**判定为完成。判据包括：");
  lines.push("  - `impact` —— 攻击者得到什么（`rce-arbitrary` / `auth-bypass` / `file-read` …）");
  lines.push("  - `preAuth` —— 从不认证的位置算起吗");
  lines.push("  - `via` —— 明确指定的中间能力必须出现在同一条有证据的组合链里");
  lines.push("  - 首跳必须有可独立核验的外部输入来源；只写一个函数参数不等于攻击者可控");
  lines.push("  - 没有 `assumptions`（[假设] 的跳不算）、没有 `blockers`（被门挡住的不算达成）");
  lines.push("  - 若目标设定公网可达，需有源码路由证据或原始产物绑定的动态端点见证；实际部署验证模式还需部署可达性和版本基线");
  lines.push("  - 若目标允许认证绕过，需把认证前绕过发现与后续终点连接成一条链");
  lines.push("");
  lines.push("目标要写成**本次要求的结果**，然后给出同口径的 impact。下面只是字段格式示例，不要把示例当成额外目标：");
  lines.push("```");
  if (required.needsRce) {
    lines.push(`sec_goal text="${required.via.length ? `沿 ${required.via.join("、")} 找到命令执行链` : "找到可核验的命令执行结果"}" impact="rce-arbitrary"${required.via.length ? ` via=[${required.via.map((value) => `"${value}"`).join(",")}]` : ""}`);
  } else if (/文件读|读取.*文件|file.read/i.test(objective)) {
    lines.push(`sec_goal text="读出一个受限文件" impact="file-read"${required.via.length ? ` via=[${required.via.map((value) => `"${value}"`).join(",")}]` : ""}`);
  } else if (/ssrf/i.test(objective)) {
    lines.push('sec_goal text="确认可控请求触达内部服务" impact="ssrf"');
  } else {
    lines.push('sec_goal text="<本次要证明的具体安全结果>" impact="<对应的稳定小写类别>"');
  }
  lines.push("```");
  lines.push("");
  lines.push("**不臆造**：用户没提到的目标不要加。一个目标达成不了就如实写，之后可以用");
  lines.push("`sec_goal abandon=G-0001 reason=\"<为什么够不到>\"` 关掉它 —— 它会作为**未达成**印在报告里，");
  lines.push("而不是被悄悄删掉。");
  lines.push("");
  lines.push("--- 操作约束（先抽，再拆目标）---");
  lines.push("从目标里找出操作者对「**可以做什么 / 不可以做什么**」的明确规定：");
  lines.push("  - `kind=deny` —— 禁止的操作（\"不得对生产库做写操作\"、\"禁止爆破\"、\"不碰 /admin 以外的接口\"）");
  lines.push("  - `kind=allow` —— 明确允许 / 限定的范围（\"只测 /api 前缀\"、\"只看源码，不跑 PoC\"）");
  lines.push("");
  lines.push("**必须自包含**：写死具体路径 / 主机 / 类名。不许写「当前目标」「该接口」—— 一轮之后没人知道");
  lines.push("那指的是什么。目标里**确实没有**约束就跳过，**不许编**。");
  lines.push("");
  lines.push("```");
  lines.push('sec_constraint kind=deny  text="不得对目标数据库执行写操作"');
  lines.push('sec_constraint kind=allow text="只测 /admin 和 /api 两个前缀"');
  lines.push("```");
  lines.push("");
  lines.push("约束会进入**每一轮简报的顶部**，并且印在报告里 —— 声明的边界要能压过「再看一个入口」的冲动。");
  lines.push("下一轮登记与目标有关的入口、能力起点、控制条件、数据流和终点；仅在目标涉及时追认证边界。源码目标核对路由注册与认证门槛；编译目标可用原始产物哈希、结构化逐跳证据和 sec_dynamic_verify 的目标侧动态见证。实际部署验证模式另需部署可达性和版本基线。用 `sec_surface` 列位置，用 `sec_research` 维护 coverage 和候选链。");
  lines.push("");
  if (declared.length > 0 || constraints.length > 0) {
    lines.push("--- 已声明 ---");
    for (const g of declared) {
      lines.push(`  ${g.id} [${g.state}] ${g.impact}${g.via?.length ? ` · 经由 ${g.via.join("、")}` : ""}${g.preAuth === true ? " · 认证前" : ""}${g.count > 1 ? ` · ${g.count} 条` : ""} — ${g.text}`);
    }
    for (const c of constraints) lines.push(`  ${c.id} ${c.kind}: ${c.text}`);
    lines.push("");
    lines.push("**再声明完（或已经够了）就结束这一轮** —— 下一轮会开始真正的侦察，目标已经在那里等着。");
    lines.push("");
  }
  return lines.join("\n");
}

/** The compact goal + constraint block carried by every later brief. */
export function renderGoalBlock(snapshot: TreeSnapshot, projectRoot?: string, compact = false): string {
  const goals = snapshot.loop?.goals;
  if (!Array.isArray(goals)) return "";
  const constraints = snapshot.loop?.constraints ?? [];
  const states = goalStates(snapshot, goals, projectRoot);
  if (compact) {
    const lines = [`--- 目标摘要（${goalTally(states)}）---`];
    for (const constraint of constraints) lines.push(`  ${constraint.kind === "allow" ? "允许" : "禁止"}：${constraint.text}`);
    for (const state of states) {
      const goal = state.goal;
      const via = goalRequiredVia(goal, snapshot);
      lines.push(`  ${goal.id} [${state.met ? "达成" : goal.state}] ${goal.impact}` +
        `${goal.preAuth !== undefined ? ` · preAuth=${goal.preAuth}` : ""}` +
        `${goal.publicReach ? ` · 公网=${goalExposureMode(goal, snapshot)}` : ""}` +
        `${goal.authPath ? ` · authPath=${goal.authPath}` : ""}` +
        `${via.length ? ` · via=${via.join("→")}` : ""}` +
        `${goal.count > 1 ? ` · 需 ${goal.count} 条` : ""}` +
        `${goal.requireReproduced ? " · 需复现" : ""}` +
        ` — ${clip(goal.text, 90)}`);
      if (!state.met && goal.state === "open") {
        const nearest = closestToGoal(snapshot, goal, projectRoot);
        if (nearest?.gaps.length) lines.push(`    最近线索 ${nearest.finding.id}：${nearest.gaps.slice(0, 2).join("；")}`);
        const matching = snapshot.findings.filter((finding) => finding.impact === goal.impact);
        if (matching.length > 0 && matching.every((finding) => finding.pursuitClosed) &&
            !(goal.publicReach && goalExposureMode(goal, snapshot) === "assumed" &&
              goalHasActionableSourceWork(snapshot, projectRoot))) {
          lines.push("    ⚠ 这条路已经被你自己关上了；继续扫清单**不会改变这个结论**。核对后用 sec_goal block= 或 sec_goal abandon= 记录原因。");
        }
      }
    }
    const audit = goalAuditReadiness(snapshot, projectRoot);
    lines.push(`  审计范围 ${audit.status}：待核查 ${audit.pending.length}、工具盲区 ${audit.blindSpots.length}` +
      (audit.pending.length ? `；优先 ${audit.pending.slice(0, 2).join("；")}` : ""));
    if (projectRoot && audit.pending.length > 0) {
      const source = goalSourceInventory(snapshot, projectRoot);
      const sample = ["sink", "bridge", "entry"].flatMap((kind) =>
        source.pending.filter((item) => item.kind === kind).slice(0, 1));
      if (sample.length > 0) lines.push(`  源码候选：${sample.map((item) => `${item.kind} ${item.file}:${item.line}`).join("；")}`);
    }
    lines.push("  攻击者输入来源和未证实的跳均须独立核验；完整记录按需读取。");
    return lines.join("\n");
  }
  const actionableSourceWork = goalHasActionableSourceWork(snapshot, projectRoot);
  const hasOriginalArtifacts = Boolean(projectRoot && readTargetManifest(projectRoot)?.artifacts.length);
  const lines: string[] = [];
  lines.push(`--- 目标（${goalTally(states)}）---`);
  if (states.length === 0) {
    lines.push("  （一个都没声明 —— 这一轮是声明轮：`sec_goal` / `sec_constraint`）");
  }
  for (const st of states) {
    const g = st.goal;
    const actionableCompiledWork = hasOriginalArtifacts && snapshot.findings.some((finding) =>
      finding.impact === g.impact && !finding.pursuitClosed);
    const via = goalRequiredVia(g, snapshot);
    const tag = st.met ? "✅ met" : g.state === "abandoned" ? "⊘ abandoned" : g.state === "blocked" ? "⏸ blocked" : "open";
    const where =
      st.met && st.matched.length > 0
        ? ` —— 由 ${st.matched.join(", ")} 达成`
        : g.state === "abandoned"
          ? ` —— ${clip(g.abandonedReason ?? "", 80)}`
          : st.shortBy > 0 && g.count > 1
            ? ` —— 还差 ${st.shortBy} 条`
            : "";
    lines.push(`  ${g.id} [${tag}]  ${g.impact}${via.length ? ` · 经由 ${via.join("、")}` : ""}${g.preAuth === true ? " · 认证前" : g.preAuth === false ? " · 认证后" : ""}${g.publicReach ? ` · 公网入口（${goalExposureMode(g, snapshot) === "verified" ? "实际部署" : "静态前提"}）` : ""}${g.authPath ? ` · 路径 ${g.authPath}` : ""}${g.count > 1 ? ` · ${g.count} 条` : ""}${where}`);
    lines.push(`      ${clip(g.text, 110)}`);
    if (g.state === "blocked" && (actionableSourceWork || actionableCompiledWork)) lines.push(
      "      已记录的阻塞仍留在历史中；若源码或原始编译产物加授权的动态目标仍可核验，继续逐跳取证，不能把插件缺源码适配当成必须等待操作者。",
    );
    // What would satisfy it, said at the point of use rather than in a rule the model read in round 1.
    if (!st.met && (g.state === "open" || (g.state === "blocked" && (actionableSourceWork || actionableCompiledWork)))) {
      lines.push(
        `      达成条件：一条 finding 满足 impact=${g.impact}` +
          (g.preAuth !== undefined ? `、preAuth=${g.preAuth}` : "") +
          (g.publicReach ? (goalExposureMode(g, snapshot) === "verified" ? "、公网入口及部署/版本证据" : "、静态或动态的外部入口证据") : "") +
          (g.authPath ? `、认证路径=${g.authPath}` : "") +
          (via.length ? `、chainOf 与逐跳源码或编译目标路径连接 ${via.join("、")}` : "") +
          "、攻击者输入来源到结果的可定位 path；源码规则或原始产物哈希、认证证据、两端锚点与 sec_dynamic_verify 的目标侧随机见证均可参与独立核验" +
          "、**无 assumptions**、**无 blockers**" +
          (g.requireReproduced ? "、且有当前 `verification.verdict === \"reproduced\"` 或受支持的 GP 动态见证" : ""),
      );
      const nearest = closestToGoal(snapshot, g, projectRoot);
      if (nearest?.gaps.length) {
        lines.push(`      最近线索 ${nearest.finding.id} 尚缺：${nearest.gaps.slice(0, 3).join("；")}`);
      }
      // ---- THE RUN MAY HAVE ALREADY CLOSED THE ONLY DOOR TO THIS GOAL ----------------------
      //
      // Measured on a real run: a `high` rce-arbitrary preAuth finding with its pursuit CLOSED on a
      // four-way refutation ("docstore 只听回环，对外不可达 —— 架构性门槛"). The run then swept for another
      // twenty rounds and was stopped by the goal-distance plateau, which reported "离终点没有更近一步" —
      // true, and useless: the conclusion was already reached, and the thing left to do was DECIDE, not
      // search. This block puts that decision in front of the model while a round is still available.
      //
      // It only fires when EVERY finding that matches the goal's impact has a closed pursuit, so there is
      // no route left through the goal's own class — not "you have not found it yet".
      const approaches = snapshot.findings.filter((f) => f.impact === g.impact);
      const stillOpen = approaches.filter((f) => !f.pursuitClosed);
      if (approaches.length > 0 && stillOpen.length === 0 &&
          !(g.publicReach && goalExposureMode(g, snapshot) === "assumed" && actionableSourceWork)) {
        const best = closestToGoal(snapshot, g, projectRoot);
        lines.push("");
        lines.push(`      ⚠ **这条路已经被你自己关上了。** 命中 impact=${g.impact} 的发现全都结束了追索：`);
        for (const f of approaches.slice(0, 3)) {
          lines.push(`        ${f.id} —— ${clip(f.pursuitClosed ?? "", 160)}`);
        }
        if (best) {
          lines.push(`      最接近的一次：${describeApproach(best)}`);
        }
        lines.push(
          "      继续扫清单\*\*不会改变这个结论\*\*。现在做一个决定，而不是再消耗一轮：",
        );
        lines.push(
          `        · 源码与编译产物的可核验路径均已查完且确实需要操作者提供材料 → \`sec_goal block=${g.id} reason="需要什么"\`，` +
            "运行会暂停并把话说给操作者",
        );
        lines.push(
          `        · 这件事在本部署确实不可达 → \`sec_goal abandon=${g.id} reason="为什么不可达"\`，` +
            "报告会把它印成「未达成」，这是诚实的结果",
        );
      } else if (stillOpen.length > 0 && stillOpen.every((f) => (f.blockers ?? []).length > 0)) {
        // Not closed, but gated: name what the goal is actually waiting on, so a round can be spent on it
        // instead of on the next item in the list.
        const best = closestToGoal(snapshot, g, projectRoot);
        if (best && best.matchesTarget && best.blockers > 0) {
          lines.push(
            `      最近的一次：${describeApproach(best)} —— 攻它的门（\`sec_update ${best.finding.id} ...\` 或用 \`sec_dig\`）比扫下一个条目更接近目标。`,
          );
        }
      }
    }
  }
  if (states.length > 0) {
    const audit = goalAuditReadiness(snapshot, projectRoot);
    lines.push(`  审计范围：${audit.complete ? "已交代" : [
      ...(audit.pending.length ? [`待核查 ${audit.pending.join("；")}`] : []),
      ...(audit.blindSpots.length ? [`工具盲区 ${audit.blindSpots.join("；")}`] : []),
    ].join("；")}`);
    if (projectRoot) {
      const source = goalSourceInventory(snapshot, projectRoot);
      const observed = snapshot.findings.filter((finding) => !finding.pursuitClosed)
        .flatMap((finding) => [finding.impact, finding.category].filter((value): value is string => Boolean(value)));
      const capabilities = capabilityLeads(snapshot.loop?.goals?.flatMap((goal) =>
        [goal.impact, ...goalRequiredVia(goal, snapshot)]) ?? [], observed);
      if (capabilities.length > 0) {
        lines.push("  跨类别追查方向（只是可能的转换，不能据此宣称链条成立）：");
        for (const lead of capabilities.slice(0, 5)) {
          lines.push(`    ${lead.capability} → ${lead.next}：须核实 ${lead.requires}`);
        }
      }
      lines.push(`  扫描范围：源码文件 ${source.scannedFiles}、代码行 ${source.scannedLines}；非支持格式 ${source.unsupportedFiles}、排除的文件 ${source.excludedFiles}、排除的目录 ${source.excludedDirectories}、过大源码文件 ${source.skippedOversized.length}、不可读目录 ${source.unreadableDirectories.length}。`);
      if (source.languageCoverage.length > 0) lines.push(`  语言核验覆盖：${source.languageCoverage.map((item) => `${item.language} ${item.files} 文件（${item.checks.length ? "有限逐跳核验" : "仅候选扫描"}）`).join("、")}。`);
      if (source.unsupportedSamples.length > 0) lines.push(`  非支持格式样例：${source.unsupportedSamples.slice(0, 4).join("、")}。`);
      if (source.excludedSamples.length > 0 || source.excludedDirectorySamples.length > 0) {
        lines.push(`  排除路径样例：${[...source.excludedSamples, ...source.excludedDirectorySamples].slice(0, 4).join("、")}。`);
      }
      if (source.truncated) lines.push(`  扫描未完成：${source.reason}；过大文件：${source.skippedOversized.slice(0, 4).join("、") || "无"}。`);
      if (source.exploratory.length > 0) lines.push(`  探索性跨类别线索 ${source.exploratory.length} 个；这些图谱祖先仅供择优追查，不计入必须逐点结案的范围。`);
      if (source.pending.length > 0) {
        lines.push("  源码扫描提示的待核查候选点（规则匹配不是漏洞结论）：");
        const pendingEntries = source.pending.filter((item) => item.kind === "entry");
        const entryGroups = new Map<string, SourceCandidate[]>();
        for (const item of pendingEntries) {
          const group = entryGroups.get(item.file) ?? [];
          group.push(item);
          entryGroups.set(item.file, group);
        }
        const citedEntry = new Set(snapshot.findings.flatMap((finding) => finding.path ?? [])
          .filter((step) => step.file && step.line)
          .map((step) => `${step.file}\0${step.line}`));
        const linked = (item: SourceCandidate): boolean => citedEntry.has(`${item.file}\0${item.line}`);
        const entrySample = [...entryGroups.values()]
          .sort((left, right) => Number(right.some(linked)) - Number(left.some(linked)))
          .map((group) => group.find(linked) ?? group[0]!)
          .slice(0, 5);
        if (pendingEntries.length > 0) lines.push(`  入口按文件分组：${entryGroups.size} 组、${pendingEntries.length} 个待核查；每组先看一个代表，沿目标终点反查相关处理函数，再处理组内其余入口。`);
        const review = [
          ...source.pending.filter((item) => item.kind === "sink").slice(0, 3),
          ...source.pending.filter((item) => item.kind === "bridge").slice(0, 3),
          ...entrySample,
        ];
        for (const item of review) {
          lines.push(`    ${item.kind}${item.capability ? `(${item.capability})` : ""} ${item.file}:${item.line} — source=${JSON.stringify(clip(item.signal, 100))}`);
        }
        lines.push("  优先从目标终点、最短能力转换及入口各取若干点追查，再处理剩余候选。");
        const bridge = source.pending.filter((item) => item.kind === "bridge").slice(0, 4);
        if (bridge.length > 0) {
          lines.push("  优先核对的跨类别候选点：");
          for (const item of bridge) lines.push(`    ${item.capability} ${item.file}:${item.line} — ${item.relation}`);
        }
        lines.push("  逐点读取上下文后，用 `sec_observe file=… line=… candidateKind=entry|sink|bridge candidateDisposition=reachable|guarded|irrelevant|unknown text=\"结论和理由\"` 结案。bridge 还需 candidateCapability。guarded/irrelevant 还需 candidateBasis=[{file,line,role:guard|configuration|scope}]；候选或依据文件变化会重新待核查。unknown 仍待核查。");
      }
    }
    lines.push("  目标命中是里程碑；已评估范围、未解线索和部署未知项仍须在报告中交代。");
  }
  if (constraints.length > 0) {
    lines.push("");
    lines.push("--- 操作约束（最高优先级，压过下面一切「再看一个入口」的冲动）---");
    for (const c of constraints) lines.push(`  ${c.kind === "allow" ? "允许" : "禁止"}: ${c.text}`);
  }
  lines.push("");
  return lines.join("\n");
}

// -----------------------------------------------------------------
// THE COMBINE ROUND — spending a round on what two findings reach together
// -----------------------------------------------------------------
//
// The contract tells every brief that "各自独立成立的漏洞并列不算一条链" and that a chain's hops must be
// driven by each other. That is a RULE, not a slot: the model reads it, then spends the round on the item
// the loop handed over, and the combination question is whatever it has time left for. The three most
// expensive chains in a real audit — SSRF + an internal admin panel, upload + traversal + a parser, an
// auth bypass in one file + a sink in another — each need a round whose ONLY job is to see the pair.
//
// So one round is allocated to it, with three things the analyze brief cannot give:
//   * the FULL findings list (that brief truncates at 30, which is exactly the field a chain hides in);
//   * what each finding OFFERS, derived mechanically from its class — a reader comparing ten one-line
//     titles will not notice that one gives a file write and another executes a file;
//   * the contract's clause, verbatim, because "parallel bugs are not a chain" is the part that is easy
//     to launder.

/** How many rounds must pass before another combine round. A pass that runs every round stops the audit. */
export const COMBINE_COOLDOWN = 6;

/** The fewest findings a combine round can be worth starting with — one finding has nothing to pair with. */
export const COMBINE_MIN_FINDINGS = 2;

/**
 * Is a combine round due?
 *
 * Deliberately cheap and mechanical: enough findings to pair, and no combine round recently. It does NOT
 * try to guess whether a pair exists — that is the round's question, and a heuristic that answered it
 * would be a worse answer.
 */
export function shouldCombine(snapshot: TreeSnapshot): boolean {
  if (snapshot.findings.length === 0) return false;
  // COMBINE IS TRIGGERED BY WHAT LANDED, NOT BY HOW MANY TURNS PASSED.
  //
  // The old rule was "no combine in the last six rounds". That is a cadence, and a cadence is exactly what a
  // researcher should not have: if three findings arrive in two rounds, that is precisely when they should be
  // looked at together; if none arrive for twenty rounds there is nothing new to combine and the prompt would
  // be busywork.
  //
  // So the trigger is the FINDINGS since the last combine — two is enough, because two is the smallest set
  // where "do these combine?" has an answer. The round-based window survives only as a floor for a sweep,
  // where rounds and enumerations are the same axis.
  const rounds = snapshot.roundRecords;
  let lastCombineAt: number | null = null;
  let findingsAtLastCombine = 0;
  for (let i = rounds.length - 1; i >= 0; i -= 1) {
    if (rounds[i]!.kind !== "combine") continue;
    lastCombineAt = rounds[i]!.round;
    findingsAtLastCombine = rounds[i]!.findingCountAtStart ?? 0;
    break;
  }
  const fresh = snapshot.findings.length - findingsAtLastCombine;
  if (fresh < COMBINE_MIN_FINDINGS) {
    if (Array.isArray(snapshot.loop?.goals) && snapshot.observations.some((observation) =>
      observation.findingId && snapshot.findings.some((finding) => finding.id === observation.findingId) &&
      (lastCombineAt === null || observation.round > lastCombineAt))) return true;
    // Nothing new to combine. A SWEEP keeps its old cadence (that is what the window was for); a goal run
    // simply does not combine this round.
    const isGoal = Array.isArray(snapshot.loop?.goals);
    if (isGoal || lastCombineAt === null) return false;
    for (let i = rounds.length - 1, back = 0; i >= 0 && back < COMBINE_COOLDOWN; i -= 1, back += 1) {
      if (rounds[i]!.kind === "combine") return false;
    }
    return true;
  }
  return true;
}

/**
 * What this finding OFFERS a chain, derived mechanically from its class.
 *
 * Not an assessment — a restatement of the category in the terms a chain is built from: a value, a write,
 * a position, a credential, an execution. It exists so ten findings can be compared as PARTS rather than
 * as titles, which is the comparison the round is for.
 */
export function capabilityOf(f: { category: string; impact?: string }): string {
  // Coerced: this is called on whatever the record holds, and a hand-edited log can put a number here.
  const impact = asText(f?.impact);
  if (impact.startsWith("rce")) return "执行能力（能否作为本次终点取决于目标）";
  if (impact === "file-write") return "写文件";
  if (impact === "file-read") return "读文件";
  if (impact === "auth-bypass") return "跨过认证（拿到一个位置）";
  if (impact === "db-superuser") return "数据库高权限";
  if (impact === "blind-injection") return "盲注反馈能力";
  if (impact === "info-disclosure") return "泄露信息";
  switch (asText(f?.category)) {
    case "path-traversal":
    case "arbitrary-file-read":
      return "读文件（路径可控）";
    case "arbitrary-file-write":
      return "写文件（路径可控）";
    case "file-upload":
      return "在服务器上落一个文件";
    case "ssrf":
      return "服务器替你去访问（出网 / 触内网）";
    case "sqli":
    case "nosqli":
      return "读/改数据库";
    case "command-injection":
    case "ssti":
    case "deserialization":
    case "rce":
      return "执行代码的能力";
    case "auth-bypass":
    case "privilege-escalation":
    case "idor":
      return "跨过一道访问控制";
    case "hardcoded-secret":
      return "一个凭据";
    case "xxe":
      return "读文件 / 出网（解析器代劳）";
    case "open-redirect":
      return "把请求引到别处";
    case "info-disclosure":
      return "泄露信息（路径、版本、密钥）";
    case "misconfiguration":
      return "一个可直接利用的配置";
    default:
      return "（未归类的原始能力）";
  }
}

/**
 * The COMBINE round's brief.
 *
 * The findings are printed in full — no cap — because the pair is what this round is for, and a truncated
 * field is where the pair hides. That is the one place in this mode where an uncapped list is right.
 */
export function renderSecCombineBrief(snapshot: TreeSnapshot, objective: string, round: number): string {
  const lines: string[] = [];
  const goals = snapshot.loop?.goals;
  const goalMode = Array.isArray(goals);
  lines.push(`[SEC ROUND ${round} — COMBINE]`);
  lines.push("");
  lines.push(`Objective: ${objective}`);
  lines.push("");
  lines.push("这一轮**不分析新地方**。这一轮只做一件事：看已记录的东西能不能拼起来。");
  lines.push("");
  lines.push(goalMode ? "--- 本次目标与组合判据 ---" : "--- 验收标准里的【组合】（原文）---");
  if (goalMode) {
    for (const goal of goals) {
      lines.push(`  ${goal.id}：impact=${goal.impact}${goal.via?.length ? `，经由 ${goal.via.join(" → ")}` : ""}` +
        `${goal.preAuth === true ? "，认证前" : ""}${goal.publicReach ? "，公网入口" : ""}${goal.authPath ? `，认证路径=${goal.authPath}` : ""} — ${goal.text}`);
    }
  }
  lines.push(
    "链的每一跳必须由**上一跳的产物驱动**（A 写 → B 读 → B 的 sink）。各自独立成立的漏洞**并列不算一条链**。",
  );
  lines.push("");
  lines.push("--- 已经记录的全部发现（没有截断）---");
  for (const f of snapshot.findings) {
    const where = f.location ? ` @ ${f.location.file}:${f.location.line}` : "";
    const auth = f.preAuth === true ? " 认证前" : f.preAuth === false ? " 需认证" : "";
    const chain = f.chainOf && f.chainOf.length > 0 ? ` ⛓ 链(${f.chainOf.join("+")})` : "";
    const assumptions = f.assumptions && f.assumptions.length > 0 ? ` [${f.assumptions.length} 个假设]` : "";
    lines.push(`  ${f.id} [${f.severity ?? "未定级"}${auth}] ${f.category}${chain}${assumptions}${where}`);
    lines.push(`      ${clip(f.title, 120)}`);
    lines.push(`      能提供：${capabilityOf(f)}`);
    if (f.poc) lines.push(`      PoC 已有`);
  }
  const linked = snapshot.observations.filter((observation) => observation.findingId &&
    snapshot.findings.some((finding) => finding.id === observation.findingId));
  if (linked.length > 0) {
    lines.push("", "--- 与发现相关的代码事实 ---");
    for (const observation of linked.slice(-20)) {
      lines.push(`  ${observation.id} → ${observation.findingId}: ${clip(observation.text, 160)}${observation.location ? ` @ ${observation.location.file}:${observation.location.line}` : ""}`);
    }
  }
  lines.push("");
  lines.push("--- 怎么判断一条链 ---");
  lines.push("对每一对，问三个问题，三个都要答得上才是链：");
  lines.push("  1. **谁能驱动谁** —— A 的产物是 B 的输入吗？（A 写下的文件，正是 B 解析的那个？）");
  lines.push("  2. **中间有没有断点** —— A 到 B 之间还缺什么？缺的就写进 `assumptions`，标 `[假设]`。");
  if (goalMode) {
    lines.push("  3. **目标条件成立吗** —— 检查入口、认证位置及要求的中间能力；仅实际部署验证模式要求部署和版本证据。");
  } else {
    lines.push("  3. **起点还成立吗** —— 把整条链放到【起点】下看：攻击者一开始什么都没有，仍然走得通吗？");
    lines.push("     （链中途需要凭据可以，但**拿凭据那一步也必须无认证可完成**。）");
  }
  lines.push("");
  lines.push("--- 记下来 ---");
  lines.push("```");
  if (goalMode) {
    const goal = goals.find((item) => item.state === "open") ?? goals[0];
    lines.push('sec_finding title="<组合后实际得到的结果>" category="<实际类别>"');
    lines.push(`            chainOf=["F-0001", "F-0007"] impact="${goal?.impact ?? "<目标 impact>"}"` +
      (goal?.preAuth === true ? " preAuth=true" : ""));
    lines.push('            path=[{file:"…",line:1,detail:"调用下一跳",toNext:{kind:"call",status:"supported",carrier:"input",evidenceIds:["O-0001","O-0002"],note:"把 input 作为实参传入"}},{file:"…",line:9,detail:"接收并使用参数"}]');
    lines.push("仅在证据支持时填写该 impact；链尚未到终点就记录当前能力与未证跳，不要照抄示例。");
    lines.push("源码核验可识别简单直接调用、双参数 JS/TS 路由注册、同函数赋值/使用、少数 Node 文件交接与 nextTick 回调，以及 Python requests 响应正文或 pickle 对象赋值后的下一跳消费。能力转换要在 toNext.transfer 记录 product、object、consumption；同一行出现两种操作不等于前者产物驱动后者。其他存储后消费、后续请求、跨服务、复杂回调或未解守卫保持未证实。");
  } else {
    lines.push('sec_finding title="<这两条一起能做什么>" category="<类别>" severity="critical"');
    lines.push('            chainOf=["F-0001", "F-0007"] impact="rce-arbitrary" preAuth=true');
    lines.push('            path=[{file:"…",line:1,detail:"A 写下这个"},{file:"…",line:9,detail:"B 读它并执行"}]');
  }
  lines.push("```");
  lines.push("");
  lines.push("**链不需要自己的物证** —— 它的物证就是它的部件，每条部件都已带物证。");
  lines.push("但你必须写清楚：**这两条一起能到哪里，攻击者因此得到什么**。");
  lines.push("");
  lines.push("--- 如果确实连不起来 ---");
  lines.push(
    "用 `sec_observe` 记一句结论（哪几对看过、为什么不成立，带 `file:line`）—— **这样这一轮不算空手**，",
  );
  lines.push("而且下一轮不用重看。不要为了交差把两条不相干的东西写成一条链。");
  return lines.join("\n");
}

// -----------------------------------------------------------------
// The attack surface — the work list
// -----------------------------------------------------------------
//
// This is what turns "go and look" into an ANALYSIS.
//
// Without a list the loop can only hand over a note and a set of unread directories;
// there is no record of what has been looked at, no way to tell progress from
// idleness, and no way to give the model a specific target. With it:
//
//   - the loop ASSIGNS the next open item, so the analysis is systematic rather than
//     whatever the model felt like reading;
//   - `cleared` is a first-class result, so "I read this and it is guarded" counts as
//     progress and stops the next round re-reading it;
//   - the report can say examined N of M, which is the honest answer to "how much of
//     this project did the run actually analyse".
//
// The items are COORDINATES, not claims — that is what keeps this mode distinct from
// the hypothesis tree. `POST /diag/ping` is a place; "the ping handler reaches
// system() without a check" is an assertion about it. Enumerating places must not
// require asserting anything first, or the mode is back to the gate it exists to
// avoid.

export interface SurfaceInput {
  title: string;
  kind?: SecSurfaceKind;
  file?: string;
  line?: number;
  artifactLocation?: ArtifactAddress;
  categories?: string[];
  /** Prerequisites. See SecSurface.requires. */
  requires?: string[];
  round?: number;
  /** Raise to jump the queue. See `SecSurface.priority`. */
  priority?: number;
}

/**
 * The surface item's own gate, and it is deliberately weak.
 *
 * A title and a kind, nothing more. A `file` is not required: the whole point of an
 * entrypoint is that it is reachable from OUTSIDE the code, so demanding a line
 * number would exclude exactly the items that matter most.
 */
export function validateSurface(input: SurfaceInput): Result<SurfaceInput> {
  const errors: string[] = [];
  if (typeof input.title !== "string" || input.title.trim() === "") {
    errors.push("title is required — say what the item is (a route, a function, a boundary)");
  }
  if (input.kind !== undefined && !(SEC_SURFACE_KINDS as readonly string[]).includes(input.kind)) {
    errors.push(`kind must be one of ${SEC_SURFACE_KINDS.join("|")}`);
  }
  // THE FOUR CODE KINDS ARE COORDINATES, so they need a line. `file` is already a weaker claim ("this
  // whole file") and `other` is the honest catch-all — both may carry a file without a line, and the
  // requirement below (in `recordSurface`) decides what they still have to say about it.
  const kind = input.kind ?? "other";
  if (input.artifactLocation && (input.file || input.line !== undefined)) {
    errors.push("use either a source file:line or a binary artifactLocation, not both");
  }
  if (input.artifactLocation && (!/^0x[0-9a-f]+$/i.test(input.artifactLocation.address) ||
      !/^[a-f0-9]{64}$/.test(input.artifactLocation.sha256) || !input.artifactLocation.file)) {
    errors.push("artifactLocation needs an original file, SHA-256 and exact hexadecimal address");
  }
  const needsLine = kind === "entrypoint" || kind === "sink" || kind === "boundary" || kind === "file";
  if (typeof input.file === "string" && input.file.trim() !== "" && needsLine && typeof input.line !== "number") {
    errors.push(
      `\`line\` is required when \`file\` is given for kind "${kind}" — a coordinate needs a line. ` +
        `Use kind="other" for something you can only place at file level.`,
    );
  }
  return errors.length === 0 ? { ok: true, value: input, warnings: [] } : { ok: false, errors };
}

function nextSurfaceId(snapshot: TreeSnapshot): string {
  let max = 0;
  for (const s of snapshot.surfaces) {
    const m = /^S-(\d+)$/.exec(s.id);
    if (m) max = Math.max(max, Number(m[1]));
  }
  return `S-${String(max + 1).padStart(4, "0")}`;
}

export function recordSurface(projectRoot: string, input: SurfaceInput, at = nowIso()): Result<SecSurface> {
  const check = validateSurface(input);
  if (!check.ok) return { ok: false, errors: check.errors };
  if (input.artifactLocation && (!readTargetManifest(projectRoot)?.artifacts.some((item) =>
      item.file === input.artifactLocation!.file && item.sha256 === input.artifactLocation!.sha256) ||
      !artifactHashMatches(projectRoot, input.artifactLocation.file, input.artifactLocation.sha256))) {
    return { ok: false, errors: ["binary surface must cite a current original artifact from sec_target"] };
  }
  if (input.file && readTargetManifest(projectRoot)?.artifacts.some((item) => item.file === input.file)) {
    return { ok: false, errors: ["compiled artifacts need artifactLocation={file,sha256,address}; file:line is a source coordinate"] };
  }
  const snapshot = loadSec(projectRoot).snapshot;
  const title = input.title.trim();
  const surfaceWarnings: string[] = [];

  // ---- A CLAIM OF A COORDINATE HAS TO CARRY ONE ----------------------------------------
  //
  // `entrypoint` / `sink` / `boundary` say "this is a place in the code". A place nobody can be pointed at
  // costs a whole analysis round whose first job is finding it — and a list of twenty of those is exactly
  // the "enumerated from impressions, not from reading" failure this check exists to stop. Measured: an
  // item can otherwise be recorded as `"auth"` and consume the same round as a located route.
  //
  // The vaguer kinds stay recordable, because refusing them would throw away a place the model genuinely
  // noticed — `file` ("this whole file looks load-bearing") and `other` ("something here, I cannot name
  // it"). Those are accepted, WARNED about, and ranked BELOW every located item, so a vague entry can
  // never take the round a located one would have used.
  //
  // A DEEP RUN IS EXEMPT: its items are sub-QUESTIONS ("does the guard read the same parameter the
  // handler does?"), and a question that already had a line would be an answer.
  const isDeep = Boolean(snapshot.loop?.deep);
  if (!isDeep) {
    const kind = input.kind ?? "other";
    const located = Boolean(input.artifactLocation || typeof input.file === "string" && input.file.trim() !== "");
    if (!located && (kind === "entrypoint" || kind === "sink" || kind === "boundary")) {
      return {
        ok: false,
        errors: [
          `a ${kind} needs \`file\` + \`line\` — ${kind} claims "this is a place in the code", and a place ` +
            `nobody can be pointed at costs a whole round just to find.`,
          `If you know the file but not the line, record it as kind="other" with file=<path> — that is an ` +
            `honest weaker claim, and it will be worked AFTER every located item.`,
          `If you have not read it yet, read it first: ${title} is a place, not a hunch.`,
        ],
      };
    }
    if (!located) {
      surfaceWarnings.push(
        `${title} has no \`file\` — recorded, but it is UNLOCATED: every located item goes first, so this one ` +
          `may never get a round. Its analysis round would start by finding it.`,
      );
    }
  }

  // A ROUND WITH NO CLASS HAS NO DEPTH AXES. Not a refusal — a classification can honestly come later —
  // but the round that follows is measurably weaker, and the model should know before it spends one.
  //
  // Only for the COORDINATE kinds: `file` ("this whole file looks load-bearing") and `other` ("something
  // here") are exactly the items whose class nobody can name yet, and warning on every one of them would
  // turn the warning into wallpaper — which is how the important warnings stop being read.
  const entryCategories = normalizeSurfaceCategories(input.categories);
  const coordinateKind =
    input.kind === "entrypoint" || input.kind === "sink" || input.kind === "boundary";
  if (entryCategories.length === 0 && !isDeep && coordinateKind) {
    surfaceWarnings.push(
      `${title} 没有 \`categories\` —— 派到它的那一轮**不会带上任何深度轴**，只能给通用问题。` +
        `先猜一个也行（sec_update <id> categories=[...]），有类别才有“这一类的决定性一问”。`,
    );
  }

  // fault, and refusing it would make the model handle a rejection it cannot act on.
  const existing = snapshot.surfaces.find((s) => s.title.trim() === title);
  if (existing) return { ok: true, value: existing, warnings: [`already enumerated as ${existing.id}`] };
  // The id this item WILL have — the dependency checks below need it before the record exists.
  const newId = nextSurfaceId(snapshot);

  // ---- THE DEPENDENCIES, CHECKED BEFORE ANYTHING IS WRITTEN -------------------------------
  //
  // A prerequisite that does not exist is refused like a cycle is: an item waiting on an answer that can
  // never arrive looks exactly like an item waiting its turn, and the run would quietly carry a dead
  // entry to the end. `requires` is also cleaned of duplicates and of itself.
  let requires = [...new Set((input.requires ?? []).map((r) => r.trim().toUpperCase()).filter(Boolean))];
  // A BAD DEPENDENCY LOSES THE EDGE, NOT THE ITEM.
  //
  // Refusing the record threw away a place the model had just found, over a field that exists to help
  // ORDERING. The item is recorded; an edge naming something missing, itself, or closing a cycle is
  // DROPPED with a reason in the warnings, so the model can fix it with sec_update and still has its item.
  const dependencyWarnings: string[] = [];
  if (requires.length > 0) {
    const known = snapshot.surfaces.map((x) => x.id).join(", ") || "(none yet)";
    const selfRef = requires.filter((r) => r === newId);
    if (selfRef.length > 0) dependencyWarnings.push(`dropped self-reference ${selfRef.join(", ")} — an item cannot wait on itself.`);
    const missing = requires.filter((r) => r !== newId && !snapshot.surfaces.some((x) => x.id === r));
    if (missing.length > 0) {
      dependencyWarnings.push(
        `dropped ${missing.join(", ")} — not on this run's attack surface yet (recorded: ${known}). Record it with sec_surface, then sec_update ${newId} requires=[...].`,
      );
    }
    const kept = requires.filter((r) => !selfRef.includes(r) && !missing.includes(r));
    const safe: string[] = [];
    for (const r of kept) {
      if (wouldCycle(snapshot, newId, [r])) {
        dependencyWarnings.push(`dropped ${r} — that edge would close a cycle, and a cycle never unblocks.`);
      } else {
        safe.push(r);
      }
    }
    requires = safe;
  }

  const surfaceSourceFingerprint = input.file ? sourceFileFingerprint(projectRoot, input.file) : undefined;
  const surface: SecSurface = {
    id: newId,
    at,
    round: typeof input.round === "number" && input.round > 0 ? input.round : snapshot.rounds,
    kind: input.kind ?? "other",
    title,
    ...(typeof input.file === "string" && input.file
      ? { location: { file: input.file, line: typeof input.line === "number" ? Math.max(1, Math.floor(input.line)) : 1 } }
      : {}),
    ...(input.artifactLocation ? { artifactLocation: input.artifactLocation } : {}),
    ...(typeof input.file === "string" && input.file && surfaceSourceFingerprint
      ? { sourceFingerprints: [{ file: input.file, fingerprint: surfaceSourceFingerprint }] }
      : {}),
    ...(entryCategories.length > 0 ? { categories: entryCategories } : {}),
    ...(requires.length > 0 ? { requires } : {}),
    ...(typeof input.priority === "number" && Number.isFinite(input.priority) && input.priority !== 0
      ? { priority: Math.floor(input.priority) }
      : {}),
    status: "open",
  };
  // THE MAP OUTLIVES THE RUN; THE CLAIMS DO NOT. An enumerated place is a fact about the project, so a
  // later run with a different objective should not have to find it again — but a clearance belongs to the
  // run that made it and is deliberately NOT promoted. Best-effort: a read-only project still audits.
  try {
    const ref = readActiveRun(projectRoot);
    const run = ref?.run ?? "main";
    // ONE stamp, taken once. Calling it twice (the argument, then the field) spawned git twice per
    // enumerated place AND could label an entry with a different code state than the one it was compared
    // against — the exact inconsistency the stamp exists to rule out.
    const stamp = snapshot.loop?.projectStamp ?? projectStamp(projectRoot);
    appendProjectAssets(projectRoot, run, stamp, [
      {
        at,
        run,
        stamp,
        kind: surface.kind,
        title: surface.title,
        ...(surface.location ? { file: surface.location.file, line: surface.location.line } : {}),
        ...(surface.artifactLocation ? { artifactLocation: surface.artifactLocation } : {}),
        ...(surface.categories && surface.categories.length > 0 ? { categories: [...surface.categories] } : {}),
      },
    ]);
  } catch {
    /* the index is an optimisation, never a reason for a round to fail */
  }
  if (!appendSecEvent(projectRoot, { type: "surface_recorded", at, surface })) {
    return { ok: false, errors: ["the surface item could not be written to the log"] };
  }
  const total = snapshot.surfaces.length + 1;
  const open = snapshot.surfaces.filter((x) => x.status === "open" || x.status === "digging").length + 1;
  return {
    ok: true,
    value: surface,
    warnings: [
      ...surfaceWarnings,
      ...dependencyWarnings,
      ...(total >= SEC_SURFACE_SOFT_CAP
        ? [
            `SURFACE AT ${total} ITEMS (soft ceiling ${SEC_SURFACE_SOFT_CAP}). It was recorded — refusing it would lose it — but the run is now committed to at least ${open} more round(s).`,
            "Analyse before enumerating further: `sec_surface` again only for a place that matters MORE than what is already waiting.",
          ]
        : []),
    ],
  };
}

/**
 * Mark an item examined and CLEARED.
 *
 * The reason is required and that is the whole value of the operation. "Nothing
 * found" is not a reason — it is the absence of one. A clearance that cannot name
 * the guard it found is a clearance nobody can check, and it would let a whole area
 * be marked done on the strength of a shrug.
 */
export function clearSurface(
  projectRoot: string,
  id: string,
  reason: string,
  guardLocation?: { file: string; line: number },
  testedClasses?: readonly string[],
  at = nowIso(),
): Result<SecSurface> {
  const text = asText(reason).trim();
  // THE BAR IS THE ARTIFACT, NOT THE WORD COUNT — and not a long sentence about nothing either.
  //
  // This used to require 20 characters unconditionally, and a real clearance like "查询是参数绑定的，没有拼接"
  // (13 characters, WITH file:line 9) was refused: prose length was standing in for evidence because there
  // was nothing else to measure. There is something else now, so the length falls to 6 when a guard location
  // is supplied.
  //
  // But length alone never caught the case it was really about. "nothing found" is 13 characters and says
  // nothing, and lowering the bar would have let it through. So the content-free reasons are named.
  const CONTENTLESS =
    /^(nothing|nothing found|none|n\/a|na|ok|safe|no issue|not exploitable|no vuln|no vulnerability|没发现问题|没有问题|正常的|正常|安全|无|没有|看了没有问题|不存在问题)$/i;
  if (CONTENTLESS.test(text.replace(/[\s.。!！]+$/g, ""))) {
    return {
      ok: false,
      errors: [
        `${id} cannot be cleared with "${text}" — say WHICH guard you found and where, because that is ` +
          "the absence of a reason rather than one. 说清楚你找到的是**哪个守卫**，以及它在哪一行。",
      ],
    };
  }
  const hasGuardEarly = asText(guardLocation?.file).trim().length > 0 && (asNum(guardLocation?.line) ?? 0) > 0;
  const minReason = hasGuardEarly ? 6 : 20;
  if (text.length < minReason) {
    return {
      ok: false,
      errors: [
        `${id} cannot be cleared with "${text}" — say WHICH guard you found and where. ` +
          (hasGuardEarly
            ? "六字以上即可，但要说清是什么守卫。"
            : "没有 file:line 的时候，理由必须自己把守卫说清楚（至少 20 字）—— " +
              "或者补上 file=<path> line=<n>，那比任何描述都强。") +
          'A clearance that cannot name one is a clearance nobody can check, and "nothing found" is ' +
          "the absence of a reason rather than one.",
      ],
    };
  }
  // A CLEARANCE IS AN ARTIFACT TOO, and this is the same bar the findings carry.
  //
  // Measured on a real run: the clearances read well ("the role check is enforced in the decorator")
  // and NOT ONE could be checked, because none named a line. A clearance is what bounds the attack
  // surface — "this part was looked at and found guarded" — so on a 0day hunt it carries as much
  // weight as a finding does, and a reason a reader cannot open is a shrug with good grammar.
  //
  // The guard is not always in the handler: a framework default lives in the config, a middleware in
  // the pipeline registration, a base class in the base class. Those are lines too, and they are the
  // right ones to cite.
  // WITHOUT A LOCATION IT IS STILL A RESULT — a weaker one, and SAID SO.
  //
  // The rule used to refuse the clearance outright, which forced a model that had genuinely established
  // "this whole module is never built" to either invent a line number or record nothing. Recording nothing
  // is worse: the item stays open and a later round reads the same files again. So it is accepted and
  // marked UNCCHECKABLE in the report — which is what it is — instead of being made unrecordable.
  // The guard location is coerced here, once, so every use below sees a string and a number.
  const guardFile = asText(guardLocation?.file).trim();
  const guardLine = asNum(guardLocation?.line) ?? 0;
  const noLocation = !guardFile || !(guardLine > 0);
  const guard = noLocation ? undefined : { file: guardFile, line: Math.max(1, Math.floor(guardLine)) };

  const snapshot = loadSec(projectRoot).snapshot;
  const item = snapshot.surfaces.find((s) => s.id === asText(id).trim().toUpperCase());
  if (!item) {
    const known = snapshot.surfaces.map((s) => s.id).join(", ") || "(none)";
    return { ok: false, errors: [`${id} is not a surface item of this run. Items: ${known}`] };
  }
  // A SECOND clear is ALLOWED and overwrites: the common case is a model that cleared without a guard
  // location and then found one, and refusing that would leave the weaker record in place. When it covers no
  // new class it is not progress, so the round is scored as producing nothing — the honest outcome, rather
  // than an error message for something that is a legitimate correction.
  const wasAlreadyCleared = item.status === "cleared";

  // ---- ONE CLASS AT A TIME --------------------------------------------------------------
  //
  // A surface item carries the CLASSES worth checking at one place: `POST /datasource/save` with
  // ["sqli", "auth-bypass", "deserialization"] says "check this route from three angles". Clearing the ITEM
  // closed all three at once, so a run that traced only the sql string marked the route as handled — and
  // the `尚未分析` list dropped it, so the auth-bypass question was never asked again. That is a missed
  // check WRITTEN AS A GUARD, which is the one thing this design forbids everywhere else.
  //
  // So: with `testedClasses`, the clearance covers exactly those classes and the item stays open until all
  // of them are covered. Without it, the item closes whole — but the round is TOLD it just closed every
  // class on the strength of one reason, because that is a weaker result and it must not read like a
  // stronger one.
  const cats = (item.categories ?? []).map((c) => c.trim().toLowerCase()).filter(Boolean);
  const known = new Set(cats);
  const warnings: string[] = [];

  if (cats.length === 0) {
    // No classes declared: nothing finer to clear. This is the old behaviour and it is still honest,
    // because the item never claimed to be more than one question.
    //
    // `testedClasses` is NOT silently dropped here: refusing to acknowledge an argument is the same defect
    // as dropping a field on the way through an allowlist, one layer up.
    const ignoredClasses = Array.isArray(testedClasses)
      ? testedClasses.map((c) => asText(c).trim()).filter(Boolean)
      : [];
    const patch = updateSurface(
      projectRoot,
      item.id,
      { status: "cleared", clearedReason: text, ...(guard ? { guardLocation: guard } : {}) },
      at,
    );
    if (!patch.ok) return patch;
    return {
      ok: true,
      value: patch.value,
      warnings: [
        ...patch.warnings,
        ...(ignoredClasses.length > 0
          ? [
              `${item.id} 没有声明任何类别，所以 testedClasses=${ignoredClasses.join(", ")} 没有作用 —— ` +
                `整条被关掉了。要按角度分别记，先 sec_update id=${item.id} categories=... 声明它们，下一轮再清。`,
            ]
          : []),
        ...(noLocation
          ? [
              `${item.id} 没有类别，也没有守卫位置 —— 报告会把它标成 UNCCHECKABLE，没人能打开那行去核对。`,
            ]
          : []),
      ],
    };
  }

  // A class the item never declared is a fact the loop should record, not silently absorb.
  const asked = Array.isArray(testedClasses) ? testedClasses.map((c) => asText(c).trim().toLowerCase()).filter(Boolean) : [];
  const unknown = asked.filter((c) => !known.has(c));
  const targeted = asked.filter((c) => known.has(c));
  // A LIST THAT WAS GIVEN AND MATCHED NOTHING IS A MISTAKE, NOT AN OMISSION.
  //
  // The branch below treats "no classes named" as "close the item whole", which is right when the field
  // was OMITTED. But a model that passed `testedClasses: ["ldap-injection"]` on an item whose classes are
  // [sqli] meant to clear ldap-injection — one class nobody declared — and would instead have closed the
  // WHOLE item, marking sqli handled without anyone tracing it. That is the exact defect the per-class
  // ledger was built to stop, reached through the front door.
  if (asked.length > 0 && targeted.length === 0) {
    return {
      ok: false,
      errors: [
        `${item.id} was not cleared: none of ${asked.join(", ")} is a class of this item (declared: ${cats.join(", ")}).`,
        `不传 testedClasses 是「整条关闭」，传一个都不匹配的列表不是 —— 它会被当成整条关闭，` +
          `而这正好会把没人查过的角度标成已检查。`,
        `要不就传本条目声明过的类别，要不就用 sec_update id=${item.id} categories=... 先把它补进去。`,
      ],
    };
  }
  if (unknown.length > 0) {
    warnings.push(
      `未声明过的类别被忽略：${unknown.join(", ")}（本条目声明的是 ${cats.join(", ")}）。` +
        `如果那确实是一个新角度，用 sec_update id=${item.id} categories=... 补上，再清它。`,
    );
  }

  let next: SecClearedClass[];
  if (targeted.length === 0) {
    // NO testedClasses: close the item whole, and say what that means.
    next = cats.map((c) => ({ category: c, reason: text, ...(guard ? { guardLocation: guard } : {}), at }));
    warnings.push(
      `你没有说明查了哪些类别，所以 ${item.id} 的全部 ${cats.length} 个类别（${cats.join(", ")}）被一次性关掉了。` +
        `这是一条「按断言清除」：报告会把它和「按类别清除」分开计数。` +
        `只想关掉查过的那几个，就传 testedClasses=[...]，剩下的会留在工作清单上。`,
    );
  } else {
    // Keep what was already cleared, add these. A repeat is a no-op, not an error — a model re-clearing the
    // same class with a better guard should be able to overwrite, and the newest reason is the one to trust.
    const byCat = new Map<string, SecClearedClass>();
    for (const c of item.clearedClasses ?? []) byCat.set(c.category, c);
    for (const c of targeted) {
      byCat.set(c, { category: c, reason: text, ...(guard ? { guardLocation: guard } : {}), at });
    }
    next = cats.map((c) => byCat.get(c)).filter((c): c is SecClearedClass => c !== undefined);
  }

  // "I cleared it again" is worth saying whether or not the item happens to be fully closed already: the
  // round added no coverage, so the model should know the record did not move.
  if (next.length === (item.clearedClasses ?? []).length && targeted.length > 0) {
    if (wasAlreadyCleared || targeted.every((c) => (item.clearedClasses ?? []).some((cc) => cc.category === c))) {
      warnings.push(
        `${item.id} 之前就已记录过 ${targeted.join(", ")}，这次没有新增任何类别 —— 记录被更新了，但覆盖面没变。`,
      );
    }
  }
  const covered = new Set(next.map((c) => c.category));
  const remaining = cats.filter((c) => !covered.has(c));
  const allCleared = remaining.length === 0;

  const patch = updateSurface(
    projectRoot,
    item.id,
    {
      clearedClasses: next,
      ...(allCleared
        ? {
            status: "cleared" as const,
            // The item-level reason stays the human summary; the per-class guards live in `clearedClasses`.
            clearedReason:
              next.length === 1
                ? text
                : `全部 ${next.length} 个类别已检查：${next.map((c) => c.category).join(", ")}`,
            ...(guard ? { guardLocation: guard } : {}),
          }
        : {}),
    },
    at,
  );
  if (!patch.ok) return patch;

  if (!allCleared) {
    warnings.unshift(
      `${item.id} 仍然 OPEN —— 还差 ${remaining.join(", ")}。` +
        `剩下的类别留在工作清单上，` +
        `已经查过的（${covered.size}/${cats.length}）不会再有第二次 round。`,
    );
  }
  if (noLocation) {
    warnings.push(
      `${item.id} 的这次清除没有守卫位置，报告会标成 UNCCHECKABLE —— 没人能打开那一行核对。` +
        `有位置时传 file=<path> line=<n>。`,
    );
  }
  if (allCleared && next.some((c) => !c.guardLocation)) {
    warnings.push(
      `${item.id} 已整体清除，但其中 ${next.filter((c) => !c.guardLocation).map((c) => c.category).join(", ")} 没有守卫位置 —— 报告逐个类别标注。`,
    );
  }
  return { ok: true, value: patch.value, warnings: [...patch.warnings, ...warnings] };
}

/**
 * `sec_dig` — "I am not finished with this item; give me another round."
 *
 * A NAMED ACTION rather than a status the model sets, for the same reason `sec_clear` is:
 * an action can carry its own rule, and the rule here is a budget.
 *
 * Why it exists at all: before this, an item got ONE round. A round spent genuinely
 * tracing something that needed a second pass recorded nothing, moved no status, and so
 * counted as unproductive — the model paid a plateau slot for being thorough, and the
 * cheap way out was to close the item hastily.
 */
export function digSurface(
  projectRoot: string,
  id: string,
  digBudget = SEC_DIG_BUDGET,
  at = nowIso(),
): Result<SecSurface> {
  const item = loadSec(projectRoot).snapshot.surfaces.find((s) => s.id === id);
  if (!item) return { ok: false, errors: [`${id} is not on this run's attack surface`] };
  if (item.status === "cleared") {
    return {
      ok: false,
      errors: [
        `${id} is CLEARED — a clearance names a guard, and asking for depth does not undo it.`,
        `If the guard turned out not to hold, reopen it with sec_reopen ${id} \"<why the guard fails>\"`,
        "(Before this said `sec_update … status=open`, which does not exist — sec_update takes a FINDING id and has no status field, so the model was sent to a dead end and the item could not be reopened at all.)",
      ],
    };
  }
  const spent = item.digRounds ?? 0;
  // A GRANTED DIG BUDGET IS THE ONE THAT APPLIES to this item (see `escalateItem`).
  const budgetForItem = digBudget + (item.digBonus ?? 0);
  if (spent >= budgetForItem) {
    return {
      ok: false,
      errors: [
        `${id} has had ${spent} depth round(s), which is the budget (${budgetForItem}).`,
        "Finish it: `sec_finding` if you found something, `sec_clear` with the guard if you did not.",
        "A depth round that never ends is the same as never deciding.",
      ],
    };
  }
  return updateSurface(projectRoot, id, { status: "digging" }, at);
}

/**
 * `sec_reopen` — the named opposite of `sec_clear`.
 *
 * It had to exist. `digSurface` refused a cleared item and told the model to reopen it, and there
 * was NO WAY TO DO THAT: `sec_update` takes a finding id and has no status field, so the model got
 * "S-0001 is not a finding in this run" and the item stayed cleared forever. A refusal that names a
 * command which does not exist is worse than a refusal that names nothing — it sends the model to a
 * dead end and looks like a tool bug from the inside.
 *
 * The reason is required for the same reason `sec_clear` requires one: a clearance asserts a guard
 * holds, and withdrawing that assertion is a claim too.
 */
export function reopenSurface(projectRoot: string, id: string, reason: string, at = nowIso()): Result<SecSurface> {
  const text = asText(reason).trim();
  if (text.length < 20) {
    return {
      ok: false,
      errors: [
        `${id} cannot be reopened with "${text}" — say why the guard does not hold.`,
        "A clearance asserts that something protects this code; withdrawing that is a claim too, and an" ,
        "empty one tells the next round nothing about what changed.",
      ],
    };
  }
  const item = loadSec(projectRoot).snapshot.surfaces.find((s) => s.id === id);
  if (!item) return { ok: false, errors: [`${id} is not on this run's attack surface`] };
  if (item.status !== "cleared") {
    return { ok: false, errors: [`${id} is ${item.status}, not cleared — there is nothing to reopen.`] };
  }
  // Status only. `clearedReason` stays in the log as history and is simply not printed once the
  // status is no longer `cleared` — the report filters on status, so a stale reason cannot leak.
  return updateSurface(projectRoot, id, { status: "open" }, at);
}

export function updateSurface(
  projectRoot: string,
  id: string,
  patchIn: SecSurfacePatch,
  at = nowIso(),
): Result<SecSurface> {

  const snapshot = loadSec(projectRoot).snapshot;
  // A NULL PATCH IS NOT A CRASH. The tool layer builds this object, but these functions are also called by
  // tests and embedders, and a throw here escapes as "Extension ... error".
  let patch: SecSurfacePatch = patchIn ?? {};
  // A PATCH THAT CHANGES DEPENDENCIES GETS THE SAME CHECKS as a fresh record — otherwise `sec_update`
  // becomes the way to introduce a cycle that `sec_surface` refuses.
  // Same rule as recordSurface: keep the item, drop the offending edges, say which and why.
  const dependencyWarnings: string[] = [];
  if (patch.requires !== undefined) {
    const wanted = [...new Set(patch.requires.map((r) => r.trim().toUpperCase()).filter(Boolean))];
    const selfRef = wanted.filter((r) => r === id);
    const missing = wanted.filter((r) => r !== id && !snapshot.surfaces.some((x) => x.id === r));
    if (selfRef.length > 0) dependencyWarnings.push(`dropped self-reference ${selfRef.join(", ")}.`);
    if (missing.length > 0) {
      dependencyWarnings.push(`dropped ${missing.join(", ")} — not on this run's surface yet. Record it with sec_surface first.`);
    }
    const kept = wanted.filter((r) => !selfRef.includes(r) && !missing.includes(r));
    const accepted: string[] = [];
    const dropped: string[] = [];
    for (const r of kept) {
      if (wouldCycle(snapshot, id, [r])) dropped.push(r);
      else accepted.push(r);
    }
    if (dropped.length > 0) {
      dependencyWarnings.push(`dropped ${dropped.join(", ")} — each would close a cycle, and a cycle never unblocks.`);
    }
    patch = { ...patch, requires: accepted };
  }

  const existing = snapshot.surfaces.find((s) => s.id === id);
  if (!existing) return { ok: false, errors: [`${id} is not on this run's attack surface`] };

  if (patch.artifactLocation) {
    const artifact = patch.artifactLocation;
    if (!artifact.file || !/^[a-f0-9]{64}$/.test(artifact.sha256) ||
        !/^0x[0-9a-f]+$/i.test(artifact.address)) {
      return { ok: false, errors: [`${id} binary reanchor needs file, SHA-256 and hexadecimal address`] };
    }
    if (!readTargetManifest(projectRoot)?.artifacts.some((item) => item.file === artifact.file &&
        item.sha256 === artifact.sha256) || !artifactHashMatches(projectRoot, artifact.file, artifact.sha256)) {
      return { ok: false, errors: [`${id} binary reanchor needs a current original artifact from sec_target`] };
    }
    patch = { ...patch, location: null, sourceFingerprints: [], status: "open", findingId: null,
      reopenReason: "binary address reanchored; review its finding link again" };
  } else if (patch.location) {
    if (readTargetManifest(projectRoot)?.artifacts.some((item) => item.file === patch.location!.file)) {
      return { ok: false, errors: [`${id} is a compiled artifact; reanchor with artifactLocation={file,sha256,address}`] };
    }
    const fingerprint = sourceFileFingerprint(projectRoot, patch.location.file);
    if (!fingerprint || !sourceLineFingerprint(projectRoot, patch.location.file, patch.location.line)) {
      return { ok: false, errors: [`${id} reanchor needs a current project file and positive existing line`] };
    }
    patch = { ...patch, artifactLocation: null, sourceFingerprints: [{ file: patch.location.file, fingerprint }],
      status: "open", findingId: null, reopenReason: "surface location reanchored; review its finding link again" };
  } else if (patch.sourceFingerprints !== undefined) {
    const current = existing.location && sourceFileFingerprint(projectRoot, existing.location.file);
    if (!current || patch.sourceFingerprints.length !== 1 ||
        patch.sourceFingerprints[0]?.file !== existing.location?.file ||
        patch.sourceFingerprints[0]?.fingerprint !== current) {
      return { ok: false, errors: [`${id} source fingerprint must match its current location`] };
    }
  }

  // CHANGING AN ITEM'S CLASSES RECONCILES THE CLEARANCES, or the ledger stops describing the item.
  //
  // Two ways this used to go wrong, both silent:
  //
  //   ADD a class to a CLEARED item (sqli -> sqli+ssrf): the item stayed `cleared`, so the work list never
  //   handed it back and nobody ever looked at ssrf. The report printed "1/2 checked" beside a cleared item
  //   — the ledger was honest and the work list was not.
  //
  //   REMOVE a class: the clearance for it stayed on the item, so the report could print a guard for an angle
  //   the item no longer claims — evidence for a question nobody is asking any more.
  //
  // So the clearances are pruned to the declared classes, and an item that no longer has every class covered
  // goes back to `open`. Reopening is the conservative direction: an untraced angle costs a round, a
  // mistakenly-cleared one costs the audit.
  const classWarnings: string[] = [];
  if (patch.categories !== undefined) {
    patch = { ...patch, categories: normalizeSurfaceCategories(patch.categories) };
    const declared = new Set(patch.categories);
    const kept = (existing.clearedClasses ?? []).filter((c) => declared.has(c.category));
    const droppedForGood = (existing.clearedClasses ?? []).length - kept.length;
    if (droppedForGood > 0) {
      classWarnings.push(
        `deleted ${droppedForGood} clearance(s) for classes this item no longer declares — 那些角度的守卫记录不再属于这个条目，` +
          `要保留就先 sec_update categories=... 把它加回去。`,
      );
    }
    if (kept.length !== (existing.clearedClasses ?? []).length) patch = { ...patch, clearedClasses: kept };
    const covered = new Set(kept.map((c) => c.category));
    const uncovered = [...declared].filter((c) => !covered.has(c));
    const effectiveStatus = patch.status ?? existing.status;
    if (effectiveStatus === "cleared" && uncovered.length > 0) {
      classWarnings.push(
        `${id} went back to OPEN: 现在声明的类别里 ${uncovered.join(", ")} 没有任何清除记录。` +
          `一个未查过的角度会花掉一轮，一个被误标为已查的角度会花掉整次审计。`,
      );
      patch = { ...patch, status: "open" };
    }
  }

  const after = applySurfacePatchForCheck(existing, patch);
  if (after.status === "examined") {
    const linkedFinding = snapshot.findings.find((item) => item.id === after.findingId);
    const linkError = surfaceFindingLinkError(projectRoot, after, linkedFinding);
    if (linkError) return { ok: false, errors: [`${id} cannot be marked examined: ${linkError}`] };
  }
  // A REASON IS REQUIRED; THE GUARD LOCATION IS NOT (see clearSurface — an unlocatable clearance is
  // recorded and marked uncheckable rather than made unrecordable).
  if (after.status === "cleared" && !after.clearedReason) {
    return { ok: false, errors: [`${id} cannot be cleared without a reason — see clearSurface`] };
  }
  // The timestamp is STAMPED here rather than taken from the caller, and it is part
  // of the patch because that is the only way it reaches the log. An earlier version
  // built a `stamped` object, never used it, and asserted the field onto the patch
  // through `unknown` — which type-checked and did nothing at all.
  const full: SecSurfacePatch = {
    ...patch,
    ...(patch.status !== undefined && patch.status !== "open" && !existing.examinedAt ? { examinedAt: at } : {}),
  };
  if (!appendSecEvent(projectRoot, { type: "surface_updated", at, id, patch: full })) {
    return { ok: false, errors: ["the update could not be written to the log"] };
  }
  const written = loadSec(projectRoot).snapshot.surfaces.find((s) => s.id === id)!;
  return { ok: true, value: written, warnings: [...dependencyWarnings, ...classWarnings] };
}

/** The same current-source and exact-coordinate check governs every finding-to-surface link. */
function surfaceFindingLinkError(projectRoot: string, surface: SecSurface | undefined,
  finding: Pick<SecFinding, "location" | "artifactLocation" | "path" | "sourceFingerprints"> | undefined): string | undefined {
  if (!surface || !finding) return "surface and finding must exist with a located surface";
  if (surface.artifactLocation) {
    const anchor = surface.artifactLocation;
    if (!readTargetManifest(projectRoot)?.artifacts.some((item) => item.file === anchor.file &&
        item.sha256 === anchor.sha256) || !artifactHashMatches(projectRoot, anchor.file, anchor.sha256)) {
      return "binary surface artifact is missing or its SHA-256 changed; reanchor it";
    }
    return finding.artifactLocation?.file === anchor.file &&
      finding.artifactLocation.sha256 === anchor.sha256 &&
      sameHexAddress(finding.artifactLocation.address, anchor.address)
      ? undefined : `finding does not cite this binary surface address: ${anchor.file}@${anchor.address}`;
  }
  if (!surface.location) return "surface has no current source or binary coordinate";
  const { file, line } = surface.location;
  if (readTargetManifest(projectRoot)?.artifacts.some((item) => item.file === file)) {
    return `legacy binary file:line ${file}:${line} is not an address; reanchor with artifactLocation`;
  }
  const current = sourceFileFingerprint(projectRoot, file);
  if (!current || !sourceLineFingerprint(projectRoot, file, line)) return "surface source location is missing or unreadable";
  if (!surface.sourceFingerprints?.some((item) => item.file === file && item.fingerprint === current)) {
    return "surface has no current source fingerprint; reanchor the current location before closing it";
  }
  if (![finding.location, ...(finding.path ?? [])].some((item) => item?.file === file && item.line === line)) {
    return `finding does not cite this surface's source location: ${surface.id} is ${file}:${line}. ` +
      "Link it only after the finding path actually passes through that location";
  }
  if (!finding.sourceFingerprints?.some((item) => item.file === file && item.fingerprint === current)) {
    return "finding's source evidence is missing or stale";
  }
  return undefined;
}

/** Identify historical or newly stale examined links without changing the run. */
export function surfaceLinkProblems(projectRoot: string, snapshot: TreeSnapshot):
  Array<{ id: string; reason: string }> {
  return snapshot.surfaces.flatMap((surface) => {
    if (surface.status !== "examined") return [];
    const finding = snapshot.findings.find((item) => item.id === surface.findingId);
    const reason = surfaceFindingLinkError(projectRoot, surface, finding);
    return reason ? [{ id: surface.id, reason }] : [];
  });
}

function surfaceSnapshotForEvidence(projectRoot: string, snapshot: TreeSnapshot):
  { snapshot: TreeSnapshot; invalid: Array<{ id: string; reason: string }> } {
  const invalid = surfaceLinkProblems(projectRoot, snapshot);
  if (!invalid.length) return { snapshot, invalid };
  const reasons = new Map(invalid.map((item) => [item.id, item.reason]));
  return { invalid, snapshot: { ...snapshot,
    surfaces: snapshot.surfaces.map((item) => reasons.has(item.id)
      ? { ...item, status: "open", findingId: undefined,
        reopenReason: `unverified examined link: ${reasons.get(item.id)}` } : item),
    findings: snapshot.findings.map((item) => item.surfaceId && reasons.has(item.surfaceId)
      ? { ...item, surfaceId: undefined } : item),
  } };
}

/** Persist corrections as append-only events; the original mistaken links stay in history. */
export function reconcileSurfaceLinks(projectRoot: string, runDir?: string): { reopened: string[]; errors: string[] } {
  const snapshot = runDir === undefined ? loadSec(projectRoot).snapshot : loadSecIn(projectRoot, runDir)?.snapshot;
  if (!snapshot) return { reopened: [], errors: ["the selected run could not be read"] };
  const reopened: string[] = [];
  const errors: string[] = [];
  for (const problem of surfaceLinkProblems(projectRoot, snapshot)) {
    const surface = snapshot.surfaces.find((item) => item.id === problem.id)!;
    const at = nowIso();
    const patch: SecSurfacePatch = { status: "open", findingId: null,
      reopenReason: `prior examined link ${surface.findingId ?? "(none)"} could not be verified: ${clip(problem.reason, 280)}` };
    const event = { type: "surface_updated" as const, at, id: surface.id, patch };
    const written = runDir === undefined ? appendSecEvent(projectRoot, event)
      : appendSecEventIn(projectRoot, runDir, event);
    if (written) {
      reopened.push(surface.id);
      const finding = snapshot.findings.find((item) => item.id === surface.findingId);
      if (finding?.surfaceId === surface.id) {
        const correction = { type: "finding_updated" as const, at, id: finding.id,
          patch: { surfaceId: null } };
        const cleared = runDir === undefined ? appendSecEvent(projectRoot, correction)
          : appendSecEventIn(projectRoot, runDir, correction);
        if (!cleared) errors.push(`${surface.id}: the finding's old surface link could not be withdrawn`);
      }
    } else errors.push(`${surface.id}: could not append the evidence correction`);
  }
  return { reopened, errors };
}

/** Close an already investigated surface by reusing a located finding, without duplicating it. */
export function examineSurfaceWithFinding(projectRoot: string, surfaceId: string, findingId: string,
  extra: SecSurfacePatch = {}): Result<SecSurface> {
  const snapshot = loadSec(projectRoot).snapshot;
  const surface = snapshot.surfaces.find((item) => item.id === surfaceId);
  const finding = snapshot.findings.find((item) => item.id === findingId);
  const error = surfaceFindingLinkError(projectRoot, surface, finding);
  if (error) return { ok: false, errors: [error] };
  const updated = updateSurface(projectRoot, surfaceId, { ...extra, status: "examined", findingId });
  if (!updated.ok || finding?.surfaceId) return updated;
  const at = nowIso();
  if (!appendSecEvent(projectRoot, { type: "finding_updated", at, id: findingId,
    patch: { surfaceId } })) {
    return { ...updated, warnings: [...updated.warnings,
      "surface was examined, but the finding's back-reference could not be written"] };
  }
  return updated;
}

/** Local mirror of the store's patch application, for the pre-write check only. */
function applySurfacePatchForCheck(surface: SecSurface, patch: SecSurfacePatch): SecSurface {
  return {
    ...surface,
    ...(patch.status !== undefined ? { status: patch.status } : {}),
    ...(patch.sourceFingerprints !== undefined ? { sourceFingerprints: patch.sourceFingerprints } : {}),
    ...(patch.location !== undefined ? { location: patch.location ?? undefined } : {}),
    ...(patch.artifactLocation !== undefined ? { artifactLocation: patch.artifactLocation ?? undefined } : {}),
    ...(patch.findingId !== undefined ? { findingId: patch.findingId ?? undefined } : {}),
    ...(patch.reopenReason !== undefined ? { reopenReason: patch.reopenReason } : {}),
    ...(patch.clearedReason !== undefined ? { clearedReason: patch.clearedReason } : {}),
    ...(patch.guardLocation !== undefined ? { guardLocation: patch.guardLocation } : {}),
  };
}

/**
 * The next item to analyse: the highest PRIORITY, then ENUMERATION order.
 *
 * The plan still governs everything nobody promoted — ties keep insertion order, because
 * `sort` is stable and the comparator returns 0 for equal priorities.
 *
 * What changed, and why: the first design froze the order at "the enumerator's order IS the
 * plan, and nothing re-sorts it". The hole in that was WHEN the plan was written — round 2,
 * with almost nothing read. A model that has spent fifteen rounds tracing data flows knows
 * things it did not know then, and making it walk a stale list is not respecting its
 * judgement; it is overruling its newer judgement with its older one.
 *
 * The hypothesis mode already re-ranks every round. A frozen order was the inconsistent one.
 *
 * What it does NOT do is let the model chase whatever it just thought of: promotion is an
 * explicit act on an item, the item still gets examined one per round, and the brief reports
 * how many items are queued ahead of the plan so over-promoting is visible rather than free.
 */
export function nextOpenSurface(snapshot: TreeSnapshot, digBudget = SEC_DIG_BUDGET): SecSurface | null {
  // `digging` is in the pool: an item you deliberately asked to go deeper on is not
  // finished, and it must not wait behind the whole plan to be continued.
  const open = snapshot.surfaces.filter((s) => s.status === "open" || s.status === "digging");
  if (open.length === 0) return null;
  // A BLOCKED ITEM IS NOT A CANDIDATE. Its prerequisites have not answered the question it depends on,
  // so a round spent on it is a round spent on a premise nobody checked — the exact waste `requires`
  // exists to prevent.
  //
  // This cannot deadlock: the dependency graph is a DAG (cycles are refused at write time), so there is
  // always at least one item whose prerequisites are satisfied as long as any item is open at all.
  const unblocked = open.filter((s) => !isBlocked(snapshot, s));
  if (unblocked.length === 0) return null;
  /**
   * 2 = mid-dig with budget left, 1 = promoted, 0 = the plan, -1 = EXHAUSTED.
   *
   * A digging item outranks even a promoted one: finishing a trace you started is worth
   * more than starting a more promising-looking one, because an abandoned trace is wasted
   * work while an unstarted item is still just an item. Past the budget it drops back to 0
   * — which is what stops a `digging` item that the model has stopped caring about from
   * holding the queue forever.
   *
   * An item that has been handed `MAX_ITEM_ATTEMPTS` rounds without a conclusion goes to
   * -1: still in the queue, still in the report, but only reached when nothing else is left.
   * That is what stops one item from eating the plateau while the rest of the work list
   * waits (see `MAX_ITEM_ATTEMPTS`).
   */
  const rank = (s: SecSurface): number => {
    if (s.status === "digging" && (s.digRounds ?? 0) < digBudget + (s.digBonus ?? 0)) return 2;
    // PROMOTION OUTRANKS EXHAUSTION. The exhausted rule exists to stop an item from eating
    // the plateau unattended, not to forbid it — a model that believes it is close says so
    // with `sec_update <id> priority=1`, and that has to work or the deprioritisation becomes
    // a silent ban on the very item the run was working on.
    // A PROMOTION BUYS NOTHING FOR AN UNLOCATED ITEM. The promotion says "this matters more"; being
    // locatable is the precondition for the round producing anything at all, and a promoted hunch would
    // otherwise spend the round it jumped the queue for on FINDING ITSELF. So a promoted item that nobody
    // can be pointed at rises to plan level and no further, and the `located` tiebreak below orders it
    // behind every real coordinate. For a located item nothing changes: promotion still outranks the plan
    // and still outranks an exhausted one, which is what `priority=1` is for.
    if ((s.priority ?? 0) > 0) return s.location || s.artifactLocation ? 1 : 0;
    // EXHAUSTED, two ways, and BOTH count: the attempt cap (measured on an item the model
    // read five times and recorded nothing), and a dig budget that was SPENT without a
    // conclusion. The second one used to escape — the exhausted rule required
    // `status === "open"`, so a mid-dig item with a spent budget kept rank 0 and was handed
    // every round while digRounds grew past the budget without limit.
    const attemptsSpent = (s.attempts ?? 0) >= MAX_ITEM_ATTEMPTS;
    const digSpent = s.status === "digging" && (s.digRounds ?? 0) >= digBudget + (s.digBonus ?? 0);
    return attemptsSpent || digSpent ? -1 : 0;
  };
  // `focus` REORDERS, it does not merely decorate. It used to be rendered as a banner at the top
  // of every brief and touch nothing else — a setting that says "this run is for rce" while the
  // assignment ignores it is worse than no setting, because the operator stops checking. It sits
  // below `priority` (an explicit act on ONE item) and above plan order: the operator's scope
  // outranks enumeration order, and the model's specific judgement outranks both.
  const focus = snapshot.loop?.focus ?? [];
  const focusHit = (s: SecSurface): number =>
    focus.length > 0 && (s.categories ?? []).some((c) => focus.includes(c)) ? 1 : 0;
  // LOCATED BEFORE UNLOCATED, and ahead of `priority` for a reason: a promoted item nobody can be pointed
  // at would spend the round it jumped the queue for on FINDING ITSELF, while the located one beside it had
  // nothing left to do but be analysed. Promotion is the model's judgement about importance; being locatable
  // is a precondition for the round producing anything at all, and the precondition comes first.
  const located = (s: SecSurface): number => (s.location || s.artifactLocation ? 1 : 0);
  // Ties keep insertion order — `sort` is stable and every term returns 0 — so the plan
  // still governs everything nobody promoted and nothing in scope.
  return (
    [...unblocked].sort(
      (a, b) =>
        rank(b) - rank(a) ||
        located(b) - located(a) ||
        focusHit(b) - focusHit(a) ||
        (b.priority ?? 0) - (a.priority ?? 0),
    )[0] ?? null
  );
}

export interface SurfaceProgress {
  total: number;
  open: number;
  examined: number;
  cleared: number;
  /** Items that produced a finding. */
  productive: number;
  /** Items mid-dig: examined, deliberately not settled. */
  digging: number;
  /**
   * (item x class) pairs the run had an opinion about — the sum of `categories` over every item.
   *
   * THE SECOND DENOMINATOR, and the reason it exists: an item-level count cannot tell "60 of 60 places
   * were checked" from "60 of 60 places had ONE of its three questions answered". A surface item carries
   * the classes worth checking at that place, and until now clearing it closed all of them at once.
   */
  classesTotal: number;
  /** (item x class) pairs actually traced and found guarded. */
  classesCleared: number;
  /** Items with at least one class cleared but not all of them — the run still owes them a round. */
  partiallyCleared: number;
  /**
   * Open items with no location at all.
   *
   * Reported because an unlocated item is a round whose first job is finding the thing, and it sorts BELOW
   * every located item — so it may never be worked. A count is the only way the operator can tell "12 items
   * left" from "12 items left, 5 of which nobody can be pointed at".
   */
  unlocated: number;
  /**
   * Items this run has HANDED AT LEAST ONE ROUND TO.
   *
   * Deliberately separate from `examined`, which counts a STATUS CHANGE and is what the plateau
   * reads. Widening `examined` to include this would make an unproductive round look productive,
   * because the loop increments `attempts` on prepare — the day a round is prepared it would
   * already have produced something. So this is reported and `examined` is left alone.
   */
  attempted: number;
  /**
   * Open items the model has promoted above the plan.
   *
   * Reported so that over-promoting is VISIBLE. The mechanism has no cap — a model can send
   * every item to the front — and the honest defence is not a limit but a number the model
   * can see: "12 items queued ahead of a plan of 30" is a fact it can act on, where a silent
   * reorder is not.
   */
  aheadOfPlan: number;
}

function surfaceCoordinate(surface: SecSurface): string {
  return surface.artifactLocation ? `${surface.artifactLocation.file}@${surface.artifactLocation.address}` :
    surface.location ? `${surface.location.file}:${surface.location.line}` : "";
}

export function surfaceProgress(snapshot: TreeSnapshot): SurfaceProgress {
  const total = snapshot.surfaces.length;
  const cleared = snapshot.surfaces.filter((s) => s.status === "cleared").length;
  const withFinding = snapshot.surfaces.filter((s) => s.findingId).length;
  const open = snapshot.surfaces.filter((s) => s.status === "open" || s.status === "digging");
  // THE SECOND LEDGER. An item-level "examined" cannot distinguish "this place was handled" from "one of
  // the three questions I had about this place was answered". Counted per (item x class) so the report can
  // say both numbers and the gap between them is visible instead of folded into the item count.
  let classesTotal = 0;
  let classesCleared = 0;
  let partiallyCleared = 0;
  for (const s of snapshot.surfaces) {
    const cats = s.categories ?? [];
    if (cats.length === 0) continue;
    classesTotal += cats.length;
    const done = new Set((s.clearedClasses ?? []).map((c) => c.category));
    const covered = cats.filter((c) => done.has(c.trim().toLowerCase())).length;
    classesCleared += covered;
    if (covered > 0 && covered < cats.length) partiallyCleared += 1;
  }
  return {
    total,
    open: open.length,
    // "examined" counts everything that was looked at, cleared or not — it is the
    // honest denominator for "how much did this run analyse".
    //
    // A PARTIALLY cleared item counts as examined, because it WAS looked at: one of its classes came back
    // with a named guard. What it must not do is close the item — it stays open (the status is untouched)
    // so `nextOpenSurface` hands it back for the classes nobody traced yet. The two facts are separate on
    // purpose: `examined` is what the plateau reads (did this round do anything?), `open` is what the work
    // list reads (is there anything left here?).
    examined: snapshot.surfaces.filter((s) => s.status !== "open" || (s.clearedClasses?.length ?? 0) > 0).length,
    cleared,
    productive: withFinding,
    aheadOfPlan: open.filter((s) => (s.priority ?? 0) > 0).length,
    digging: snapshot.surfaces.filter((s) => s.status === "digging").length,
    classesTotal,
    classesCleared,
    partiallyCleared,
    // NOT for a deep run: its items are sub-questions, and a question with a line would already be an answer —
    // counting them as "unlocated" would report the design as a defect.
    unlocated: snapshot.loop?.deep
      ? 0
      : snapshot.surfaces.filter((s) => (s.status === "open" || s.status === "digging") &&
        !s.location && !s.artifactLocation).length,
    attempted: snapshot.surfaces.filter((s) => (s.attempts ?? 0) > 0).length,
  };
}

// -----------------------------------------------------------------
// Coverage, from findings instead of from nodes
// -----------------------------------------------------------------

/**
 * Every project-relative file a FINDING cites.
 *
 * The hypothesis version walks `attackVector.path` and `evidence`. This walks the
 * finding's location and — because a finding may carry an evidence excerpt with no
 * location — any `file:line` looking token inside that excerpt, so a paste of a
 * code slice still counts as having read the file it came from.
 */
export function secCitedFiles(snapshot: Pick<TreeSnapshot, "findings">): Set<string> {
  const cited = new Set<string>();
  const add = (file: string | undefined): void => {
    if (!file) return;
    cited.add(path.posix.normalize(file.split("\\").join("/")).replace(/^\.\//, ""));
  };
  for (const finding of snapshot.findings) {
    add(finding.location?.file);
    const text = finding.evidence ?? "";
    // `src/a.py:41` and `src/a.py:41-49` — the two shapes a pasted artifact uses.
    for (const m of text.matchAll(/([A-Za-z0-9_./-]+\.[A-Za-z0-9]+):\d+/g)) add(m[1]);
  }
  return cited;
}

/**
 * The coverage walk, memoised for a few rounds.
 *
 * THE WALK IS THE MOST EXPENSIVE THING A ROUND DOES: it reads the project tree (up to
 * `maxFilesScanned`, 4000 by default) to find directories nothing has cited. It ran on EVERY TICK, and its
 * output goes into the REPORT — not into the brief, and not into any decision the loop makes. The model
 * never sees it; the operator sees it in `SEC-REPORT.md`.
 *
 * So it is measured every `coverageEveryRounds` rounds and reused in between, and the report says WHICH
 * ROUND it was measured at — a coverage figure with no timestamp is a figure the reader assumes is current.
 * `/loopsec report` passes `fresh` and always walks: an operator asking for the report wants the number now.
 *
 * The cache is per project, in memory; a restart measures once more.
 */
interface CoverageCacheEntry {
  round: number;
  cited: number;
  report: CoverageReport;
}
const coverageCache = new Map<string, CoverageCacheEntry>();

/** Drop the memo. Exported for tests, and for anything that archives a run. */
export function forgetCoverage(projectRoot: string): void {
  coverageCache.delete(projectRoot);
}

export function secCoverage(snapshot: TreeSnapshot, projectRoot: string, opts: { fresh?: boolean } = {}): CoverageReport {
  const cited = secCitedFiles(snapshot);
  const round = snapshot.loop?.round ?? snapshot.rounds;
  const every = Math.max(1, coverageEveryRoundsOf(projectRoot));
  if (!opts.fresh) {
    const cached = coverageCache.get(projectRoot);
    // REUSE IS DECIDED BY THE ROUND, NOT BY THE CITED SET. Keying it on the cited set was correct and
    // useless: a run that is actively exploring adds a citation almost every round, so the memo was
    // invalidated every round and the walk ran every round — which is exactly the run that is slow.
    // The number can therefore lag by up to `every` rounds, and the report says which round it is from.
    if (cached && round - cached.round >= 0 && round - cached.round < every) {
      return { ...cached.report, measuredAtRound: cached.round };
    }
  }
  const report = coverageGaps(snapshot, projectRoot, cited);
  coverageCache.set(projectRoot, { round, cited: cited.size, report });
  return { ...report, measuredAtRound: round };
}

// -----------------------------------------------------------------
// The briefs
// -----------------------------------------------------------------

/**
 * How many RECON sections have been recorded.
 *
 * The recon phase is counted in SECTIONS, not in rounds, and that is the difference between a
 * phase that tracks work and one that tracks a counter. Counted in rounds, a model that recorded
 * nothing in round 1 still "spent" that round and the phase moved on with an empty note — the
 * run then enumerates from a note that does not exist. Counted in sections, the phase ends when
 * the work is DONE: nothing recorded keeps the run in recon (and the plateau stops it after its
 * window of empty rounds), and a model that records two sections in one round has finished early.
 */
/**
 * This run's round records.
 *
 * A local copy of the same filter loop.ts uses (a run that was RESTARTED must not read the previous run's
 * round numbers), because sec.ts cannot import from loop.ts — loop.ts is the importer.
 */
function secRunRounds(snapshot: TreeSnapshot): RoundRecord[] {
  const loop = snapshot.loop;
  if (!loop) return snapshot.roundRecords;
  return snapshot.roundRecords.filter((r) => r.at >= loop.startedAt);
}

/**
 * How many ENUMERATION rounds this run has taken so far, counting only the ones at the FRONT.
 *
 * The phase has to be countable without extra state, and it has to be the phase that comes before the first
 * analysis round: later in the run the list empties and a surface round happens again, and counting those
 * would push the run back into "enumerate" every time the list drained.
 */
export function surfaceSections(snapshot: TreeSnapshot): number {
  let n = 0;
  for (const r of secRunRounds(snapshot)) {
    // THE PHASE ENDS WHEN ANALYSIS BEGAN — not at the first round that is not a surface round.
    //
    // The first version broke on ANY other kind, and that was a livelock: a pursue (or combine, or coverage)
    // round landing before the first enumeration round stopped the count at 0 for the REST OF THE RUN, so the
    // phase never completed and the run enumerated until its round cap without ever analysing an item.
    // Measured: records `recon,pursue,surface,surface,surface,…` with `sections` stuck at 0.
    if (r.kind === "analyze" || r.kind === "dig") break;
    if (r.kind === "surface") n += 1;
  }
  return n;
}

/**
 * The run's own pace, for the number the surface brief puts on the list.
 *
 * "Aim for 10-30" was a constant with no arithmetic behind it, and a constant cannot see the thing that
 * actually ends the run: a list of items that yield NEITHER a finding nor a guard each burn one of
 * `plateauWindow` consecutive stalls, and the run stops. Measured on the plainest case — 25 items, most of
 * which produced nothing — the run stopped at round 9 having analysed 2.
 *
 * So the number comes from the run's own record: how often a round produced anything at all. With a
 * productive rate `p`, an item has a `1-p` chance of being a dud, and the run dies after `plateauWindow`
 * consecutive duds — the expected number of further items is the plateau over the dud rate.
 *
 * Deliberately labelled an estimate, computed from the per-round baselines the loop already records
 * (finding / surface / observation / examined counts at prepare). It is a hint about the operator's compute,
 * not a measurement, and the brief says so.
 */
export interface RunPace {
  /** Rounds with an outcome to judge (records after the first, which has no predecessor to differ from). */
  evaluated: number;
  /** Of those, how many moved the record at all. */
  productive: number;
  /** productive / evaluated, 0 when there is no history. */
  rate: number;
  stallsUsed: number;
  stallWindow: number;
  /** Estimated further items before the plateau, or null when the pace says it will not fire. */
  affordable: number | null;
}

export function runPace(snapshot: TreeSnapshot, stallWindow: number, stallsUsed: number): RunPace {
  const recs = secRunRounds(snapshot);
  let productive = 0;
  let evaluated = 0;
  for (let i = 1; i < recs.length; i += 1) {
    const prev = recs[i - 1]!;
    const cur = recs[i]!;
    evaluated += 1;
    // Any of the four baselines moving means the round before this one produced something.
    //
    // A SURFACE ADDITION COUNTS, because a surface addition is what the PLATEAU counts — see
    // evaluateRound. The estimate has to agree with the thing it is estimating; if enumeration rounds were
    // excluded here the number would be more pessimistic than the run actually behaves, and a hint that
    // disagrees with the mechanism is worse than no hint.
    if (
      (cur.findingCountAtStart ?? 0) > (prev.findingCountAtStart ?? 0) ||
      (cur.surfaceCountAtStart ?? 0) > (prev.surfaceCountAtStart ?? 0) ||
      (cur.observationCountAtStart ?? 0) > (prev.observationCountAtStart ?? 0) ||
      (cur.surfaceExaminedAtStart ?? 0) > (prev.surfaceExaminedAtStart ?? 0)
    ) {
      productive += 1;
    }
  }
  const rate = evaluated > 0 ? productive / evaluated : 0;
  const dud = Math.max(0.05, 1 - rate);
  // WHAT IS LEFT OF THE WINDOW, not the window. Five stalls already spent out of eight means three more
  // duds in a row end the run, and an estimate computed from a fresh eight would tell the model it has
  // twice the room it actually has.
  const remaining = Math.max(0, stallWindow - stallsUsed);
  // Below four rounds there is no pace, only noise — and a number invented from noise is worse than none.
  const affordable =
    evaluated < 4 ? null : rate >= 0.95 ? null : Math.max(1, Math.round(remaining / dud));
  return { evaluated, productive, rate, stallsUsed, stallWindow, affordable };
}

export function reconSections(snapshot: TreeSnapshot): number {
  if (snapshot.secNote === null) return 0;
  return (snapshot.secNote.match(/^## RECON ROUND \d+$/gm) ?? []).length;
}

/**
 * Is the recon phase over?
 *
 * ONE source of truth, used by both the brief generator and the loop's round-kind decision — they
 * must never disagree, or a round gets a recon brief and an `analyze` label (or the reverse), and
 * the plateau counts the two kinds differently.
 */
export function reconPhaseOver(snapshot: TreeSnapshot, reconRounds: number): boolean {
  // A DEEP RUN HAS NO RECON PHASE. It was opened FROM a finding, so the project is already mapped
  // enough to name a target — spending its first two rounds re-mapping the project would be the
  // sweep it exists to avoid. Its first round enumerates SUB-QUESTIONS instead.
  if (snapshot.loop?.deep) return true;
  return reconSections(snapshot) >= reconRounds;
}

/**
 * The RECON phase, one brief per round.
 *
 * Multi-round because one round is one model turn, and on a real codebase that is a SAMPLE:
 * everything downstream is bounded by what the sample noticed. The rounds are not the same
 * question asked twice — round 1 maps the project, round 2 reads the REQUEST LIFECYCLE and the
 * auth wiring (what pre-auth findings actually turn on), and round 3+ builds the sink catalogue
 * for the objective's class. Each round is told what the previous ones already recorded, so the
 * note grows instead of repeating.
 */
export function renderSecReconBrief(
  snapshot: TreeSnapshot,
  objective: string,
  round: number,
  sectionNumber: number,
  reconRounds = 1,
): string {
  const lines: string[] = [];
  lines.push(`[SEC ROUND ${round} — RECON ${sectionNumber}/${reconRounds}]`);
  lines.push("");
  lines.push(`Objective: ${objective}`);
  lines.push("");
  lines.push("THIS PHASE SETS THE CEILING.");
  lines.push("");
  lines.push("Every later round works from these notes plus what has not been read yet. **A part of the");
  lines.push("project absent from the notes is a part nothing will look at.**");
  lines.push("");
  if (snapshot.secNote !== null) {
    lines.push("--- WHAT YOU HAVE RECORDED SO FAR (do NOT repeat it) ---");
    lines.push(clip(snapshot.secNote, 9_000));
    lines.push("--- END ---");
    lines.push("");
  }
  if (sectionNumber <= 1) {
    lines.push("**ROUND 1 — MAP THE PROJECT.** Read enough to know its shape. Use `ls`, `find`, `grep`,");
    lines.push("`read` — whatever the shape of the repository demands. Cover, in prose:");
    lines.push("  - what the project IS (language, framework, what it does, how it is deployed)");
    lines.push("  - its ENTRYPOINTS: HTTP routes, RPC/GraphQL, websockets, CLI verbs, scheduled jobs,");
    lines.push("    queue consumers, file uploads, deserializers, template/plugin loaders");
    lines.push("  - the TRUST BOUNDARIES: where input crosses from unauthenticated to authenticated,");
    lines.push("    and what the authentication actually checks");
    lines.push("  - where the class of bug the objective names would LIVE in this codebase");
    lines.push("  - anything you could NOT work out (this is required, not optional)");
  } else if (sectionNumber === 2) {
    lines.push("**ROUND 2 — READ THE REQUEST LIFECYCLE AND THE AUTH WIRING.** Round 1 gave the map; this");
    lines.push("round is where pre-auth findings are actually decided, because it answers *what runs* and");
    lines.push("*in what order*. Follow ONE request end to end — entry → router → middleware/decorators →");
    lines.push("auth → handler → data layer — and write down:");
    lines.push("  - the exact FILES that make up that path, in order, with their line numbers");
    lines.push("  - **how authentication is enforced**: framework middleware, a decorator, a base class,");
    lines.push("    a route table, a reverse proxy, or nothing. Name the file that decides it.");
    lines.push("  - **the public/unauthenticated surface**: which routes/handlers bypass that enforcement,");
    lines.push("    and HOW they are marked (an allowlist, a decorator, a path prefix, a separate app)");
    lines.push("  - the AUTHORIZATION layer separately from authentication: who checks *this user may do");
    lines.push("    this to this object*, and where");
    lines.push("  - what DEPLOYMENT configuration changes at runtime (env vars, feature flags, settings");
    lines.push("    files, profiles) — a finding that depends on a default nobody deploys is not a finding");
    lines.push("  - **what you still could not work out**, named specifically");
  } else {
    lines.push("**ROUND " + sectionNumber + " — BUILD THE SINK CATALOGUE FOR THE OBJECTIVE'S CLASS.** Stop mapping");
    lines.push("and start locating the places that DO the dangerous thing, because that is what the");
    lines.push("surface list is built from. For `${objective}`:");
    lines.push("  - enumerate the SINKS: every call that executes code, builds a query, writes or reads a");
    lines.push("    file by path, deserializes, renders a template, resolves a URL, or spawns a process");
    lines.push("  - for each: the `file:line`, what it does, and **whether it is reachable before");
    lines.push("    authentication** (this is the field that decides whether it is worth a round)");
    lines.push("  - name the CHECK that guards each one, if any — read the check itself, not its name");
    lines.push("  - list the places where the same sink is reachable from two different entries");
    lines.push("  - and again: what you could not determine, and WHICH FILE would settle it");
  }
  lines.push("");
  lines.push("Write PARAGRAPHS, not one giant block. Name the files and directories you looked at.");
  lines.push("");
  if (sectionNumber < reconRounds) {
    lines.push(
      `Then record it with \`sec_recon\`. ${reconRounds - sectionNumber} more recon round(s) follow, each widening the`,
    );
    lines.push("note; the notes are append-only, so nothing you recorded is lost.");
  } else {
    lines.push(
      `Then record it with \`sec_recon\` — this was the LAST recon round (${sectionNumber}/${reconRounds}), and the next`,
    );
    lines.push("round starts enumerating the attack surface from everything recorded here.");
  }
  return lines.join("\n");
}

/**


/**
 * How many findings the brief lists before it switches to a count.
 *
 * See `renderFoundSoFar`: the list is a de-duplication aid, and thirty worst-first entries is
 * enough to recognise anything the model is about to re-report. Everything past that is a
 * number, because the brief is not a pager.
 */
const FINDINGS_SHOWN = 12;

/**
 * The severity floor for pursuing a finding's blockers.
 *
 * Same floor the hypothesis mode used for `pursue`, and for the same reason: a pursuit round is
 * the expensive kind — it does not advance the sweep — so spending it on a `medium` finding's
 * precondition costs a round that a `high` finding's whole class could have used. An UNRATED
 * finding is not pursued either: "we have not decided whether this matters" is not a reason to
 * spend two rounds on it, and the brief tells the model to rate what it wants pursued.
 */
export const PURSUIT_MIN_SEVERITY: Severity = "high";

/**
 * The finding whose blockers the next round should attack, or null.
 *
 * THE FIX FOR "WE FOUND THE RCE AND WALKED AWAY". A finding that is real but gated — a post-auth
 * RCE on a pre-auth objective, an RCE that needs one more controllable field — is one step from
 * the objective, and closing its gate converts it. Before this existed the loop marked the
 * finding's surface item examined and moved to the next S-xxx: the best result the run could
 * produce was filed and abandoned in the same round.
 *
 * Three conditions, each of which bounds it:
 *   1. it has blockers (the model declared a gate),
 *   2. its pursuit is not already closed, and its budget is not spent,
 *   3. it is at or above `PURSUIT_MIN_SEVERITY`.
 *
 * Worst-first, so the heaviest near miss is attacked before the lighter ones.
 */
/**
 * The blocking gates on a finding, explicit or implicit.
 *
 * EXPLICIT: the model recorded `blockers`. IMPLICIT: the finding is marked POST-AUTH.
 *
 * The implicit case is what closes the measured failure. On a real run a CRITICAL RCE was recorded
 * with `preAuth: false` and NO blocker list — the field did not exist yet — so the loop marked its
 * surface item examined and went on enumerating. The operator then asked "can this be pre-auth?"
 * in chat, that one question produced a CRITICAL pre-auth RCE two exchanges later, and the loop had
 * had nothing to do with it. A post-auth finding on a pre-auth objective IS a near miss, and it must
 * not depend on the model remembering to say so.
 *
 * `preAuth` is the one signal the model already records reliably (the brief asks for it every round),
 * so it is the right thing to derive the gate from. `undefined` stays UNGATED: "nobody determined
 * it" is not "needs a session", and treating it as gated would spend depth rounds on findings whose
 * reachability was never even asserted.
 */
// -----------------------------------------------------------------
// LAYER-TO-LAYER FEEDBACK — a deep run must be able to say "I am done"
// -----------------------------------------------------------------
//
// A deep run answers sub-questions one at a time. Without a wrap-up, answering every one of them leads
// to the sub-question brief asking for MORE questions — so the run either invents work or idles until
// the plateau stops it, and the parent finding keeps a pursuit nobody closed.
//
// IT IS A PROPOSAL, NOT A VERDICT. The tempting version writes `pursuitClosed` itself the moment the
// last sub-question clears. That would be wrong for a reason worth stating: "all my sub-questions came
// back negative" is equally consistent with "the finding does not hold" and with "I asked the wrong
// questions", and only the model knows which. Automating it would convert the second case into a
// recorded conclusion — the one thing this mode refuses to do.

/** Is this a deep run whose sub-questions are all answered, with nothing to show for it? */
export function deepWrapUp(snapshot: TreeSnapshot): { answered: number; findingId: string } | null {
  const deep = snapshot.loop?.deep;
  if (!deep) return null;
  if (snapshot.surfaces.length === 0) return null;
  // A finding recorded IN THIS RUN is a result; the run should keep going, not wrap up.
  if (snapshot.findings.length > 0) return null;
  const open = snapshot.surfaces.filter((s) => s.status === "open" || s.status === "digging");
  if (open.length > 0) return null;
  return { answered: snapshot.surfaces.length, findingId: deep.findingId };
}

// -----------------------------------------------------------------
// DEEP RUNS — one finding, worked until it gives or the budget ends
// -----------------------------------------------------------------
//
// A sweep and a deep run answer different questions. The sweep asks "what is on this project", and
// its work list is the ATTACK SURFACE. A deep run asks "can THIS be made exploitable", and its work
// list is a set of SUB-QUESTIONS: what has to be true for the finding to land, and which of those is
// still unknown. Each answered sub-question narrows the next one, which is the whole difference
// between ten rounds of progress and ten rounds of the same playbook.
//
// The number that made this necessary: `pursuitRounds` is 3, so a sweep gives a finding three rounds
// over its lifetime and then `nextPursuit` never returns it again. The measured case — a critical
// post-auth RCE that became a critical PRE-auth RCE only after the operator asked one question in
// chat — took more than three rounds of real work (enumerate the unauthenticated entrypoints, query
// the live DB for a usable record, question the premise, find the parameter-source confusion).

/** What a deep run is FOR, in one line. Shown as the run's objective. */
export function deepObjectiveOf(f: SecFinding): string {
  const gates = gatesOfFinding(f);
  const aim = gates.length > 0 ? "打开它的前提" : "推到可复现";
  // The title is carried because the objective is what the report prints as the run's purpose, and
  // "deepen F-0001" alone tells a later reader nothing about what was being deepened.
  return `深挖 ${f.id} · ${aim} · ${clip(f.title, 60)}`;
}

/**
 * The seed note a deep run starts from: what the PARENT run already established, and what is left.
 *
 * Written mechanically from the parent finding's own fields, so it cannot contain anything the parent
 * did not record — a seed that embellished would be the deep run inheriting an assertion nobody made.
 * Empty sections say so instead of being omitted: "the parent recorded no PoC" is information, and a
 * missing section reads as "nobody looked".
 */
export function renderDeepSeedNote(f: SecFinding, parentDir: string, directive?: string): string {
  const out: string[] = [];
  out.push(`# 深挖目标：${f.id} · ${f.severity ?? "未定级"} · ${f.category}`);
  out.push("");
  out.push(
    `本次运行不是扫描。它只做一件事：把 ${f.id}（在 ${parentDir === "." ? "主运行" : parentDir} 记录的）推到结论。`,
  );
  out.push("");
  // THE OPERATOR'S STEER GOES FIRST, before even the established facts.
  //
  // It is the reason this run was opened NOW rather than left to the sweep, so a round that read the
  // facts and never reached it would be answering a different question. But it is stated as a
  // DIRECTION TO TEST, not a conclusion to confirm: the operator is looking at a report, not at the
  // code, and a run that manufactured agreement with the steer would be the worst kind of useless —
  // confident, on-target in its own words, and wrong.
  if (directive && directive.trim()) {
    out.push("## 操作者这一次的要求（优先于下面的默认形状）");
    out.push("");
    out.push(directive.trim());
    out.push("");
    out.push("把子问题往这个方向拆。但**它是方向，不是结论**：操作者只看过报告，没看过代码。");
    out.push(
      "如果沿着这个方向读完发现真正的缺口在别处，就在那一轮把子问题改成实际方向，并在发现里写清楚：" +
        "「按 X 方向查了，不成立，因为 ……；真正的缺口在 Y」。**不要为了让报告贴合要求而把结论写成要求的样子。**",
    );
    out.push("");
  }
  out.push("## 已知事实（来自父运行，不要重新求证）");
  out.push("");
  out.push(`- 标题：${f.title}`);
  if (f.location) out.push(`- 位置：${f.location.file}:${f.location.line}`);
  out.push(
    `- 认证：${
      f.preAuth === true ? "认证前可达" : f.preAuth === false ? "需要已认证会话" : "未判断（父运行没有下这个结论）"
    }`,
  );
  out.push(`- 严重度：${f.severity ?? "未定级"}（这是模型自己的判断，没有任何机制校验）`);
  out.push(`- 类别：${f.category}`);
  if (f.surfaceId) out.push(`- 来自攻击面项：${f.surfaceId}`);
  if (f.round) out.push(`- 父运行的第 ${f.round} 轮记录`);
  out.push("");

  if (f.reasoning && f.reasoning.trim()) {
    out.push("## 父运行的推理（它的结论，不是你的任务）");
    out.push("");
    out.push(f.reasoning.trim());
    out.push("");
  }

  if (f.path && f.path.length > 0) {
    out.push("## 父运行的调用链");
    out.push("");
    f.path.forEach((step, i) => {
      out.push(`${i + 1}. ${step.file ? `${step.file}${step.line ? `:${step.line}` : ""} — ` : ""}${step.detail}`);
      if (step.toNext) out.push(`   ${pathTransitionText(step)}`);
    });
    out.push("");
    out.push("**每一步都要重新对一眼源码。** 一份父运行写的调用链是结论，不是证据。");
    out.push("");
  }

  const gates = gatesOfFinding(f);
  if (gates.length > 0) {
    out.push("## 前提（要利用它还需要什么成立）");
    out.push("");
    for (const g of gates) out.push(`- ${g}`);
    out.push("");
    out.push("这就是本次运行要打开的东西。先把每一条拆成能回答的子问题。");
    out.push("");
  }

  out.push("## 已有的 PoC 与验证");
  out.push("");
  if (f.poc && f.poc.trim()) {
    out.push("父运行记录的 PoC：");
    out.push("");
    out.push("```");
    for (const l of f.poc.split("\n")) out.push(l);
    out.push("```");
  } else {
    out.push("_父运行没有记录 PoC。_");
  }
  out.push("");
  if (f.verification) {
    const v = f.verification;
    out.push(`验证：${v.confirmed ? "已复现" : "跑了，但不符合预期"} —— \`${v.command}\`（退出码 ${v.exitCode ?? "超时"}）`);
  } else {
    out.push("_没有跑过任何验证命令。**静态结论。**_");
  }
  out.push("");
  if ((f.pursuitSpent ?? 0) > 0 || f.pursuitClosed) {
    out.push("## 父运行追索过的角度（不要原地重跑）");
    out.push("");
    out.push(`已花 ${f.pursuitSpent ?? 0} 轮。${f.pursuitClosed ? `已结束：${f.pursuitClosed}` : "仍在追索中。"}`);
    out.push("");
  }

  out.push("## 这一轮要做的（不是侦察）");
  out.push("");
  out.push("把「要把它变成可利用的」拆成**能回答的子问题**，每条用 `sec_surface` 记录：");
  out.push("");
  out.push("- 一个子问题是一个**疑问**，不是一句结论。写「守卫读的是哪个参数，处理器读的是哪个？」不是写「守卫有缺陷」。");
  out.push("- 子问题要能**用一个动作回答**：读一个文件、跑一条查询、发一个请求。回答不了的不是子问题，是猜测。");
  out.push("- 最便宜、最能定性的先列。**一个否掉了整条链的前提，第一轮就该问。**");
  out.push("- 已经由父运行确认过的事实不要再列（上面「已知事实」那节），那里重复一次就浪费一轮。");
  out.push("");
  out.push("参考形状（不是模板，要看这个发现实际缺什么）：");
  out.push("");
  out.push("```");
  out.push("门是什么，检查真的在读它吗          → 读那个守卫和那个处理器，两个参数名对得上吗");
  out.push("有没有入口跳过了这个检查              → 列出所有到同一 sink 的路由，哪条没走守卫");
  out.push("要利用它的那条数据，项目里存在吗      → 查种子数据/迁移/默认配置");
  out.push("sink 的输入真的流到这里吗              → 从 source 到 sink 逐跳读");
  out.push("```");
  return out.join("\n");
}

export function authGateRelevant(snapshot: TreeSnapshot): boolean {
  const loop = snapshot.loop;
  return !Array.isArray(loop?.goals) || loop.goals.some((goal) => goal.preAuth === true || goal.authPath !== undefined) ||
    objectiveRequirements(loop.objective).authPath !== undefined;
}

export function gatesOfFinding(f: SecFinding, implicitAuth = true): string[] {
  const explicit = f.blockers ?? [];
  if (explicit.length > 0) return explicit;
  if (implicitAuth && f.preAuth === false) return [SEC_IMPLICIT_AUTH_GATE];
  return [];
}

/**
 * The blocker text invented for a POST-AUTH finding that declared none.
 *
 * Exported so the report renders it the same way and a test can pin the wording: this string is the
 * difference between "the run never asked" and "the run asked and could not open it".
 */
export const SEC_IMPLICIT_AUTH_GATE = "需要一个已认证会话（该发现记录为认证后，没有声明更具体的前提）";

/**
 * The DEPTH SIGNAL for a finding: is there something here worth turning over?
 *
 * This is the generalisation of what used to be a gate-only test. The trigger for going deeper is
 * not "it is post-auth" and not "it is blocked" — it is **a breakthrough**: a round produced
 * something real, and there is more to establish about it. Three ways that shows up, in the order a
 * reader would trust them:
 *
 *   "gate"    something real that does not work yet (explicit blockers, or marked post-auth).
 *             Deepening it means opening the precondition, and closing it converts the finding.
 *   "deepen"  the model's own judgement that there is more here — a proven primitive that was never
 *             exercised, a root cause that probably holds elsewhere, a piece that only becomes
 *             dangerous combined with another finding. The plugin cannot read that from prose, so it
 *             asks (see `SecFinding.deepen`).
 *   "unproven" a HIGH-or-worse finding nobody ever ran. It is a claim with an artifact and no test,
 *             and on a 0day hunt the difference between "read it" and "ran it" is the whole product.
 *             Only counts when the project allows probes — otherwise there is literally nothing the
 *             model could do about it, and scheduling it would burn rounds on an impossible round.
 *
 * Returns the REASONS, not a boolean, so the brief can say which one it is and give the matching
 * playbook instead of one generic "go deeper".
 */
export type DepthReason = "gate" | "deepen" | "unproven";

export function depthReasons(f: SecFinding, probesAllowed: boolean, implicitAuth = true): DepthReason[] {
  const reasons: DepthReason[] = [];
  if (gatesOfFinding(f, implicitAuth).length > 0) reasons.push("gate");
  if (f.deepen === true) reasons.push("deepen");
  if (probesAllowed && !!f.severity && severityRank(f.severity) <= severityRank(PURSUIT_MIN_SEVERITY) && !f.verification) {
    reasons.push("unproven");
  }
  return reasons;
}

function goalPursuitRelevant(snapshot: TreeSnapshot, finding: SecFinding): boolean {
  const goals = snapshot.loop?.goals;
  if (!Array.isArray(goals)) return true;
  if (finding.deepen === true) return true; // The auditor explicitly chose this intermediate lead.
  if (goals.some((goal) => goal.impact === finding.impact)) return true;
  const anchors = [finding.location, finding.path?.at(-1)].filter((item) => item?.file && item.line);
  return snapshot.findings.some((target) => goals.some((goal) => target.impact === goal.impact) &&
    target.chainOf?.includes(finding.id) && target.path?.some((step) => anchors.some((anchor) =>
      step.file === anchor!.file && step.line === anchor!.line)));
}

/**
 * The finding whose open threads the next round should deepen, or null.
 *
 * THE FIX FOR "WE FOUND SOMETHING AND WALKED AWAY", generalised. Two measured failures drove it: a
 * critical RCE recorded `preAuth: false` was filed and the run went on enumerating (the operator had
 * to ask "can this be pre-auth?" in chat, and that question produced a critical pre-auth RCE); and the
 * same run's most useful primitive sat unexercised because nothing told the loop that a proven sink
 * is worth a round of its own.
 *
 * So the question is not "is it gated" but "is there a breakthrough here to finish". Conditions:
 *   1. it has a depth reason (see `depthReasons`),
 *   2. its depth is not already closed, and its budget is not spent,
 *   3. it is at or above `PURSUIT_MIN_SEVERITY` — a depth round is the expensive kind.
 *
 * Worst-first, then NEWEST first: among equals the round that just produced something wins, because
 * the model still has the context that made it a breakthrough.
 */
export function nextPursuit(
  snapshot: TreeSnapshot,
  pursuitBudget: number | ((finding: SecFinding) => number),
  probesAllowed = false,
  implicitAuth = authGateRelevant(snapshot),
): SecFinding | null {
  const budgetFor = typeof pursuitBudget === "number" ? () => pursuitBudget : pursuitBudget;
  const candidates = snapshot.findings.filter(
    (f) =>
      goalPursuitRelevant(snapshot, f) &&
      depthReasons(f, probesAllowed, implicitAuth).length > 0 &&
      !f.pursuitClosed &&
      (f.pursuitSpent ?? 0) < budgetFor(f) &&
      !!f.severity &&
      severityRank(f.severity) <= severityRank(PURSUIT_MIN_SEVERITY),
  );
  if (candidates.length === 0) return null;
  return [...candidates].sort(
    (a, b) =>
      Number(snapshot.loop?.goals?.some((goal) => goal.impact === b.impact)) -
        Number(snapshot.loop?.goals?.some((goal) => goal.impact === a.impact)) ||
      severityRank(a.severity!) - severityRank(b.severity!) || b.round - a.round || a.id.localeCompare(b.id),
  )[0]!;
}

/**
 * What has been found so far, one line each.
 *
 * Carried in EVERY sec brief, not only the analyze one: a round that re-reports a
 * finding the run already has wastes the turn, and the model cannot know what is
 * already recorded unless it is told.
 */
export interface SecBriefOptions {
  /** Project root for validating source-backed goal evidence in research briefs. */
  projectRoot?: string;
  /** Depth rounds one item may be given. See `SEC_DIG_BUDGET`. */
  digBudget?: number;
  /**
   * Does the project allow command probes?
   *
   * Passed IN because it decides whether the "unproven" depth reason is reachable at all: telling a
   * model to run the PoC on a project that forbids running commands spends a round on an impossible
   * task, and the plugin has the setting in hand already.
   */
  probesAllowed?: boolean;
  /**
   * May this round be a depth round? See `depthAllowed` in loop.ts.
   *
   * Passed IN and not recomputed here, because the loop's round-kind decision and the brief MUST
   * agree: a round labelled `analyze` carrying a pursuit brief (or the reverse) is the bug this
   * parameter exists to make impossible — and the plateau counts the two kinds differently.
   */
  pursuitAllowed?: boolean;
  /**
   * How many PURSUIT rounds one finding's blockers may cost. See `HypothesisSettings.pursuitRounds`.
   *
   * Passed IN for the same reason `reconRounds` is: the phase boundary and the scheduling decision
   * must read the same number, and the brief should not read the settings file per round.
   */
  pursuitBudget?: number;
  /**
   * Extra rounds already GRANTED to one finding (`sec_escalate`).
   *
   * The brief prints `pursuit N/M`, and M has to be the budget THAT FINDING actually has — otherwise a
   * model that asked for and received six more rounds reads "3/3, budget spent" and gives up on its own
   * granted work.
   */
  pursuitBonusFor?: (id: string) => number;
  /**
   * How many RECON rounds the run takes. See `HypothesisSettings.reconRounds`.
   *
   * Passed IN so the brief does not have to read the settings file on every round, and so the
   * phase boundary has ONE source (the loop passes the same number the round-kind decision used).
   */
  reconRounds?: number;
  /**
   * The previous round's outcome, already formatted as one line.
   *
   * Built by loop.ts, which owns `RoundOutcome` — sec.ts cannot import it without a cycle.
   * The hypothesis briefs have carried a line like this all along (`Last round (N): …`);
   * this mode carried NOTHING, so the model could not tell a round that found something
   * from a round that found nothing, and had no way to notice it was repeating itself.
   */
  lastRound?: string | null;
  /**
   * The LIVE loop state.
   *
   * Passed separately because `tickLoop` evaluates the round it was handed and only then
   * prepares the next one — so `snapshot.loop.stallRounds` is the count from BEFORE that
   * evaluation. Reading the snapshot gave the brief a stall counter that was always one
   * round stale, which is exactly the number the line exists to communicate.
   */
  loop?: AuditLoopState | null;
  /**
   * How many enumeration rounds the surface phase gets. Passed IN for the same reason `reconRounds` is: the
   * phase predicate and the brief MUST read the same number, or a round gets a surface brief and an analyze
   * label (or the reverse) and the plateau counts them differently.
   */
  surfaceRounds?: number;
  /**
   * Is this the FIRST round this place / finding has ever been given?
   *
   * It decides whether the depth axes go in full or as a digest. Measured before this existed: an item
   * carrying two classes produced a 8111-character brief of which 5849 (72%) was the same two axis blocks,
   * re-sent verbatim every round on the same item. The axes are the most valuable text in the brief and
   * they were the least read, because nothing about them changed from one round to the next.
   */
  firstLook?: boolean;
}

/**
 * A line the model can act on before the run is stopped by something it cannot see.
 *
 * The stall counter was absent from every sec brief. With it, "I am one unproductive round
 * from being stopped" is a fact the model can respond to — by changing class, or by
 * promoting the item it actually suspects. Without it the run ends for a reason the model
 * never learned.
 */
function renderStall(loop: AuditLoopState | null | undefined): string {
  if (!loop || loop.plateauWindow <= 0) return "";
  const left = Math.max(0, loop.plateauWindow - loop.stallRounds);
  const outcome = Array.isArray(loop.goals) ? "PAUSES for review" : "STOPS";
  if (loop.stallRounds === 0) return `UNPRODUCTIVE ROUNDS: 0/${loop.plateauWindow} — the run ${outcome} if this reaches ${loop.plateauWindow}.`;
  return (
    `UNPRODUCTIVE ROUNDS: ${loop.stallRounds}/${loop.plateauWindow} — **${left} more and this run ${outcome}.** ` +
    "An examined item is what resets it; if you are about to try the same angle again, try a different one."
  );
}

/** The items the model deliberately asked to keep digging, with their budget use. */
function renderDigging(snapshot: TreeSnapshot, digBudget: number): string {
  const digging = snapshot.surfaces.filter((s) => s.status === "digging");
  if (digging.length === 0) return "";
  const lines = [`MID-DIG (${digging.length}) — these are not finished:`];
  for (const s of digging) {
    lines.push(`  ${s.id}  depth round ${s.digRounds ?? 0}/${digBudget}  ${clip(s.title, 70)}`);
  }
  return lines.join("\n");
}

function renderFoundSoFar(snapshot: TreeSnapshot): string {
  const findings = snapshot.findings;
  if (findings.length === 0) {
    return "FOUND SO FAR: nothing yet.";
  }
  // BOUNDED, because this line rides EVERY brief and a long run is exactly when it matters.
  // Unbounded, it grows by one line per finding: a run with 60 findings — nothing unusual on a
  // real codebase — re-sent all 60 every round, and the list crowded out the item the round was
  // actually about. The worst ones are kept because that is what a re-report would duplicate;
  // the rest are a COUNT, and the count is honest about how many are hidden.
  const sorted = [...findings].sort(compareFinding);
  const shown = sorted.slice(0, FINDINGS_SHOWN);
  const lines: string[] = [`FOUND SO FAR (${findings.length}) — do NOT re-report these:`];
  for (const f of shown) {
    const where = f.location ? ` ${f.location.file}:${f.location.line}` : "";
    const chain = f.chainOf && f.chainOf.length > 0 ? `  ⛓ combines ${f.chainOf.join(" + ")}` : "";
    const ran = f.verification?.confirmed ? " ✓ran" : "";
    // A GATED finding is marked, so the model can see at a glance which of its results is one
    // step from the objective — and whether that gate is still open (being pursued) or was
    // already attacked and closed.
    const gated = (f.blockers?.length ?? 0) > 0 ? `  ⊘ gated(${f.blockers!.length})` : f.pursuitClosed ? "  ⊘ gate closed" : "";
    lines.push(`  ${f.id} [${f.severity ?? "unrated"}] ${f.category} — ${clip(f.title, 110)}${where}${chain}${ran}${gated}`);
  }
  if (findings.length > shown.length) {
    // SAY HOW TO REACH THEM. A truncation with no way back is a lost record, and the model then
    // either re-reads the file or, worse, re-reports the finding.
    lines.push(`  … +${findings.length - shown.length} more, worst-first. ` +
      `sec_show <F-id> opens one in full; sec_recall <query> finds one by keyword.`);
  }
  const chains = findings.filter((f) => f.chainOf && f.chainOf.length > 0);
  if (chains.length > 0) {
    lines.push("");
    lines.push(`CHAINS ALREADY RECORDED (${chains.length}) — these are findings in their own right:`);
    for (const c of chains.slice(0, FINDINGS_SHOWN)) lines.push(`  ${c.id} [${c.severity ?? "unrated"}] ${clip(c.title, 100)}`);
  }
  return lines.join("\n");
}

/**
 * The findings that HIT THE OBJECTIVE: reachable before authentication, at HIGH or worse.
 *
 * The thing a pre-auth hunt is actually for. Exported because the round summary leads with it — the
 * operator watching a run should learn the moment it lands, not when they next open the report.
 *
 * Tri-state `preAuth` is respected: `undefined` is NOT counted. "Nobody determined whether it needs a
 * session" is not "reachable without one", and counting it here would announce a pre-auth hit the run
 * never established — the exact inflation this mode's report refuses to make.
 *
 * Worst-first, then newest-first, so the headline is the most serious and most recent.
 */
export function objectiveHits(snapshot: TreeSnapshot): SecFinding[] {
  return snapshot.findings
    .filter((f) => f.preAuth === true && !!f.severity && severityRank(f.severity) <= severityRank("high"))
    .sort((a, b) => severityRank(a.severity!) - severityRank(b.severity!) || b.round - a.round || a.id.localeCompare(b.id));
}

/**
 * The depth moves for a finding that has NO gate — the other half of "keep going on this".
 *
 * A gate is the loudest reason to deepen something, but it is not the only one. When the model says
 * "there is more here" (`deepen`) or when a HIGH finding has never been RUN, the round is not about
 * opening a precondition — it is about FINISHING the finding: prove it, complete the path, find where
 * else the root cause holds, and see what it combines with. Those are the four depth axes of a
 * FINDING, the same way the class ladders are the depth axes of a bug class.
 */
function renderNonGateDepth(lines: string[], finding: SecFinding): void {
  const id = finding.id;
  lines.push("--- HOW TO DEEPEN THIS FINDING: four axes ---");
  lines.push("");
  lines.push("**1. PROVE IT.** The finding is a claim plus an artifact. Run the thing: a response that comes");
  lines.push("back carrying your own string, or a 500 with your input in the message, settles more than any");
  lines.push("reading. `sec_verify` records the command, its exit code and its output, and the report then");
  lines.push("marks the finding REPRODUCED instead of static — the difference between a lead and a result.");
  lines.push("");
  lines.push("**2. COMPLETE THE PATH.** Walk entry → check → sink and write each hop as a `path` step with a");
  lines.push("`file:line`. A finding whose reachability rests on \"this looks callable\" is one a reader cannot");
  lines.push("check, and the hop that is missing is usually where the guard is.");
  lines.push("");
  lines.push("**3. FOLLOW THE ROOT CAUSE.** The bug is rarely one endpoint. Ask: what shared helper, base");
  lines.push("class, decorator, framework default or middleware produced this? Then enumerate every other");
  lines.push("caller of it — each one is a new place, and each is cheaper to check than the original was.");
  lines.push("Record the ones that hold as findings; `sec_surface` the ones that need analysis of their own.");
  lines.push("");
  lines.push("**4. ASK WHAT IT COMBINES WITH.** Two medium findings that meet can be one critical. Does this");
  lines.push("primitive give you a value, a write, a position or a token that another recorded finding needs?");
  lines.push("If so, record the COMBINATION as its own finding with `chainOf=[...]` — its artifact is its");
  lines.push("parts, and the report can only state the chain if you record it.");
  lines.push("");
  lines.push("--- WHAT THIS ROUND CAN END WITH ---");
  lines.push(`**You learned something** → land it: \`sec_verify\` when you ran it, \`sec_update ${id} path=[...]\``);
  lines.push("when you completed the chain, `sec_finding` for each new place the root cause reaches, and");
  lines.push("`sec_finding` with `chainOf` when it combines with something already recorded.");
  lines.push("**There is genuinely nothing more here** → say so, so the loop returns to the work list:");
  lines.push(`  \`sec_update ${id} pursuitClosed="<理由：四个轴分别试到了哪里，为什么没有更深的东西>"\``);
  lines.push("**There is more, and it needs its own rounds** → keep `deepen=true` and name which axis is open.");
  lines.push("");
}


/**
 * The depth axes for a class, in THIS mode's terms.
 *
 * `renderLadder` in ladders.ts is hypothesis-flavoured: it ends by telling the model
 * to file each unsettled axis as a `requires` gate. That is exactly the machinery
 * this mode does not have. The AXES are the valuable part and they are class
 * knowledge rather than tree machinery, so they are reused here with the instruction
 * that fits — settle each one, and an axis you cannot settle is where to keep
 * digging rather than a question mark to move past.
 */
function renderSecLadder(category: string, full = true): string {
  const ladder = ladderFor(category);
  const lines: string[] = [];
  if (!full) {
    // A DIGEST, not the whole thing. The axes do not change between rounds on the same item, so repeating
    // them is the one part of the brief the model can skip and the one part it therefore stops reading.
    // The key axis is what survives: one line, still true, still the thing to check first.
    lines.push(`- **${category}** — ${clip(ladder.keyAxis, 240)}`);
    return lines.join("\n");
  }
  lines.push(`### The depth axes for ${category}`);
  lines.push("");
  lines.push('Settle EACH one by reading code — "no" is as useful an answer as "yes".');
  lines.push("**An axis you cannot settle is where this round should keep digging**, not a question mark to move past.");
  lines.push("");
  lines.push("**The one that matters most — if you check only one, check this:**");
  lines.push(`  ${ladder.keyAxis}`);
  lines.push("");
  lines.push("All of them:");
  for (const axis of ladder.axes) lines.push(`  - ${axis}`);
  return lines.join("\n");
}

/**
 * Round 2: enumerate the attack surface into a WORK LIST.
 *
 * This is the round that turns the mode from "go and look" into an analysis. The
 * list is what the loop then works through one item at a time, so the ORDER the model
 * writes it in IS the plan — which is why the brief says so, and why the loop does not
 * re-sort it afterwards.
 */
/**
 * The SURFACE round of a DEEP run: enumerate SUB-QUESTIONS, not an attack surface.
 *
 * This is the round that makes depth compound instead of repeat. A sweep's surface is a list of places
 * ("look here, then here"); a deep run already has its place — it has one finding — so the round after
 * the seed has to produce the next question, and the round after that the question after that.
 *
 * The instruction that matters most is the third bullet: a sub-question must be answerable by ONE
 * action. Without it the model writes "the guard may be bypassable" — which is not a question, cannot
 * be closed, and produces rounds that end with nothing recorded.
 */
export function renderSecDeepQuestionBrief(snapshot: TreeSnapshot, objective: string, round: number): string {
  const lines: string[] = [];
  const deep = snapshot.loop?.deep;
  lines.push(`[SEC ROUND ${round} — SUB-QUESTIONS]`);
  lines.push("");
  lines.push(`Objective: ${objective}`);
  lines.push("");
  lines.push("--- WHAT THE SWEEP ALREADY ESTABLISHED ---");
  lines.push(snapshot.secNote ?? "(the seed note is missing — record the sub-questions from the finding itself)");
  lines.push("--- END ---");
  lines.push("");
  // THE WRAP-UP COMES FIRST, because everything below it asks for MORE questions. A run that has answered
  // them all and produced nothing should not be invited to invent a ninth question to look busy.
  const wrap = deepWrapUp(snapshot);
  if (wrap) {
    lines.push("--- 子问题已全部答完 ---");
    lines.push(`  ${wrap.answered}/${wrap.answered} 个子问题都有结论，且这次深挖没有产出任何新发现。`);
    lines.push("");
    lines.push("这可能有两种意思，只有你知道是哪一种：");
    lines.push("  1. 这条发现确实不成立 →");
    lines.push(`     \`sec_update ${wrap.findingId} pursuitClosed="<各个方向分别试到了哪里，为什么都不成立>"\``);
    lines.push("  2. **问错了问题** → 说出真正该问的，用 `sec_surface` 记下来（新子问题会重新打开这一轮）。");
    lines.push("");
    lines.push("不会自动关闭：「我的问题都被否定」和「这条发现不成立」是两件事，把前者写成后者是这个模式最不能做的事。");
    lines.push("");
  }
  lines.push("This run has ONE target and no attack surface to sweep. What it needs from you now is");
  lines.push("the next questions, not a list of places.");
  lines.push("");
  lines.push("**A sub-question is a QUESTION THAT ONE ACTION CAN ANSWER.** Not a suspicion, not a");
  lines.push("hypothesis about what might be wrong — a thing you can go and find out this round:");
  lines.push("");
  lines.push("  - \"which parameter does the guard read, and which does the handler read?\"  → read both");
  lines.push("  - \"do any of the routes to this sink skip the check?\"  → list the routes, read the wiring");
  lines.push("  - \"does the shipped seed data contain a record that reaches it?\"  → read the migrations");
  lines.push("  - \"does the value survive the cast at line 88?\"  → read the cast");
  lines.push("");
  lines.push("  NOT \"the guard may be bypassable\" — nothing can close that, so the round ends with");
  lines.push("  nothing recorded and the next round starts from the same place.");
  lines.push("");
  lines.push("Record each with `sec_surface`, one per question, and **order them by what they would");
  lines.push("settle**: a question whose answer kills the whole path goes first, because finding out");
  lines.push("it does not hold four rounds in is the most expensive way to learn it.");
  lines.push("");
  lines.push("Pass `categories` when the class is obvious. Do NOT re-list what the seed note already");
  lines.push("records as established — every line you repeat costs a round on a question somebody");
  lines.push("already answered.");
  lines.push("");
  lines.push("Aim for 4-12 questions. Fewer, sharper, answerable ones are worth more here than a");
  lines.push("complete-sounding list nobody can finish.");
  return lines.join("\n");
}

export function renderSecSurfaceBrief(
  snapshot: TreeSnapshot,
  objective: string,
  round: number,
  opts: SecBriefOptions = {},
): string {
  const lines: string[] = [];
  const total = Math.max(1, opts.surfaceRounds ?? 0);
  // WHICH ENUMERATION ROUND THIS IS. Counted from the records rather than passed in, so the label and the
  // phase predicate in `secRoundBrief` cannot disagree — the same rule the recon phase follows.
  const section = Math.min(total, surfaceSections(snapshot) + 1);
  lines.push(total > 1 ? `[SEC ROUND ${round} — SURFACE ${section}/${total}]` : `[SEC ROUND ${round} — SURFACE]`);
  lines.push("");
  lines.push(`Objective: ${objective}`);
  lines.push("");
  lines.push("--- YOUR NOTE FROM THE RECON PASS ---");
  lines.push(snapshot.secNote ?? "(no recon note was recorded)");
  lines.push("--- END OF NOTE ---");
  lines.push("");

  const listed = snapshot.surfaces.length;

  if (total > 1 && section === 1) {
    // ROUND 1 OF THE PHASE: THE SPINE, AND NOTHING ELSE.
    //
    // The point of splitting this is attention, not coverage. One turn asked for 20-30 coordinates gives each
    // of them a twentieth of the turn; this round asks for the chain, which is the part that has to be read
    // carefully, and the next round asks for everything else with that chain on the table.
    lines.push(`枚举分 ${total} 轮。**这一轮只列「骨架」—— 攻击者从外面进来，一路走到危险动作的那条路。**`);
    lines.push("");
    lines.push("沿着一条真实的可达路径读，并把它拆成四段，每段都要能指出 `file:line`：");
    lines.push("");
    lines.push("  1. **入口** — 攻击者从哪里进来（路由、RPC、CLI、队列消费者、被解析的文件）");
    lines.push("  2. **分发** — 谁把它交给处理器，中间经过哪一层");
    lines.push("  3. **检查** — 路上的鉴权/校验**实际读的是什么**（哪个参数、哪个来源、哪个对象）");
    lines.push("  4. **sink** — 危险真正发生在哪一行：exec、查询、写文件、反序列化、模板渲染、拼路径");
    lines.push("");
    lines.push("只列这条路径上的东西。**不要在这一轮列「可能有问题的文件」**——那是下一轮的事，而现在列它");
    lines.push("只会挤掉读路径的时间。");
    lines.push("");
    lines.push(
      `下一轮你会看到这份清单，然后补边界、补可疑文件，并把整个顺序**重排**成你那时候的判断。所以这一轮把`,
    );
    lines.push("力气花在**读**上：一条读出来的入口，胜过五条猜出来的。");
  } else if (total > 1) {
    // ROUND 2+: FILL THE GAPS, THEN RE-RANK WITH WHAT ROUND 1 TAUGHT.
    lines.push(`这是枚举的第 ${section}/${total} 轮。前一轮列了 **${listed}** 条：`);
    lines.push("");
    for (const s of snapshot.surfaces.slice(0, 40)) {
      const where = surfaceCoordinate(s) ? ` — ${surfaceCoordinate(s)}` : " — （无位置）";
      lines.push(`  - ${s.id} [${s.kind}] ${s.title}${where}`);
    }
    if (listed > 40) lines.push(`  - … 还有 ${listed - 40} 条`);
    lines.push("");
    lines.push("这一轮做三件事，按这个顺序：");
    lines.push("");
    lines.push("  1. **补边界** — 每一处从「无认证」跨到「有认证」的地方，以及那个检查**实际读的是什么**。");
    lines.push("     报告要能回答「这条链为什么在认证前可达」，靠的就是这些条目。");
    lines.push("  2. **补可疑文件** — 说不清为什么、但一看就很吃重的（也就是这些轮里你读到却没记下来的东西）。");
    lines.push("  3. **重排** — 你现在比第 1 轮多读了一些。把你认为最可能藏着目标结论的排到前面：");
    lines.push("     `sec_update <id> priority=3`（越大越前），把被你高估的设回 `priority=0`。");
    lines.push("");
    lines.push("**重排是这一轮最重要的产物。** 计划顺序是第 1 轮那个还没读多少代码的你写的；");
    lines.push(`现在你有 ${listed} 条坐标和一整轮的阅读，改它才是对的。`);
  } else {
    lines.push("Now enumerate the ATTACK SURFACE: the places in this project that an attacker can");
    lines.push("reach, and the places where something dangerous happens.");
    lines.push("");
    lines.push("  - **entrypoint** — a route, an RPC method, a CLI verb, a queue consumer, a");
    lines.push("    scheduled job, a file that gets parsed. Anything reachable from outside.");
    lines.push("  - **sink** — where something dangerous actually happens: an exec, a query, a");
    lines.push("    file write, a deserialize, a template render, a path built from input.");
    lines.push("  - **boundary** — where input crosses from unauthenticated to authenticated, and");
    lines.push("    what the check actually inspects.");
    lines.push("  - **file** — a source file worth reading closely even if you cannot yet say why.");
  }
  lines.push("");
  // WHAT A ROUND COSTS, IN THE CURRENCY THE RUN STOPS ON.
  //
  // "Aim for 10-30" is a number with no arithmetic behind it, and it invites volume: 25 coordinates
  // produced in ONE turn means each got a twentieth of the turn's attention, and every one that turns out
  // to be a hunch burns a plateau slot on its way to nowhere. Measured: a list of 25 where most items end up
  // with neither a finding nor a clearance stopped the run at round 9 having analysed 2.
  const plateau = snapshot.loop?.plateauWindow ?? 0;
  if (listed >= SEC_SURFACE_SOFT_CAP) {
    lines.push(`**THE LIST IS ALREADY AT ${listed} ITEMS** (soft ceiling ${SEC_SURFACE_SOFT_CAP}), and every one of them costs a round.`);
    lines.push("Do NOT sweep again for its own sake. `sec_surface` only for a place that matters more than what is already waiting —");
    lines.push("the analysis is what produces findings, and a list nobody finishes produces none.");
  } else {
    lines.push(`Record each with \`sec_surface\`. **10-20 items is the range that pays.**`);
    if (plateau > 0) {
      lines.push("");
      // THE NUMBER COMES FROM THIS RUN'S OWN RECORD, not from a constant.
      //
      // A constant cannot see the thing that ends the run: items that yield neither a finding nor a guard each
      // burn one of `plateauWindow` consecutive stalls. So the estimate is derived from how often a round has
      // actually produced anything so far, and it is LABELLED an estimate — a number invented from four rounds
      // of noise would be worse than no number.
      const pace = runPace(snapshot, plateau, snapshot.loop?.stallRounds ?? 0);
      const stallsLeft = Math.max(0, plateau - pace.stallsUsed);
      lines.push(
        `**This is not free.** 停滞预算 ${plateau} 次（已用 ${pace.stallsUsed}，剩 ${stallsLeft}）：` +
          `一条**既出不了发现、也给不了守卫**的条目就吃掉一次，连续 ${plateau} 条就停。`,
      );
      if (pace.evaluated >= 4) {
        lines.push("");
        lines.push(
          `**按这个 run 自己的记录：** ${pace.evaluated} 轮里 ${pace.productive} 轮有产出` +
            `（${Math.round(pace.rate * 100)}%）。` +
            (pace.affordable === null
              ? `照这个速率，停滞几乎不会触发 —— 上限是你的耐心，不是预算。`
              : `按这个命中率，大约再 **${pace.affordable}** 条就会撞上停滞 —— 这就是本轮建议的上限。`),
        );
      } else {
        lines.push("写不出判定条件的那条，就不要录入；它一定成为上面那种条目。");
      }
      lines.push("");
      lines.push(
        `所以每一条都要能在**一轮内**被判定为「是」或「否」：要么出发现，要么给出守卫位置。`,
      );
    }
    lines.push("");
    lines.push("**每一条都带上它可以被打开的位置。** " +
      "`entrypoint` / `sink` / `boundary` 必须给 `file` + `line`（协议：你说是代码里的一个地方，就得指得出来）；");
    lines.push("只怀疑某个文件时用 `kind: \"file\"`；连文件都说不准时用 `kind: \"other\"` —— 那条会被记录，但排在所有已定位条目之后。");
  }
  lines.push("");
  lines.push("**类别决定深度。** 给 `categories` 的条目，分析那一轮会带上**这一类的决定性一问**；没有类别的只得到通用轴。");
  lines.push("**LIST THEM IN THE ORDER THEY SHOULD BE EXAMINED.** The loop takes the highest-priority");
  lines.push("open item each round, and everything you do NOT promote keeps THIS order — put the ones most");
  lines.push("likely to hold the objective first.");
  lines.push("");
  lines.push("**The order is NOT frozen.** When a later round reveals something more promising than what is");
  lines.push("left, send it to the front — `sec_surface ... priority=1` for a new place, or");
  lines.push("`sec_update <id> priority=1` for one you already listed. You know more in round 15 than you do");
  lines.push("now, and a plan written before you had read anything should not override that. Promote sparingly:");
  lines.push("the next brief tells you how many items are queued ahead of the plan.");
  lines.push("");
  lines.push("**These are COORDINATES, not claims.** `POST /diag/ping` is a place. You do NOT have");
  lines.push("to say what is wrong with it yet — that is what the analyze rounds are for. Listing a");
  lines.push("place you end up clearing is not a wasted item; it is a part of the project somebody");
  lines.push("looked at and found sound.");
  lines.push("");
  lines.push("If a category is already obvious (`rce`, `sqli`, `path-traversal`, …), pass it as");
  lines.push("`categories` — the analyze round then hands you that class's depth axes.");
  return lines.join("\n");
}
/**
 * THE MEMORY A RESEARCH ROUND STARTS FROM.
 *
 * `full` is for the autonomous round itself; `digest` is one line for the nudged rounds (pursue, combine) so
 * a 6-round run does not carry the same 3KB of state six times. Nothing is lost either way — the full state is
 * one tool call away (`sec_research` reads it back) — and the digest still carries the direction and the next
 * step, which is the part a round needs in order not to contradict itself.
 */
export function renderResearchMemory(snapshot: TreeSnapshot, mode: "full" | "digest" | "working" = "full"): string[] {
  const r = snapshot.loop?.research;
  if (!r) {
    return [
      "## 研究记忆（空）",
      "这一轮你没有之前的记忆 —— 你是从零开始的。**本轮务必用 `sec_research` 写下你读到的项目认知和下一步**，",
      "否则下一轮也会从零开始，这次研究就退化成了一串互不相干的扫描。",
    ];
  }
  const out: string[] = [];
  if (mode === "digest") {
    const bits = [
      r.direction ? `方向：${clip(r.direction, 120)}` : "",
      r.next ? `下一步：${clip(r.next, 120)}` : "",
      r.open.length > 0 ? `未解决 ${r.open.length} 条` : "",
      (r.threads ?? []).filter((thread) => thread.status === "open").length > 0
        ? `开放链 ${(r.threads ?? []).filter((thread) => thread.status === "open").length} 条` : "",
    ].filter(Boolean);
    if (bits.length > 0) out.push(`> ${bits.join(" · ")}`);
    return out;
  }
  if (mode === "working") {
    out.push("## 你的研究记忆（工作摘要）", "");
    if (r.direction) out.push(`**当前方向**：${r.direction}`);
    if (r.why) out.push(`**为什么是它**：${r.why}`);
    if (r.next) out.push(`**下一步**：${r.next}`);
    if (r.model.length > 0) {
      out.push("", "**项目认知**（已建立，不必重新发现）：");
      for (const line of r.model.slice(-8)) out.push(`- ${line}`);
      if (r.model.length > 8) out.push(`- 另有 ${r.model.length - 8} 条，可用 sec_research 读取。`);
    }
    if (r.open.length > 0) {
      out.push("", `**未解决的问题**（${r.open.length}）：`);
      for (const question of r.open.slice(0, 6)) out.push(`- ${question}`);
      if (r.open.length > 6) out.push(`- 另有 ${r.open.length - 6} 条，可用 sec_research 读取。`);
    }
    const active = nextGoalThread(snapshot);
    if (active) {
      out.push("", `**当前候选链**：${active.id} ${active.hypothesis}`);
      if (active.evidenceIds.length > 0) out.push(`- 已有证据：${active.evidenceIds.join(", ")}`);
      for (const hop of (active.hops ?? []).slice(-5)) out.push(`- ${hop.from} → ${hop.to} [${hop.status}] ${hop.note}` +
        (hop.evidenceIds.length ? ` — ${hop.evidenceIds.join(", ")}` : ""));
      if (active.missing.length > 0) out.push(`- 缺失：${active.missing.slice(0, 4).join("；")}`);
      if (active.next) out.push(`- 下一步：${active.next}`);
      const otherOpen = (r.threads ?? []).filter((thread) => thread.status === "open" && thread.id !== active.id);
      if (otherOpen.length > 0) out.push(`- 另有 ${otherOpen.length} 条开放链，完整记录见 sec_research。`);
    }
    const coverage = r.coverage ?? [];
    if (coverage.length > 0) out.push("", `**覆盖状态**：${coverage.map((item) => `${item.axis}=${item.status}`).join(" · ")}`);
    if (r.ruledOut.length > 0) {
      out.push("", "**最近排除的方向**：");
      for (const item of r.ruledOut.slice(-4)) out.push(`- ${item.text}：${item.reason}`);
      if (r.ruledOut.length > 4) out.push(`- 更早的 ${r.ruledOut.length - 4} 条可用 sec_research 读取，不要重复追查。`);
    }
    return out;
  }
  out.push("## 你的研究记忆");
  out.push("");
  if (r.direction) out.push(`**当前方向**：${r.direction}`);
  if (r.why) out.push(`**为什么是它**：${r.why}`);
  if (r.next) out.push(`**下一步（你自己定的）**：${r.next}`);
  if (r.handoff) out.push(`**上次交接（第 ${r.handoff.round} 轮，模型判断）**：${r.handoff.status} · ${r.handoff.summary}` +
    (r.handoff.evidenceIds.length ? `；证据 ${r.handoff.evidenceIds.join(", ")}` : ""));
  if (!r.direction && !r.next) {
    out.push("上一轮没有留下方向或下一步 —— 这一轮需要重新判断，并把判断写下来。");
  }
  if (r.model.length > 0) {
    out.push("");
    out.push(`**项目认知**（你在前几轮建立起来的，不必重新发现）：`);
    for (const line of r.model) out.push(`- ${line}`);
  }
  if (r.open.length > 0) {
    out.push("");
    out.push(`**未解决的问题**（${r.open.length}）：`);
    for (const q of r.open) out.push(`- ${q}`);
  }
  if ((r.threads?.length ?? 0) > 0) {
    out.push("", "**候选链**：");
    for (const thread of r.threads ?? []) {
      out.push(`- ${thread.id} [${thread.status}${r.activeThread === thread.id ? " · 当前" : ""}] ${thread.hypothesis}`);
      if (thread.evidenceIds.length > 0) out.push(`  已有证据：${thread.evidenceIds.join(", ")}`);
      for (const hop of thread.hops ?? []) out.push(`  ${hop.from} → ${hop.to} [${hop.status}] ${hop.note}${hop.evidenceIds.length > 0 ? ` — ${hop.evidenceIds.join(", ")}` : ""}`);
      if (thread.missing.length > 0) out.push(`  缺失：${thread.missing.join("；")}`);
      if (thread.next && thread.status === "open") out.push(`  下一步：${thread.next}`);
      if (thread.closure) out.push(`  处置：${thread.closure}`);
    }
  }
  if ((r.coverage?.length ?? 0) > 0) {
    out.push("", "**目标相关覆盖**：");
    for (const item of r.coverage ?? []) out.push(`- ${item.axis} [${item.status}] ${item.note}${item.evidenceIds.length > 0 ? ` — ${item.evidenceIds.join(", ")}` : ""}`);
  }
  if (r.ruledOut.length > 0) {
    out.push("");
    out.push(`**已经排除的**（不要再走一遍，除非有新证据）：`);
    for (const item of r.ruledOut) out.push(`- ${item.text}${item.reason ? ` —— ${item.reason}` : ""}`);
  }
  if (Number.isFinite(r.round) && r.round > 0) out.push("", `_(上次更新：第 ${r.round} 轮)_`);
  return out;
}

/** Keep an unfinished candidate line in view even when activeThread was not explicitly set. */
export function nextGoalThread(snapshot: TreeSnapshot): GoalThread | null {
  const research = snapshot.loop?.research;
  const open = (research?.threads ?? []).filter((thread) => thread.status === "open");
  if (open.length === 0) return null;
  const active = open.find((thread) => thread.id === research?.activeThread);
  if (active) return active;
  const evidenceCount = (thread: GoalThread): number => thread.evidenceIds.length +
    (thread.hops ?? []).filter((hop) => hop.status === "supported").length;
  return [...open].sort((a, b) => evidenceCount(b) - evidenceCount(a) || a.id.localeCompare(b.id))[0]!;
}

/** A source-checked handoff becomes a concrete task card; prose alone never becomes a goal verdict. */
export function renderGoalTaskCard(snapshot: TreeSnapshot, round: number, projectRoot?: string): string {
  const research = snapshot.loop?.research;
  const active = nextGoalThread(snapshot);
  const handoff = research?.handoff?.round === round - 1 ? research.handoff : undefined;
  const recentFindings = snapshot.findings.filter((item) => item.round === round - 1);
  const recentObservations = snapshot.observations.filter((item) => item.round === round - 1);
  const recentSurfaces = snapshot.surfaces.filter((item) => item.round === round - 1);
  const source = projectRoot && Array.isArray(snapshot.loop?.goals) ? goalSourceInventory(snapshot, projectRoot) : undefined;
  const audit = projectRoot && Array.isArray(snapshot.loop?.goals) ? goalAuditReadiness(snapshot, projectRoot) : undefined;
  const candidate = source && ["sink", "bridge", "entry"].flatMap((kind) =>
    source.pending.filter((item) => item.kind === kind).slice(0, 1))[0];
  const firstScopeAxis = audit?.pending.find((gap) => /^(?:entry|sink)\b/.test(gap));
  const scopeCandidate = firstScopeAxis ? source?.pending.find((item) => firstScopeAxis.startsWith(item.kind)) : undefined;
  const finding = recentFindings.at(-1);
  const observation = recentObservations.at(-1);
  const automaticTask = finding
    ? `核对 ${finding.id}${finding.location ? ` ${finding.location.file}:${finding.location.line}` : ""} 的未证跳和目标关联`
    : observation?.location
      ? `沿 ${observation.id} ${observation.location.file}:${observation.location.line} 追查下一跳`
      : candidate
        ? `读取 ${candidate.kind} ${candidate.file}:${candidate.line} 的上下文并记录与目标链的关系`
        : undefined;
  const proposed = active?.next ?? (active?.missing[0] ? `核对 ${active.id} 缺失的 ${active.missing[0]}` : undefined) ??
    (research?.round === round - 1 ? research.next : undefined) ??
    handoff?.nextTask ?? automaticTask;
  const prematureClosure = Boolean(!active && audit?.pending.length && proposed &&
    /收束|结案|结束审计|完成审计|生成报告|汇总报告|最终报告|\b(?:conclude|finalize)\b|\bfinish\s+(?:the\s+)?audit\b/i.test(proposed));
  const reviewCandidate = scopeCandidate ?? candidate;
  const task = prematureClosure
    ? reviewCandidate
      ? `核查 ${reviewCandidate.kind} ${reviewCandidate.file}:${reviewCandidate.line}，并记录与目标链及剩余范围的关系`
      : `补齐 ${audit!.pending[0]} 的可定位证据`
    : proposed;
  if (!handoff && !task) return "";
  const lines = ["## 下一轮任务卡"];
  if (handoff) {
    const citedFiles = new Set(projectRoot ? handoff.evidenceIds.flatMap((id) =>
      handoffSourceFiles(snapshot, projectRoot, id)) : []);
    const currentArtifacts = projectRoot ? handoff.evidenceIds.flatMap((id) => artifactEvidenceStamps(snapshot, projectRoot, id)) : [];
    const stampKey = (item: { file: string; sha256: string }): string => `${item.file}\0${item.sha256}`;
    const storedArtifacts = new Set((handoff.evidenceArtifacts ?? []).map(stampKey));
    const sourceCurrent = Boolean(projectRoot && handoff.evidenceIds.every((id) =>
      locatedEvidenceExists(snapshot, projectRoot, id)) &&
      handoff.evidenceFiles.length === citedFiles.size &&
      new Set(handoff.evidenceFiles.map((item) => item.file)).size === citedFiles.size &&
      handoff.evidenceFiles.every((item) => citedFiles.has(item.file)) &&
      handoff.evidenceFiles.every((item) => sourceFileFingerprint(projectRoot, item.file) === item.fingerprint) &&
      storedArtifacts.size === new Set(currentArtifacts.map(stampKey)).size &&
      currentArtifacts.every((item) => storedArtifacts.has(stampKey(item)) && artifactHashMatches(projectRoot, item.file, item.sha256)));
    if (!sourceCurrent && (handoff.evidenceIds.length > 0 || handoff.evidenceFiles.length > 0 || (handoff.evidenceArtifacts?.length ?? 0) > 0)) {
      lines.push(`上轮引用的证据已失效或来源不可核对：${handoff.evidenceIds.join(", ")}。`);
      lines.push("本轮先重读这些位置并更新证据，暂不沿旧结论继续。");
      return lines.join("\n");
    }
    const status: Record<GoalRoundHandoff["status"], string> = {
      advanced: "有进展", refuted: "该假设被证伪", unresolved: "仍未证实", blocked: "受阻",
    };
    lines.push(`上轮模型判断（非插件漏洞结论）：${status[handoff.status]}；${handoff.summary}`);
    if (handoff.evidenceIds.length > 0) lines.push(`依据：${handoff.evidenceIds.join(", ")}`);
    if (handoff.missing.length > 0) lines.push(`还缺：${handoff.missing.slice(0, 4).join("；")}`);
  } else if (recentFindings.length + recentObservations.length + recentSurfaces.length > 0) {
    lines.push(`上轮日志推导（非模型判断）：新增发现 ${recentFindings.length}、观察 ${recentObservations.length}、攻击面 ${recentSurfaces.length}；尚无结构化交接。`);
  }
  if (prematureClosure) lines.push(`上轮建议暂缓：审计范围还有 ${audit!.pending.length} 项待核查，不能先收束目标。`);
  if (active) lines.push(`当前链：${active.id} ${active.hypothesis}；优先补它的缺失跳。`);
  if (task) lines.push(`建议动作（须符合目标与操作约束）：${task}`);
  const otherThread = (research?.threads ?? []).filter((thread) => thread.status === "open" && thread.id !== active?.id)
    .sort((left, right) => right.evidenceIds.length - left.evidenceIds.length)[0];
  const otherCandidate = source && ["sink", "bridge", "entry"].flatMap((kind) =>
    source.pending.filter((item) => item.kind === kind)).find((item) =>
      !(task ?? "").includes(`${item.file}:${item.line}`));
  const otherCandidateDifferent = Boolean(audit?.pending.length && otherCandidate &&
    (otherCandidate.file !== reviewCandidate?.file || otherCandidate.line !== reviewCandidate?.line));
  const alternatives = [
    otherThread ? `另一条开放链 ${otherThread.id}：${otherThread.next ?? otherThread.missing[0] ?? otherThread.hypothesis}` : "",
    audit?.pending.length && reviewCandidate && !(task ?? "").includes(`${reviewCandidate.file}:${reviewCandidate.line}`)
      ? `补覆盖缺口：核查 ${reviewCandidate.kind} ${reviewCandidate.file}:${reviewCandidate.line}` : "",
    otherCandidateDifferent ? `另一源码候选：核查 ${otherCandidate!.kind} ${otherCandidate!.file}:${otherCandidate!.line}` : "",
  ].filter((option) => option && !option.includes(task ?? "") && !(task ?? "").includes(option));
  if (alternatives.length > 0) lines.push(`其它可选方向：${alternatives.slice(0, 2).join("；")}`);
  lines.push("开局先判断是继续、换到另一条证据链，还是补覆盖缺口；必要时先读证据，再用 sec_research 更新 direction、why、next，写明选择依据。任务卡只是建议。");
  if (task && (active || research?.direction)) lines.push("执行此动作时仍在**同一条线**上；若要换线，先把开放链设为 parked/closed 并写 closure，再记录原方向为何结束。");
  lines.push("完成后用 sec_research 更新交接；目标是否达成由源码路径或原始产物绑定的逐跳证据与独立动态见证判定。");
  return lines.join("\n");
}

/**
 * The evidence ledger, in the four states the report and the brief both use.
 *
 * `suspected` is named rather than counted silently, because the whole point of the distinction is that a
 * suspected lead is NOT a finding: it stays in the record, it does not count toward the goal, and it is what
 * the next round should be attacking.
 */
export function renderEvidenceLedger(snapshot: TreeSnapshot, requireReproduced = false): string[] {
  const counts = evidenceCounts(snapshot, requireReproduced);
  if (counts.total === 0) return [];
  const out: string[] = [];
  const order: EvidenceState[] = ["confirmed", "suspected", "blocked", "rejected"];
  const label: Record<EvidenceState, string> = {
    confirmed: "有物证且无记录前提",
    suspected: "待验证",
    blocked: "被阻塞",
    rejected: "已排除",
  };
  out.push(
    order
      .filter((st) => counts[st] > 0)
      .map((st) => `${label[st]} ${counts[st]}`)
      .join(" · "),
  );
  return out;
}

/**
 * THE CONTINUATION BRIEF — the round that is NOT a new assignment.
 *
 * This is the fix for the operator's complaint, stated in their words: "发现了一个口子，然后执行没发现就结束了，但可能
 * 是没有深度分析，然后就跳到下一轮了，这样永远发现不了问题".
 *
 * A round boundary is a transport artefact: the harness re-invokes the model and something has to be said to it.
 * What was said was a fresh research brief — "decide what is most valuable to do now" — and that framing invites
 * exactly the wrong move: the model treats the previous line as delivered, reports its inconclusive attempt, and
 * picks something else next time. The opening is never dug out, because nothing ever told it that the line was
 * still open.
 *
 * So while a thread is open, the brief says: you are still on THIS line, here is where you got to,
 * here is what you have not explained — keep going unless evidence justifies a switch. Leaving requires
 * an explicit closure or parking decision, so a new task cannot silently discard the old line.
 */
export function renderContinueBrief(
  snapshot: TreeSnapshot,
  objective: string,
  round: number,
  opts: SecBriefOptions = {},
): string {
  const r = snapshot.loop?.research;
  const lines: string[] = [];
  const spent = r?.threadRound ?? 1;
  const active = nextGoalThread(snapshot);
  lines.push(`[SEC ROUND ${round} — RESEARCH · CONTINUE: ${clip(active?.hypothesis ?? r?.direction ?? "", 80)}]`);
  lines.push("");
  lines.push(`Objective: ${objective}`);
  lines.push("");
  const taskCard = renderGoalTaskCard(snapshot, round, opts.projectRoot);
  if (taskCard) lines.push(taskCard, "");
  lines.push(
    `## 你还在这条线上（第 ${spent} 轮）`,
  );
  lines.push("");
  if (active) {
    lines.push(`**正在追 ${active.id}**：${active.hypothesis}`);
    if (r?.activeThread !== active.id) lines.push("这条开放候选链由待办状态选出；用 `activeThread` 保留当前方向，或记录证据后结案。");
    if (active.evidenceIds.length > 0) lines.push(`**已钉住**：${active.evidenceIds.join(", ")}`);
    for (const hop of active.hops ?? []) lines.push(`- ${hop.from} → ${hop.to} [${hop.status}] ${hop.note}${hop.evidenceIds.length > 0 ? `（${hop.evidenceIds.join(", ")}）` : ""}`);
    if (active.missing.length > 0) lines.push(`**还缺的跳**：${active.missing.join("；")}`);
    if (active.next) lines.push(`**下一步**：${active.next}`);
  } else if (r?.direction) lines.push(`**正在追**：${r.direction}`);
  if (r?.why) lines.push(`**为什么值得追**：${r.why}`);
  lines.push("");
  lines.push("**优先继续这条线。** 若证据要求转向，先把当前开放链 parked/closed 并写 closure，再选择新方向。");
  lines.push("如果连续几轮没有新增可定位证据或缩小未证实的跳，停止改写同一段研究记录；先核对剩余入口、数据流、终点和源码候选点。审计范围交代完仍无法证明目标时，再用 `sec_goal inconclusive=G-... reason=\"尚缺的跳\"` 记录未证实结果。");
  lines.push("");

  // WHERE IT GOT TO, so continuing does not mean re-deriving.
  const prior = [...secRunRounds(snapshot)].reverse().find((x) => x.kind === "research" && (x.detail ?? "") !== "");
  if (prior?.detail && snapshot.loop?.research?.handoff?.round !== round - 1) {
    lines.push(`上一轮的实际结果：${clip(prior.detail, 300)}`);
    lines.push("");
  }
  const continuationNext = active?.next ?? r?.next;
  if (continuationNext && !taskCard) {
    lines.push(`**你自己定的下一步**：${continuationNext}`);
    lines.push(
      "如果它已经做完了，先说清结果是什么，再定下一个 —— 但仍在**同一条线**上。",
    );
    lines.push("");
  } else if (!continuationNext) {
    // No next step left: the line is still open (nothing closed it) but the model did not say where to go.
    // Leaving it silent would produce an empty-handed round, which is the failure mode this brief exists to
    // prevent.
    lines.push("**你没留下下一步。** " + (taskCard
      ? "这条线要成立，还差的那个事实是什么？上面的任务卡是插件依据日志给出的候选动作；做完后请把自己的判断写成 `next` 和 `handoff`。"
      : "那就从这个问题接着往下：这条线要成立，还差的那个事实是什么？读完它，再把它写成 `next`。"));
    lines.push("");
  }
  if (r?.open && r.open.length > 0) {
    lines.push(`**还没回答的问题**（${r.open.length}）—— 它们就是这条线还没走到底的证据：`);
    for (const q of r.open.slice(0, 8)) lines.push(`- ${q}`);
    lines.push("");
  }

  // ---- THE RULE THAT MAKES DEPTH POSSIBLE -------------------------------------------------------
  lines.push("## 「试了没结果」不是这条线的终点");
  lines.push("");
  lines.push(
    "一次尝试失败，只说明**那个假设**不成立。那条线索还在：换一个假设、换一个入口、换一层调用，继续在这条线上。",
  );
  lines.push("");
  lines.push("这条线有四种方式**结束**；证据不足时保留未证实结论：");
  if (active) lines.push(`当前是 ${active.id}：改追另一条链前，在 threads 中把它设为 closed 或 parked 并写 closure。`);
  lines.push("");
  lines.push(
    "1. **成立了** —— `sec_finding` 补上物证，`sec_update` 去掉 `assumptions`，它变成「已证实」。",
  );
  lines.push(
    "2. **被彻底证伪** —— 不是「我没找到」，而是「最后一跳为什么一定不通」说清楚了。用 `ruledOut` 记下，并换方向：",
  );
  lines.push(
    "   `sec_research direction=\"下一条\" closedThread=\"上一条为什么走到底了\"`",
  );
  lines.push(
    "3. **卡在需要别人的东西上** —— `sec_finding blockers=[...]` 或 `sec_goal block=`。它会进报告，运行会等你。",
  );
  lines.push("");
  lines.push("4. **已核对审计范围但结果仍未证实** —— `sec_goal inconclusive=G-... reason=\"尚缺的跳\"`。未核查的入口、数据流、终点或源码候选点不能靠这一步跳过。");
  lines.push("不要仅改写研究方向或下一步来维持循环；每一轮都要新增可核验结果或如实结案。");

  // ---- THE EVIDENCE, COMPACT ----------------------------------------------------------------
  const counts = evidenceCounts(snapshot);
  if (counts.total > 0) {
    const ledger = renderEvidenceLedger(snapshot).join("");
    lines.push("");
    lines.push(`## 手上有什么`);
    lines.push(
      `- 发现 ${counts.total} 条${ledger ? `（${ledger}）` : ""} · 观察 ${snapshot.observations.length} 条`,
    );
    const suspected = findingsInState(snapshot, "suspected");
    for (const f of suspected.slice(0, 4)) {
      lines.push(
        `- 待验证：${f.id} [${f.severity ?? "?"}] ${clip(f.title, 90)}` +
          (f.location ? ` — ${f.location.file}:${f.location.line}` : ""),
      );
    }
  }

  lines.push("");
  lines.push("## 收尾");
  lines.push("");
  lines.push(
    "`sec_research` 至少更新 `next`（下一轮具体做什么）和 `open`（还差什么）。同一条线上，`direction` **保持不变** —— " +
      "保持不变的更新才说明你还在挖；变了就说明你换了题，那时要写 `closedThread`。",
  );
  lines.push("可用 `handoff` 留下本轮判断、证据 ID、缺失事实和 nextTask；它只生成下一轮任务卡，不替代 finding 或逐跳核验。");
  return lines.join("\n");
}

/**
 * The autonomous round.
 *
 * There is deliberately NO stage list, NO checklist of vulnerability classes and NO priority table here. The
 * operator gave an objective; this brief hands the model the memory, the live state of its own record, the
 * capabilities it has, and one question: what is the most valuable thing to find out next. A pipeline would
 * answer that question for it, and a pipeline is what this round exists to replace.
 */
function unreviewedProposalHints(snapshot: TreeSnapshot, projectRoot: string):
  { taskId: string; proposalId: string; claimScope: string; claim: string; taskState: string }[] {
  const runDir = readActiveRun(projectRoot)?.dir ?? ".";
  const reviewed = new Set(snapshot.proposalReviews.filter((item) => item.decision !== "reopened").map((item) => item.proposalId));
  return snapshot.auditTasks.flatMap((task) => readTaskProposals(projectRoot, runDir, task.taskId).proposals
    .filter((proposal) => !reviewed.has(proposal.proposalId))
    .map((proposal) => ({ taskId: task.taskId, proposalId: proposal.proposalId,
      claimScope: proposal.claimScope ?? "legacy-unspecified", claim: proposal.claim ?? proposal.summary,
      taskState: task.state })));
}

export function renderResearchBrief(
  snapshot: TreeSnapshot,
  objective: string,
  round: number,
  opts: SecBriefOptions = {},
): string {
  const lines: string[] = [];
  const compact = snapshot.roundRecords.length >= 2;
  lines.push(`[SEC ROUND ${round} — RESEARCH]`);
  lines.push("");
  lines.push(`Objective: ${objective}`);
  lines.push("");

  const taskCard = renderGoalTaskCard(snapshot, round, opts.projectRoot);
  if (taskCard) lines.push(taskCard, "");

  const memory = renderResearchMemory(snapshot, compact ? "working" : "full");
  lines.push(...memory);
  lines.push("");
  const audit = goalAuditReadiness(snapshot, opts.projectRoot);
  if (audit.deferred.length > 0) lines.push(`**按目标延后（未审计）**：${audit.deferred.join("；")}。可用 sec_artifact_scope 记录成组依据。`);
  if (!audit.complete) {
    if (audit.blindSpots.length > 0) {
      lines.push(`**当前工具盲区**：${audit.blindSpots.slice(0, compact ? 2 : audit.blindSpots.length).join("；")}。这部分不能算已审计；其余可核查范围先继续。`);
      if (!compact) lines.push("只有项目没有任何可由当前规则独立核验路径的源码时，才能用缺少该能力的源码文件的 `sec_observe` 位置证据把 coverage 记为 `blocked`。若还有可核验源码，先核查并记录那部分；不能用盲区跳过它。待核查项目清零后，`inconclusive` 会保留未证实结果并让运行暂停等待人工核查。");
    }
    if (audit.blindSpots.some((gap) => gap.includes("源码候选点扫描未完成"))) {
      lines.push("源码扫描遇到预算上限时，调用无参数 `sec_source_scan` 自动取下一待扫分片；也可指定 subPath=<文件或目录>。每片保存指纹，变更后重新进入队列；候选点仍须逐个核查。");
      if (opts.projectRoot) {
        const terms = goalScanTerms(snapshot);
        const plan = readSourceScanPlan(opts.projectRoot);
        if (plan?.signature === sourceScanSignature(terms.impacts, terms.observed)) {
          const next = plan.shards.find((item) => item.status === "pending");
          lines.push(`源码分片计划快照：${plan.covered}/${plan.eligible} 文件已覆盖；` +
            `${plan.shards.filter((item) => item.status === "pending").length} 片待扫。` +
            `${next ? `下一片 ${next.subPath}（${next.files} 文件）。` : "调用 sec_source_scan 刷新队列。"}`);
        }
      }
    }
    if (Array.isArray(snapshot.loop?.goals)) {
      const states = goalStates(snapshot, snapshot.loop.goals, opts.projectRoot);
      if (states.some((state) => state.met)) {
        lines.push("**目标已有命中记录。现在优先交代审计范围与未解线索，完成后运行才会结束。**");
      } else if (allGoalsSettled(states)) {
        lines.push("**目标结果虽已标记未证实或放弃，审计范围仍未交代完；继续核对剩余源码、原始编译产物和登记的攻击面，不得报告为已完成。**");
      }
    }
    if (!snapshot.surfaces.some((item) => item.kind === "entrypoint")) {
      lines.push("**先建立入口清单**：查路由注册、服务监听与外部调用入口，把能定位的入口记为 `sec_surface`。无法证明的部署条件保持未知。");
    }
    lines.push(`**尚未交代的审计范围**：${compact ? `${audit.gaps.length} 项；优先 ${audit.gaps.slice(0, 3).join("；")}` : audit.gaps.join("；")}`);
    const openSurfaces = snapshot.surfaces.filter((item) => item.status === "open" || item.status === "digging")
      .sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0) || a.id.localeCompare(b.id));
    if (openSurfaces.length > 0) lines.push(`已登记但未结案 ${openSurfaces.length} 项；当前可优先核对：${openSurfaces.slice(0, 3)
      .map((item) => `${item.id} ${clip(item.title, 65)}${surfaceCoordinate(item) ? ` (${surfaceCoordinate(item)})` : ""}`).join("；")}。已有证据时用 sec_update 或 sec_clear 记录处置；这些只是建议，不限制其它调查。`);
    lines.push(compact
      ? "用 sec_surface、sec_observe、sec_research 记录本轮新证据；候选链的缺失跳保留在 threads。"
      : "用 `sec_surface` 登记并评估入口、边界和执行点；用 `sec_observe` 保留可定位事实，再通过 `sec_research coverage` 引用证据。静态公网前提核对源码路由，只有实际部署验证模式要求版本与部署证据。候选链用 `threads` 记录已证实跳、缺失跳和下一步；转向前关闭或暂停当前链。");
    lines.push("");
  }

  if (snapshot.roundRecords.length < 2) {
    lines.push("先用 `sec_target` 识别源码、编译交付物、CLI 和当前 OMP MCP 分析器；按需调用原生工具或 `sec_exec` 留存 E-id。大 JAR/WAR 的完整反编译可用 `sec_artifact_index` 分批索引，再用 `sec_archive_coverage` 看未映射类和嵌套归档；具体 JVM 调用点可用 `sec_jvm_verify` 核对 J-id。PYC/.NET/ELF/PE 可用 `sec_compiled_map` 建立可续跑的代码对象、方法或函数索引，按 U-id 检查后用 `sec_compiled_review` 记录未解范围；单个调用点可用 `sec_compiled_hop_verify` 核对 H-id。IDA MCP 同会话查询可得到原件绑定 E-id，但任意 Python 输出不独立证明地址。跨文件/产物跳用 `sec_link_verify` 核对 L-id；x86-64 ELF 内部直连及 rdi 传递用 `sec_binary_verify` 核对 B-id；本地 Linux 活目标可用 `sec_runtime_identity_verify` 将监听 PID 与映射 ELF 绑定为 R-id。E/J/H/L/B/R 均不能单独证明完整漏洞效果。");
    lines.push("");
  }
  if (opts.projectRoot && loadSettings(opts.projectRoot).settings.subagentMode === "on") {
    const pending = tasksWaiting(snapshot);
    const unreviewedProposals = unreviewedProposalHints(snapshot, opts.projectRoot);
    lines.push(`子任务：${pending.length} 个在途，${unreviewedProposals.length} 条提议待主审阅（含超时任务留下的完整提议）。用 sec_tasks 读取 P-id；独立问题可用 sec_delegate 按需交给五角色，正式证据仍由本轮核对。`);
    for (const proposal of unreviewedProposals.slice(0, 3)) {
      lines.push(`- 待审 ${proposal.proposalId} / ${proposal.taskId}（子任务 ${proposal.taskState}，${proposal.claimScope}）：${clip(proposal.claim, 130)}。先用 sec_tasks action=show taskId=${proposal.taskId} proposalId=${proposal.proposalId} 看详情，再核对原件并决定 accept/reject。`);
    }
    if (unreviewedProposals.length > 3) lines.push(`- 另有 ${unreviewedProposals.length - 3} 条待审提议，可用 sec_tasks action=list 查看。`);
    for (const task of snapshot.auditTasks.slice(-6)) {
      lines.push(`- ${task.taskId} ${task.role} ${task.state}${task.subagentRunId ? ` · 子运行 ${task.subagentRunId}` : ""}${task.note ? ` · ${clip(task.note, 90)}` : ""}`);
    }
    if (snapshot.auditTasks.length === 0) lines.push("如果主会话已选一条核心调查线，而入口/认证或二进制路径还有可分离的缺口，可先用 sec_delegate_suggest 取得当前 G-id 与真实原件文件的可选任务卡，再决定是否委派；不必为使用子 agent 而委派。");
  }
  if (broadAuditObjective(objective)) {
    lines.push("这个目标要求全面审计：用 `sec_scope` 查看模块和漏洞类别清单，逐项以已定位的 O/F/S/E 证据标记 assessed 或 excluded；命中一条 finding 不等于整个范围完成。");
    lines.push("");
  }
  const failedRepeat = opts.projectRoot ? repeatedFailedExecution(opts.projectRoot) : undefined;
  if (failedRepeat) {
    lines.push(`**工具连续失败**：${failedRepeat} 已重复失败。先检查运行条件、参数或换工具；不要只重试同一命令。`);
    lines.push("");
  }

  // ---- WHAT I ALREADY HOLD, WITH ITS COST OF BEING WRONG --------------------------------
  const counts = evidenceCounts(snapshot);
  const surfaces = surfaceProgress(snapshot);
  lines.push("## 你手上现在有什么");
  lines.push(
    `- 发现 ${counts.total} 条${counts.total > 0 ? `（${renderEvidenceLedger(snapshot).join("")}）` : ""}` +
      (surfaces.total > 0 ? ` · 攻击面 ${surfaces.total} 条，其中 ${surfaces.cleared} 条已判定有守卫` : "") +
      ` · 观察 ${snapshot.observations.length} 条`,
  );
  const suspected = findingsInState(snapshot, "suspected");
  const blockedList = findingsInState(snapshot, "blocked");
  if (suspected.length > 0) {
    lines.push("");
    lines.push(`**待验证的线索**（有证据但还没钉死 —— 通常是下一轮最该动的东西）：`);
    for (const f of suspected.slice(0, 6)) {
      lines.push(`- ${f.id} [${f.severity ?? "?"}] ${clip(f.title, 100)}${f.location ? ` — ${f.location.file}:${f.location.line}` : ""}`);
    }
  }
  if (blockedList.length > 0) {
    lines.push("");
    lines.push(`**卡住的门**（还差东西才能继续）：`);
    for (const f of blockedList.slice(0, 4)) {
      lines.push(`- ${f.id} 还差 ${(f.blockers ?? []).length} 个门：${clip((f.blockers ?? []).join(" / "), 180)}`);
    }
  }

  // ---- THE CAPABILITIES, WITH THEIR LIVE STATE ----------------------------------------
  // Not a workflow. Each is an option, and the state beside it is why choosing it is cheap or expensive now.
  lines.push("");

  if (compact) {
    lines.push("工具：读源码；sec_target 识别目标及 CLI/MCP 分析器；sec_skill 按需加载方法；sec_exec 和已配置 MCP 查询留存 E-id；sec_artifact_index / sec_archive_coverage 处理大型 JAR/WAR 反编译；sec_jvm_verify 核对 J-id；sec_compiled_map / sec_compiled_review 分批检查 PYC/.NET/ELF/PE 单元，sec_compiled_hop_verify 核对 H-id；sec_link_verify 核对 L-id；sec_binary_verify 核对 ELF 内部 B-id；本地活 ELF 可用 sec_runtime_identity_verify 核对 R-id；sec_observe、sec_finding、sec_research 留存事实、发现和下一步。记录按需用 sec_recall、sec_show 取回。");
    lines.push("研究状态以 sec_research 持久保存；Pi todo 可用但不是每轮必需，不必把同一计划反复写两处。");
    if (opts.projectRoot && loadSettings(opts.projectRoot).settings.subagentMode === "on") lines.push("独立缺口可先用 sec_delegate_suggest 取可选任务卡，再用 sec_delegate 按需委派；用 sec_tasks 查看提议并在主会话核对正式证据后采纳。委派本身不算漏洞进展。");
  } else {
    lines.push("## 你可以调用什么（没有规定顺序，不需要都做）");
    lines.push("| 能力 | 现在用它值不值 |");
    lines.push("|---|---|");
    lines.push(
      `| 读文件 / 搜索 / 跑命令 | 永远可用，不产生记录。**读完的结论要用工具写下来，否则下一轮它就没了。** |`,
    );
    lines.push("| `sec_target` / `sec_exec` | 识别源码与交付物；在没有 finding 时也可运行工具并保留 E-id、输出与产物。 | ");
    lines.push("| `sec_artifact_index` / `sec_archive_coverage` | 分批索引完整反编译输出，查类级映射、未解类和嵌套归档；文本命中仅是线索。 | ");
    lines.push("| `sec_jvm_verify` | 从当前 JAR/WAR 原件提取单个类，独立核对 invoke 符号调用点；J-id 不证明虚方法实际分派或漏洞效果。 | ");
    lines.push("| `sec_compiled_map` / `sec_compiled_review` | 为 PYC/.NET/ELF/PE 建立单元索引，按 U-id 检查并记录已审与未解；索引不证明整件已覆盖。 | ");
    lines.push("| `sec_compiled_hop_verify` | 从当前原件核对一个 PYC/.NET 符号调用或 ELF/PE 直接调用 H-id；不证明实际分派、传参或效果。 | ");
    lines.push("| `sec_binary_verify` | 对 x86-64 ELF 直接调用和 rdi 参数逐跳机器核验；间接跳/守卫未知不算证明。 | ");
    lines.push("| `sec_link_verify` | 对当前原件的特定源码配置/字节码/ELF 跨文件连接独立核对；L-id 只证明静态连接。 | ");
    lines.push("| `sec_runtime_identity_verify` | Linux 本地进程、IPv4 监听 socket 与实际映射 ELF 的同一进程身份；R-id 不替代认证或效果证明。 | ");
    lines.push("| `sec_skill` | 按当前语言和问题推荐已安装的 skill，只读取当下需要的一份并记录版本。 | ");
    lines.push("| `sec_source_scan` | 根目录扫描超预算时分目录继续，保留文件指纹；旧分片源码改变后需重扫。 | ");
    lines.push("| Pi 的 subagent（若当前会话提供） | 可分查独立模块；子任务结论先作线索，主运行复核目标版本、源码位置或原始二进制地址及逐跳证据后再记录 finding。 | ");
    if (opts.projectRoot && loadSettings(opts.projectRoot).settings.subagentMode === "on") lines.push("| `sec_delegate_suggest` / `sec_delegate` / `sec_tasks` | 先看可选的具体问题，再有归属地委派、审阅提议；主会话核对后关联正式 O/F/S/E/B/J/H，任务完成不等于目标达成。 | ");
    lines.push(
      `| \`sec_observe\` 记一条事实 | ${snapshot.observations.length} 条。位置 + 一句结论；重复不算新进展。 |`,
    );
    lines.push(
      `| \`sec_finding\` 记一条假设或发现 | ${counts.total} 条。**没有物证会被拒**；有待证假设就写在 \`assumptions\`。 |`,
    );
    lines.push(
      `| \`sec_surface\` 列一个值得查的位置 | ${surfaces.total} 条${surfaces.open > 0 ? `，${surfaces.open} 条没查` : ""}。已定位的排在前面。 |`,
    );
    lines.push(`| \`sec_clear\` 判定某处有守卫 | 需要说出守卫并给出行号。这是**结果**，不是没找到。 |`);
    lines.push(`| \`sec_dig\` / \`sec_escalate\` 要求更多轮次 | 一个方向还有下文时用。 |`);
    lines.push(`| \`sec_verify\` 跑一条命令验证 | 有可粘贴的命令时用；跑不动就保持 \`suspected\`，不要写成已证实。 |`);
    lines.push(`| \`sec_research\` 更新研究状态 | **本轮结束前必须用一次**（见下）。 |`);
    lines.push(`| \`sec_goal block=\` / \`abandon=\` | 需要别人给条件 / 确认此路不通时用，会记进报告。 |`);
  }

  // ---- THE ONE INSTRUCTION -----------------------------------------------------------
  lines.push("");
  lines.push("## 这一轮");
  lines.push("");
  if (compact) {
    lines.push("继续当前有证据的方向；若它已证伪，记录理由再转向。只做能增加可核验认知的工作，未知跳保留为 open。");
  } else {
    lines.push(
      "没有给你指定对象。**你自己判断这一轮最值得弄清楚的是什么**，然后去做。判据只有一条：做完之后，",
    );
    lines.push("你（或下一轮）对「这个项目里有没有漏洞、在哪、凭什么」的了解，比现在更多。");
    lines.push("");
    lines.push("- 若上一轮的方向还有下文 —— **继续它**，不要换个地方重新开始。");
    lines.push("- 若上一轮的判断被新证据推翻了 —— 更新记忆，说清楚新证据是什么，然后换方向。");
    lines.push("- 若某个线索值钱但你这一轮只走了一步 —— 把它写进 `open`，别丢。");
    lines.push("- 若你发现自己在一个已经证明是死胡同的方向上 —— 用 `ruledOut` 记下来，连同理由。");
    lines.push("");
    lines.push("**禁止**：为了填满一轮而去读无关文件、为了看起来有进展而重复已知事实、把猜测写成发现。");
    lines.push("一轮读完什么也没有，也是合法的结果 —— 把它说清楚，比编一条强。");
  }

  // ---- THE CLOSE, WHICH IS NOT OPTIONAL ----------------------------------------------
  lines.push("");
  lines.push("## 收尾（必须）");
  lines.push("");
  if (compact) {
    lines.push("本轮结束前用 sec_research 更新 direction、why、next、open，并用 handoff 留下本轮判断、证据 ID、缺失事实及 nextTask。有新架构认知写 model，证伪方向写 ruledOut。只改文字不算新证据。");
    return lines.join("\n");
  }
  lines.push("本轮结束前调用 **`sec_research`**，至少写下：");
  lines.push("");
  lines.push("1. `direction` —— 你现在在研究什么（一句话）");
  lines.push("2. `why` —— 为什么是它而不是别的（这是决策依据，是下一轮能反对你的唯一东西）");
  lines.push("3. `next` —— 下一轮具体做什么，小到一轮能做完");
  lines.push("4. `open` —— 还没解决的问题（**整体替换**，把你现在手上的全写上）");
  lines.push("");
  lines.push("有新认知就写 `model`（项目架构、认证体系、关键数据流、信任边界 —— 一行一条，整体替换）；");
  lines.push("排除了什么就写 `ruledOut`（追加，要带理由）。");
  lines.push("把本轮结果写入 `handoff`（status、summary、evidenceIds、missing、nextTask）；advanced/refuted 必须引用可定位证据。它只决定下轮任务，不直接证明目标。");
  lines.push("");
  lines.push("不写 = 下一轮从零开始 = 这次研究变成一串互不相干的扫描。");
  return lines.join("\n");
}

/**
 * A PURSUIT round: attack the gate of a finding that is one step from the objective.
 *
 * This brief exists because of a measured failure, and it is worth stating precisely because the
 * fix is aimed at exactly what happened. A critical RCE was recorded with `preAuth: false`; the loop
 * marked its surface item examined and went on enumerating. The operator then asked, in chat, "can
 * this be pre-auth?" — and that ONE question, in two exchanges, produced a critical pre-auth RCE:
 * they enumerated the unauthenticated entrypoints against the expression sink, queried the live
 * database for a usable share record, questioned that premise, and found the real flaw — the guard
 * read `request.getParameter("id")` (query string) while the handler read `@RequestBody.id`. The
 * loop contributed nothing to any of it.
 *
 * So this brief is NOT "go and think about the gate". It is a PLAYBOOK: the moves that actually
 * break a gate, ordered cheapest-and-most-decisive first. A goal run instead receives one
 * evidence-specific question; the full playbook remains for the general /loopsec sweep.
 */
function renderGoalPursuitBrief(snapshot: TreeSnapshot, objective: string, round: number,
  finding: SecFinding, opts: SecBriefOptions): string {
  const goals = snapshot.loop?.goals ?? [];
  const goal = goals.find((item) => item.impact === finding.impact) ?? goals.find((item) =>
    snapshot.findings.some((target) => target.impact === item.impact && target.chainOf?.includes(finding.id)));
  const gaps = goal && goal.impact === finding.impact
    ? approachForGoalFinding(snapshot, goal, finding, opts.projectRoot).gaps : [];
  const gates = gatesOfFinding(finding, authGateRelevant(snapshot));
  const reason = depthReasons(finding, opts.probesAllowed === true, authGateRelevant(snapshot));
  const concreteGap = gaps.find((item) => !/\d+ 个门未开|\d+ 条 \[假设\]|未提供项目根目录/.test(item));
  const question = concreteGap
    ? `核对 ${concreteGap}；定位造成该断点的入口、守卫或载体。`
    : gates[0]
      ? `核对前提「${gates[0]}」是否真的阻断 ${finding.id}；读守卫及其调用方并记录证据。`
      : reason.includes("unproven")
        ? `对 ${finding.id} 先声明可检查的预期，再核验实际效果；无可用环境时记录缺少的条件。`
        : `沿 ${finding.id} 的已定位路径核对下一跳与目标终点的关系。`;
  const lines = [
    `[SEC ROUND ${round} — PURSUE ${finding.id}]`,
    `目标：${objective}`,
    `本轮发现：${finding.id} [${finding.severity ?? "unrated"}] ${finding.category} — ${finding.title}`,
    ...(finding.location ? [`位置：${finding.location.file}:${finding.location.line}`] : []),
    `追索预算：${finding.pursuitSpent ?? 0}/${opts.pursuitBudget ?? 2}`,
    ...(goal ? [`关联目标：${goal.id}（${goal.impact}）${finding.impact === goal.impact ? "" : "；当前只是中间能力"}`] : []),
    ...(gates.length > 0 ? [`当前门槛：${clip(gates[0]!, 180)}`] : []),
    ...(snapshot.loop?.research?.handoff?.summary ? [`上轮证据交接：${clip(snapshot.loop.research.handoff.summary, 180)}`] : []),
    `本轮唯一问题：${clip(question, 300)}`,
    "先用源码或已授权的局部实验核对这一点；不能证明时写明缺失的具体事实，不把猜测记为 supported。",
    ...(opts.projectRoot && loadSettings(opts.projectRoot).settings.subagentMode === "on"
      ? ["若守卫或入口可独立核查，可先看 sec_delegate_suggest，再按需用 sec_delegate 委派一个具体问题；提议仍须主会话复核。"] : []),
    "门槛已打开则更新 blocker/路径证据；证伪或继续受阻则写清原因并关闭或停放这条追索。",
    "本轮结束前用 sec_research 留下证据 ID、未解决的跳和下一轮一个具体任务。",
  ];
  return lines.join("\n");
}

export function renderSecPursuitBrief(
  snapshot: TreeSnapshot,
  objective: string,
  round: number,
  finding: SecFinding,
  opts: SecBriefOptions = {},
): string {
  if (Array.isArray(snapshot.loop?.goals)) {
    return renderGoalPursuitBrief(snapshot, objective, round, finding, opts);
  }
  const budget = opts.pursuitBudget ?? 2;
  const spent = finding.pursuitSpent ?? 0;
  const gates = gatesOfFinding(finding, authGateRelevant(snapshot));
  const reasons = depthReasons(finding, opts.probesAllowed === true, authGateRelevant(snapshot));
  const lines: string[] = [];
  lines.push(`[SEC ROUND ${round} — PURSUE ${finding.id}]`);
  lines.push("");
  lines.push(`Objective: ${objective}`);
  lines.push("");
  if (opts.projectRoot && loadSettings(opts.projectRoot).settings.subagentMode === "on") {
    const pending = unreviewedProposalHints(snapshot, opts.projectRoot);
    if (pending.length > 0) {
      lines.push(`已有 ${pending.length} 条子任务提议尚未由主会话审阅；如果与 ${finding.id} 的门相关，先复核原件并处置，避免重复派发同一问题。`);
      for (const proposal of pending.slice(0, 2)) lines.push(`- ${proposal.proposalId} / ${proposal.taskId} [${proposal.claimScope}] ${clip(proposal.claim, 110)}；sec_tasks action=show taskId=${proposal.taskId} proposalId=${proposal.proposalId}`);
    }
    lines.push("本追索轮也可用 sec_delegate_suggest / sec_delegate 按需分查独立的一跳；主会话继续亲自核对核心证据。threadId 只引用已记录线程，未定位 E-id 可省略。", "");
  }
  if (opts.lastRound) lines.push(opts.lastRound);
  const stall = renderStall(opts.loop ?? snapshot.loop);
  if (stall) lines.push(stall);
  if (opts.lastRound || stall) lines.push("");
  lines.push("--- THIS ROUND IS THIS FINDING, NOT THE WORK LIST ---");
  lines.push(`  ${finding.id}  [${finding.severity ?? "unrated"}] ${finding.category}`);
  lines.push(`  ${finding.title}`);
  if (finding.location) lines.push(`  at ${finding.location.file}:${finding.location.line}`);
  if (finding.preAuth === false) lines.push("  recorded as POST-AUTH — a session is required first");
  if (finding.preAuth === true) lines.push("  recorded as PRE-AUTH (the gate below is something else)");
  lines.push(`  PURSUIT ${spent}/${budget} — ${budget - spent} round(s) left on this finding`);
  lines.push("--- END ---");
  lines.push("");
  lines.push("**You found something real and it is ONE STEP from the objective. Do NOT go to the next**");
  lines.push("**surface item this round.** Everything else on the list can wait; this cannot, because");
  lines.push("closing the gate below is what turns this into the objective.");
  lines.push("");
  // WHY THIS FINDING — the depth reasons, so the round knows which playbook applies. A gate and
  // "there is more here" are different problems and deserve different rounds.
  lines.push("--- WHY THIS FINDING IS BEING DEEPENED ---");
  if (reasons.includes("gate")) lines.push("  - it is REAL but does not work yet — a gate is blocking it");
  if (reasons.includes("deepen")) lines.push("  - you recorded that there is MORE HERE (deepen=true) — this round finishes turning it over");
  if (reasons.includes("unproven")) lines.push("  - it has never been RUN — a claim with an artifact and no test");
  lines.push("--- END ---");
  lines.push("");
  if (gates.length > 0) {
    lines.push("--- THE GATE ---");
    for (const g of gates) lines.push(`  - ${g}`);
    lines.push("--- END ---");
    lines.push("");
  }

  // THE FIRST INSTRUCTION CAN BE AN EXIT. A post-auth finding is now a pursuit candidate
  // automatically, which means a run whose objective is NOT about pre-auth lands here on its first
  // high post-auth finding. One sentence closes it; without this line the mechanism would tax every
  // ordinary audit.
  if (finding.preAuth === false && (finding.blockers?.length ?? 0) === 0) {
    lines.push(`**FIRST: does this objective even care about pre-auth?** If \`${clip(objective, 100)}\``);
    lines.push("does not require reaching the sink without authentication, then this gate is not worth a");
    lines.push("round — close it and go back to the plan:");
    lines.push(`  \`sec_update ${finding.id} pursuitClosed="目标不要求认证前，该发现的认证后属性不构成缺口"\``);
    lines.push("Only continue if pre-auth reachability is what this run is FOR.");
    lines.push("");
  }

  if (gates.length > 0) {
  lines.push("--- HOW TO BREAK A GATE: four moves, in this order ---");
  lines.push("");
  lines.push("**MOVE 0 — VERIFY THE GATE ITSELF. Maybe it is not real.**");
  lines.push("The premise you recorded may be wrong, and this is the cheapest move because it needs no new");
  lines.push("entry: re-read the guard's ACTUAL body, not its name, and check what it really disables or");
  lines.push("enforces. Measured example from a real run: a template sandbox was recorded as complete because");
  lines.push("one line read `disableFeature(Feature.NewInstance)` — the library's default feature set is");
  lines.push("*fully* enabled, so `Use`, `StaticMethods` and `StaticFields` were wide open and code execution");
  lines.push("was reachable through `use java.lang.System; System.load(...)` with no `new` at all. That finding");
  lines.push("was re-graded from high to CRITICAL without ever attacking an entrypoint.");
  lines.push("Ask: which specific check makes this impossible, at which line, and does it check what its");
  lines.push("name claims? A `sanitize()` that concatenates is not a sanitizer; an `isValid()` that returns");
  lines.push("true on a missing field is not a check.");
  lines.push("");
  lines.push("**MOVE 1 — FIND AN ENTRY THAT SKIPS THE GATE ENTIRELY.**");
  lines.push("Do not hunt for a bypass of the check; hunt for a second door into the same SINK. Enumerate");
  lines.push("**every unauthenticated entrypoint you know of, crossed with this sink**, and ask of each pair:");
  lines.push("does attacker-controlled input from that entry reach the same dangerous call?");
  lines.push("  - the anonymous/public routes your recon found, and every `@NoAuth`-style annotation;");
  lines.push("  - a share/token/preview/explicitly-public route, and its whitelist in the config;");
  lines.push("  - an export/render/download variant of the same handler (`show`, `exportPdf`, `exportExcel`");
  lines.push("    usually share the whole data path — one guard, four entries);");
  lines.push("  - an internal/RPC/websocket/GraphQL entry that calls the same service method.");
  lines.push("This is where a run usually wins, because the sink is already proven and only the door is new.");
  lines.push("");
  lines.push("**MOVE 2 — PARAMETER SOURCE CONFUSION. The guard and the handler may read DIFFERENT inputs.**");
  lines.push("The single highest-yield auth-bypass pattern, and it is worth checking literally: for the SAME");
  lines.push("request, **where does the guard get the value it validates, and where does the handler get the");
  lines.push("value it acts on?** If they differ, put a legitimate value where the guard looks and the");
  lines.push("attacker's value where the handler looks.");
  lines.push("  - guard reads `request.getParameter(\"id\")` (query string) while the handler reads");
  lines.push("    `@RequestBody.id` (JSON body) → `?id=<a value the guard accepts>` with a different body id.");
  lines.push("    Measured: this exact mismatch turned a post-auth expression-injection into a CRITICAL");
  lines.push("    pre-auth RCE on a real target, and JSON bodies never enter `parameterMap`, so the two values");
  lines.push("    genuinely cannot agree by accident.");
  lines.push("  - guard checks the path prefix while the handler routes on a suffix; guard checks a header");
  lines.push("    the client controls, or a cookie whose signature is not verified; guard validates one id");
  lines.push("    and the handler resolves a second one from the same body.");
  lines.push("  - guard runs on `/api/**` while an identical handler exists under `/internal/**` or `/v2/**`.");
  lines.push("Read the guard's read side and the handler's read side as two separate code paths and diff them.");
  lines.push("");
  lines.push("**MOVE 3 — FIND THE DATA OR CONFIG THAT UNLOCKS IT.**");
  lines.push("Many gates are not code but STATE: a record, a token, a flag, a default. Go and look at the");
  lines.push("state instead of the code:");
  lines.push("  - **seed/fixture SQL and migration scripts in the repo** — plaintext tokens, default passwords");
  lines.push("    and demo share records are routinely checked in. A leaked token whose row is enabled is a");
  lines.push("    working bypass, and the repo is where it lives.");
  lines.push("  - the **shipped default** of the setting that gates you, and whether the default deployment");
  lines.push("    uses it (config files, env defaults, docker-compose, the example app's profile).");
  lines.push("  - whether the guard's own condition is satisfied by a record that ALREADY exists — a share");
  lines.push("    row, a public flag, a disabled feature. Query the state if the target is reachable.");
  lines.push("  - a **token that unlocks a different object than the one being protected**: check whether the");
  lines.push("    guard validates the OBJECT it was given, or only that A valid token exists somewhere.");
  lines.push("");
  lines.push("**MOVE 4 — TEST IT. A gate you only READ is a gate you may have misread.**");
  lines.push("You have tools. If a live instance is reachable, send the request — do not stop at \"the code");
  lines.push("says this is blocked\". A 500 carrying your own string, or a response body whose length changes");
  lines.push("with your input, is proof that beats any reading. `sec_verify` records the run so the finding");
  lines.push("becomes REPRODUCED instead of static; plain `bash` (curl, docker, mysql) works too, as long as");
  lines.push("what you learn ends up recorded here.");
  lines.push("");
  } else {
    renderNonGateDepth(lines, finding);
  }
  // Same rule as the analyze brief: the axes do not change from one pursuit round to the next.
  lines.push("--- THE DEPTH AXES FOR THIS KIND OF PROBLEM ---");
  lines.push(renderSecLadder("auth-bypass", opts.firstLook ?? true));
  lines.push("");
  lines.push("--- HOW THIS ROUND CAN END ---");
  lines.push("**The gate opened** → record the ENABLING thing as its own finding (`sec_finding`, with its own");
  lines.push("artifact — an auth bypass IS a finding, not a footnote), then update this one:");
  lines.push(`  \`sec_update ${finding.id} blockers=[]\``);
  lines.push(`  \`sec_update ${finding.id} preAuth=true\``, "   (if it is now reachable pre-auth)");
  lines.push("  or link them so the report can state the chain:");
  lines.push(`  \`sec_update ${finding.id} chainOf=[<new finding id>, ${finding.id}]\``);
  lines.push("**The gate is still closed, and you know more now** → refine it. Replace the blocker text with");
  lines.push("what you actually established. A refined blocker is progress; the same text is not.");
  lines.push("**The gate cannot be opened** → close the pursuit with the reason, so the report says the");
  lines.push("finding was ATTACKED rather than forgotten:");
  lines.push(`  \`sec_update ${finding.id} pursuitClosed="试过 <哪几条路>：<为什么每条都不成立>"\``);
  lines.push("**A new place the pursuit revealed** → `sec_surface` it (it joins the plan, and the loop");
  lines.push("returns to the plan when this gate is settled).");
  lines.push("");
  lines.push(`**A note on the budget:** this finding gets ${budget} pursuit round(s) in total. Past that it is`);
  lines.push("left as a recorded near miss and the loop goes back to the list — a pursuit that never ends");
  lines.push("is the same as never deciding.");
  lines.push("");
  lines.push(renderFoundSoFar(snapshot));
  lines.push("");
  lines.push(`(wider context lives in \`${SEC_STATE_DIR_NAME}/recon.md\` — this run's ceiling.)`);
  return lines.join("\n");
}

/**
/**
 * Round 3..N: work ONE item on the list, all the way down.
 *
 * The loop ASSIGNS the item, and that is the point: the analysis is systematic rather
 * than whatever the model felt like reading, and a round cannot drift onto something
 * else because it found the assigned item uninteresting.
 */
export function renderSecAnalyzeBrief(
  snapshot: TreeSnapshot,
  objective: string,
  round: number,
  item: SecSurface,
  opts: SecBriefOptions = {},
): string {
  const digBudget = opts.digBudget ?? SEC_DIG_BUDGET;
  const lines: string[] = [];
  lines.push(`[SEC ROUND ${round} — ANALYZE ${item.id}]`);
  lines.push("");
  lines.push(`Objective: ${objective}`);
  lines.push("");
  // The two lines that were missing entirely: what just happened, and how close the run is
  // to being stopped because of it.
  if (opts.lastRound) lines.push(opts.lastRound);
  const stall = renderStall(opts.loop ?? snapshot.loop);
  if (stall) lines.push(stall);
  if (opts.lastRound || stall) lines.push("");
  lines.push("--- THIS ROUND IS THIS ITEM ---");
  lines.push(`  ${item.id}  [${item.kind}]  ${item.title}`);
  if (surfaceCoordinate(item)) lines.push(`  at ${surfaceCoordinate(item)}`);
  if (item.categories && item.categories.length > 0) lines.push(`  classes to check: ${item.categories.join(", ")}`);
  // THE DEPENDENCY IS PART OF WHAT THIS ITEM IS. An item handed a round while its prerequisite is
  // still open would be worked on a premise nobody checked — and the model cannot see the prerequisite
  // unless the brief says so.
  if (item.requires && item.requires.length > 0) {
    const un = unsatisfiedRequires(snapshot, item);
    lines.push(
      un.length === 0
        ? `  依赖已满足：${item.requires.join(", ")}（全部 cleared）`
        : `  依赖：${item.requires.join(", ")} — 未满足：${un.join(", ")}`,
    );
  }
  if (item.status === "digging") {
    lines.push(`  CONTINUING — depth round ${item.digRounds ?? 0}/${digBudget} on this item`);
  }
  lines.push("--- END ---");
  lines.push("");
  // POINT AT THE CEILING. The recon note is the run's whole scope statement and this round is
  // narrow by design — but an item sometimes needs the wider context (how auth is wired, what
  // was never read). The note is mirrored to a file so the model can re-read it instead of
  // working from a memory of it that has been through twenty rounds of context compaction.
  lines.push(`(wider context lives in \`${SEC_STATE_DIR_NAME}/recon.md\` — this run's ceiling. Read it if this`);
  lines.push("item turns on something the note covered, and check what the note says was never read.)");
  lines.push("");
  // THE ATTEMPT COUNT IS A FACT THE MODEL CAN ACT ON. Without it the brief looked identical
  // on the first and the fifth round on one item, and a model that kept reading and recording
  // nothing never learned that the item was about to fall to the back of the queue.
  //
  // EXHAUSTED has two forms and both get the warning: the attempt cap on an open item, and a
  // dig budget that was SPENT without a conclusion (a mid-dig item past its budget used to
  // escape the warning and keep being handed rounds with digRounds growing past the budget).
  const attemptsGone = (item.attempts ?? 0) >= MAX_ITEM_ATTEMPTS;
  const digGone = item.status === "digging" && (item.digRounds ?? 0) >= digBudget;
  if (attemptsGone || digGone) {
    const rounds = attemptsGone ? `${item.attempts} ROUNDS` : `${item.digRounds} DIG ROUNDS + THIS ONE`;
    lines.push(`**THIS ITEM HAS HAD ${rounds} AND NO CONCLUSION RECORDED.** It has been dropped to the`);
    lines.push("back of the queue — other items are being analysed first now. This round MUST end in one of:");
    lines.push("  - `sec_finding` — you found something; record it with its artifact;");
    lines.push("  - `sec_clear` — you traced it and found the guard; NAME the guard and where it is;");
    if (!digGone) lines.push("  - `sec_dig` — you are close and need one more round on it;");
    lines.push("  - `sec_update <id> priority=1` — it deserves to come back to the front.");
    lines.push("Recording nothing again keeps it at the back and burns a round in the plateau window.");
    lines.push("");
  } else if ((item.attempts ?? 0) > 0) {
    lines.push(`  (round ${(item.attempts ?? 0) + 1} on this item — a conclusion is expected this time.)`);
    lines.push("");
  }
  lines.push(
    "**Analyse THIS item all the way down.** Do not switch to another — every item on the list gets a round",
  );
  lines.push("of its own, and one abandoned half way never gets looked at like this again.");
  lines.push("");
  lines.push("--- HOW TO ANALYSE ---");
  lines.push("Trace the **complete data flow**, one step at a time:");
  lines.push("  1. **ENTRY** — how does control reach this item? Which route, function or event hands it over?");
  lines.push("  2. **CONTROLLED INPUT** — which parts are attacker-controlled? What constrains format, length, encoding?");
  lines.push("  3. **THE CHECK** — is there validation, escaping, an auth check, a cast? **Read the check itself**,");
  lines.push("     not its name. A function called `sanitize` that concatenates is not a sanitizer.");
  lines.push("  4. **SINK** — which exact call does the dangerous thing, and is its argument built by concatenation");
  lines.push("     or passed through untouched?");
  lines.push("");
  lines.push("**Trace it ALL before concluding.** Stopping half way is guessing, and a guess written into the");
  lines.push("report is one a reader cannot tell apart from a checked conclusion.");
  lines.push("");
  // AN ITEM NOBODY CAN BE POINTED AT. It used to be analysed in silence — the brief said nothing about the
  // missing location and the round simply spent its first half looking for the thing. Said out loud it is
  // still workable, and it is the honest cost of having recorded a hunch.
  if (!surfaceCoordinate(item)) {
    lines.push("--- THIS ITEM HAS NO LOCATION ---");
    lines.push("**这一条入库时没有 \`file:line\`，所以这一轮的第一件事是把它定位出来。**");
    lines.push("定位本身就是产出：找到后立刻 \`sec_update <id> file=... line=...\` 补上，剩下的时间再分析。");
    lines.push("不要在没有读到代码的情况下下结论 —— 一份找不到位置的结论，读者无法核对。");
    lines.push("");
  }
  // THE READ SIDE, SAID ONCE PER ROUND. The brief carries 30 findings and 40 clearances and stops
  // there; the model has to know the rest is reachable, or a truncated record is a lost record and the
  // round re-reads a file somebody already covered.
  const itemCategories = item.categories ?? [];
  if (itemCategories.length === 0) {
    // NO CLASS, SO NO TARGETED AXES — which used to mean NOTHING AT ALL was printed here, so a
    // category-less item was analysed with no axes whatsoever and the model could not tell that apart from
    // "this item has no depth to it". The generic ones are printed instead: they are weaker, and the round
    // is told that adding a class is what buys the decisive question.
    const generic = ladderFor("other" as never);
    lines.push("--- NO CLASS WAS DECLARED, SO THESE ARE THE GENERIC AXES ---");
    lines.push("");
    lines.push("补一个类别（\`sec_update <id> categories=[...]\`），下一轮就会带来**那一个类别的决定性一问** ——");
    lines.push("下面这些对什么都成立，所以对什么都没决定性。");
    lines.push("");
    lines.push("**The one that matters most — if you check only one, check this:**");
    lines.push(`  ${generic.keyAxis}`);
    lines.push("");
    lines.push("All of them:");
    for (const axis of generic.axes) lines.push(`  - ${axis}`);
    lines.push("");
  }
  for (const category of itemCategories) {
    lines.push(renderSecLadder(category, opts.firstLook ?? true));
    lines.push("");
  }
  if (!(opts.firstLook ?? true) && itemCategories.length > 0) {
    lines.push("_(深度轴的完整版在你第一次拿到这个条目的那一轮；这里只留每类的决定性一条。)_");
    lines.push("");
  }
  // ---- WHAT IS STILL NOT EXAMINED ------------------------------------------------
  //
  // The report has always had this (尚未分析 / 未读), and the BRIEF never did. That is backwards:
  // breadth is not lost because there is nowhere left to go, it is lost because the model cannot see
  // how much it has NOT looked at. An item it never opens is an item whose finding never exists.
  //
  // Deliberately short — a count, and the next few titles. A full list would push out the item this
  // round is about, which is the mistake the 30-finding cap already fixed.
  const debt = surfaceProgress(snapshot);
  const neverExamined = snapshot.surfaces.filter((s) => s.status === "open" && (s.attempts ?? 0) === 0);
  const attemptedOpen = snapshot.surfaces.filter((s) => s.status === "open" && (s.attempts ?? 0) > 0);
  // Blocked items are their own line: they are queued but NOT workable, and telling the model
  // "never examined" about them would invite it to work a premise nobody checked.
  const blockedOpen = snapshot.surfaces.filter((s) => (s.status === "open" || s.status === "digging") && isBlocked(snapshot, s));
  if (debt.total > 0) {
    lines.push("--- WHAT IS STILL NOT EXAMINED ---");
    lines.push(
      `  ${debt.total} item(s): ${neverExamined.length} never examined · ${attemptedOpen.length} attempted with no conclusion · ` +
        `${blockedOpen.length} blocked by a prerequisite · ${debt.digging} mid-dig · ${debt.cleared} cleared`,
    );
    const upcoming = [...neverExamined].sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0)).slice(0, 3);
    if (upcoming.length > 0) {
      lines.push("  next unexamined:");
      for (const u of upcoming) {
        const where = u.location ? ` — ${u.location.file}:${u.location.line}` : "";
        lines.push(`    ${u.id} [${u.kind}] ${clip(u.title, 80)}${where}`);
      }
      if (neverExamined.length > upcoming.length) {
        lines.push(`    … +${neverExamined.length - upcoming.length} more (sec_recall <关键词> searches all of them)`);
      }
    }
    if (blockedOpen.length > 0) {
      const lines2 = blockedOpen.slice(0, 3).map((b) => `${b.id} ← ${unsatisfiedRequires(snapshot, b).join("/")}`);
      lines.push(`  blocked (waiting on an unanswered prerequisite): ${lines2.join(", ")}`);
    }
    if (attemptedOpen.length > 0) {
      lines.push(`  attempted, no conclusion: ${attemptedOpen.slice(0, 4).map((s) => `${s.id}(${s.attempts})`).join(" ")}`);
    }
    lines.push("");
    lines.push("Your round covers ONE of these. Closing the one you have is worth more than touching several.");
    lines.push("");
  }

  lines.push("--- ALREADY CLEARED ---");
  const cleared = snapshot.surfaces.filter((s) => s.status === "cleared");
  if (cleared.length === 0) {
    lines.push("(nothing yet)");
  } else {
    lines.push("These items have been examined and found guarded — do not re-examine them:");
    // WAS `slice(-12)`. Past twelve clearances the oldest reasons fell out of the brief, so
    // the model could not tell WHY an area had been ruled out — and a model that cannot see
    // its own exclusions will re-litigate them, or contradict them. The count is stated
    // rather than silently implied by the list length.
    const CLEARED_SHOWN = 12;
    for (const s of cleared.slice(-CLEARED_SHOWN)) {
      lines.push(`  ${s.id}  ${clip(s.title, 80)} — ${clip(s.clearedReason ?? "", 90)}`);
    }
    if (cleared.length > CLEARED_SHOWN) {
      lines.push(`  … +${cleared.length - CLEARED_SHOWN} earlier clearance(s), not shown. ` +
        `sec_show <S-id> opens one; sec_recall <query> searches all of them.`);
    }
  }
  lines.push("");
  const diggingText = renderDigging(snapshot, digBudget);
  if (diggingText) {
    lines.push(diggingText);
    lines.push("");
  }
  lines.push(renderFoundSoFar(snapshot));
  lines.push("");
  // The promoted count, so over-promoting is a FACT the model can act on rather than a
  // silent reorder it cannot see. No cap: the honest defence is visibility.
  if (snapshot.surfaces.filter((s) => (s.priority ?? 0) > 0 && s.status === "open").length > 0) {
    const ahead = snapshot.surfaces.filter((s) => (s.priority ?? 0) > 0 && s.status === "open");
    lines.push(`QUEUED AHEAD OF THE PLAN (${ahead.length}):`);
    for (const s of ahead.slice(0, 8)) lines.push(`  ${s.id} [p${s.priority}] ${clip(s.title, 70)}`);
    lines.push("These are analysed before the plan order. If that list is growing faster than you clear it,");
    lines.push("you are not re-prioritising — you are thrashing.");
    lines.push("");
  }
  // THE COMBINATION QUESTION, and it is asked on EVERY analyze round.
  //
  // Without it nothing in this mode ever suggests that two findings might be one bug,
  // and `renderFoundSoFar` hands over a flat list with no hint that F-0001 and F-0007
  // could be a chain. That is how the highest-severity findings work: an arbitrary file
  // write alone is medium, and the same file write plus "the config it lands in is
  // exec'd" is root code execution. A report that lists those as two separate medium
  // findings and never says the word has missed the finding.
  //
  // Combination is ORTHOGONAL to the assertion gate — the gate is what this mode drops,
  // and chaining was never about assertions.
  if (snapshot.findings.length > 0) {
    lines.push("--- DOES THIS COMBINE? ---");
    lines.push("**Does what you are looking at now, together with something ALREADY RECORDED, reach");
    lines.push("somewhere neither reaches alone?** If so, record the chain as its own finding:");
    lines.push("  `sec_finding title=\"...\" category=\"...\" chainOf=[\"F-0001\", \"F-0007\"]`");
    lines.push("A chain needs NO artifact of its own — its artifact IS its parts, each of which already carries");
    lines.push("one. Say what the two reach together, and what an attacker gains from it.");
    lines.push("");
  }
  lines.push("--- HOW THIS ROUND CAN END ---");
  lines.push("**Found something** → `sec_finding`, with `surfaceId` pointing back at this item, and an artifact");
  lines.push("(`file`+`line` or an `evidence` excerpt).");
  lines.push("**Found something REAL but GATED** → `sec_finding` it anyway, and pass `blockers` — what");
  lines.push("must hold for it to be exploitable as recorded (\"需要一个有效的管理员会话\", \"需要 attacker");
  lines.push("控制 X-Forwarded-Host\"). A gated HIGH finding is the most valuable thing you can record:");
  lines.push("the loop then spends its next rounds attacking that gate INSTEAD of the next item on the list,");
  lines.push("because closing it converts the finding into the objective. Do not file it as a near miss and");
  lines.push("move on — that is what this field exists to prevent.");
  lines.push("**Found something HIGH but POST-AUTH?** Then you have recorded a GATE, whether or not you pass");
  lines.push("`blockers` — the loop treats `preAuth=false` at HIGH-or-worse as a gate in its own right and will");
  lines.push("spend its next rounds trying to open it. So record what you already know about why it needs a");
  lines.push("session: which check enforces it, at which line, and whether that check reads the same input the");
  lines.push("handler acts on. That note is what the depth round starts from.");
  // THE GENERAL DEPTH REFLEX, and the reason it is an explicit flag: the plugin cannot tell "a proven
  // primitive nobody exercised" from ordinary prose, so it asks the model — at the moment it knows.
  lines.push("**Anything else that opened something up?** Set `deepen=true` on the finding and the loop will");
  lines.push("spend its next rounds deepening THAT instead of moving to the next item on the list. Use it when");
  lines.push("the round produced something worth turning over: a primitive you proved but never exercised, a");
  lines.push("root cause that probably holds in five more handlers, a piece that only becomes dangerous when");
  lines.push("combined with another finding. Do NOT set it on every finding — a depth round is the expensive");
  lines.push("kind, and the loop is asking you to spend them where you believe there is more.");
  lines.push("**The call chain goes in `path`**, one step per hop with a `file:line` on each — not buried in");
  lines.push("`reasoning`; a reader scans a numbered list and cannot scan prose for a path. Keep `reasoning` for");
  lines.push("why it matters, what it costs, and what you could not settle.");
  lines.push("**Guarded** → `sec_clear`, saying WHICH guard you found and where. \"Nothing found\" is not a");
  lines.push("reason — it is the absence of one, and a clearance nobody can check protects nothing.");
  lines.push("**Not finished** → `sec_dig`, and this item comes back to you NEXT round. Budgeted at " +
  digBudget + " round(s); a trace that never ends is the same as never deciding.");
  lines.push("**A new place revealed by the analysis** → `sec_surface` it now, and `priority=1` if it beats what");
  lines.push("is left; **an item you already listed now more promising** → `sec_update <id> priority=1`. The plan");
  lines.push("is not frozen: it was written before you had read anything.");
  if (snapshot.surfaces.length >= SEC_SURFACE_SOFT_CAP) {
    lines.push(`The list is at ${snapshot.surfaces.length} items (soft ceiling ${SEC_SURFACE_SOFT_CAP}) — there is more listed than can be finished.`);
    lines.push("Add only what matters more than what is already waiting.");
  }
  lines.push("**Clearing an item is a RESULT** — it is what stops the next round re-reading the same file.");
  return lines.join("\n");
}

// -----------------------------------------------------------------
// The report
// -----------------------------------------------------------------

function clip(text: string, max: number): string {
  const t = (text ?? "").replace(/\s+/g, " ").trim();
  return t.length <= max ? t : `${t.slice(0, max - 1)}…`;
}

function compareFinding(a: SecFinding, b: SecFinding): number {
  const ra = a.severity ? severityRank(a.severity) : 99;
  const rb = b.severity ? severityRank(b.severity) : 99;
  if (ra !== rb) return ra - rb;
  return a.id.localeCompare(b.id);
}

export interface SecReportOptions {
  /** ISO timestamp to stamp the report with. */
  at?: string;
  coverageReport?: CoverageReport;
  /** The reader's language. Defaults to Chinese — see settings.reportLanguage. */
  language?: ReportLanguage;
  /** The language tag the content fences open with. See settings.fenceLanguage. */
  fenceLanguage?: string;
  /**
   * Whether `sec_verify` is enabled, so the report can name the SAME depth reasons the loop used.
   *
   * Passed in rather than re-derived, because a report that recomputed them could disagree with the
   * rounds it is describing — the depth reflex is judged with this flag, and the report must print
   * the judgement that actually happened. Omitted means `false`, which under-reports `unproven`
   * rather than inventing it.
   */
  probesAllowed?: boolean;
  /** The depth budget per finding, so `已花 N/M 轮` can print the M. See settings.pursuitRounds. */
  pursuitBudget?: number;
  /**
   * Which run to write into, relative to `.pi-loopsec` (`.` for the legacy root run).
   *
   * WITHOUT THIS THE REPORT FOLLOWS THE CLAIM, NOT THE SNAPSHOT. `writeSecReport` is handed a snapshot
   * of some run — often one that is no longer claimed — and `secReportPath` resolves through
   * `secStateDir`, so the report for a run that just STOPPED was written into whichever run the
   * operator's commands happened to point at. In a several-run project that is a silent overwrite of a
   * different audit's deliverable.
   */
  runDir?: string;
  /** The project root, so the coverage table can say which entries it shares with another run's map. */
  projectRoot?: string;
  /**
   * The run being WRITTEN, when it is not the active one. The provenance row filters "other runs" by name,
   * so defaulting to the active run made the filter wrong for exactly the caller that passes .
   */
  runName?: string;
}

/** Findings grouped by severity, worst first, with the unrated last. */
export function secFindingsBySeverity(snapshot: TreeSnapshot): { rated: SecFinding[]; unrated: SecFinding[] } {
  const sorted = [...snapshot.findings].sort(compareFinding);
  return { rated: sorted.filter((f) => f.severity), unrated: sorted.filter((f) => !f.severity) };
}

export function renderSecReport(
  snapshot: TreeSnapshot,
  loop: AuditLoopState | null,
  opts: SecReportOptions = {},
): string {
  const at = opts.at ?? nowIso();
  const coverage = opts.coverageReport ?? null;
  const lang: ReportLanguage = opts.language ?? "zh";
  const fenceLanguage = opts.fenceLanguage ?? "c";
  const projectRoot = opts.projectRoot;
  const surfaceState = projectRoot ? surfaceSnapshotForEvidence(projectRoot, snapshot)
    : { snapshot, invalid: [] as Array<{ id: string; reason: string }> };
  snapshot = surfaceState.snapshot;
  const invalidSurfaceLinks = surfaceState.invalid;
  const t = secStrings(lang);
  // One object rather than two more positional parameters — `renderSecFinding` already takes five, and
  // the next thing the report needs to name will be a third.
  const depthCtx: DepthCtx = {
    probesAllowed: opts.probesAllowed ?? false,
    pursuitBudget: opts.pursuitBudget ?? 0,
    implicitAuth: authGateRelevant(snapshot),
  };
  const lines: string[] = [];
  const findings = snapshot.findings;
  const runtimeProofs = projectRoot ? goalProofsForSnapshot(projectRoot, snapshot) : [];
  const jvmProofs = projectRoot ? readJvmVerifications(projectRoot, opts.runDir) : [];
  const compiledProofs = projectRoot ? readCompiledHops(projectRoot, opts.runDir) : [];
  const runtimeEffectFindingIds = new Set(projectRoot ? (snapshot.loop?.goals ?? []).flatMap((goal) =>
    findings.filter((finding) => evaluateGoalEvidence(goal, finding, goal.requireReproduced === true,
      snapshot, projectRoot).effectWitnessed).map((finding) => finding.id)) : []);
  const { rated, unrated } = secFindingsBySeverity(snapshot);
  const preAuth = findings.filter((f) => f.preAuth === true).length;

  lines.push(t.title);
  lines.push("");
  lines.push(t.generatedFrom);
  lines.push("");
  if (invalidSurfaceLinks.length) {
    lines.push(lang === "zh"
      ? `**证据校验提醒**：${invalidSurfaceLinks.map((item) => item.id).join("、")} 的旧 examined 关联不满足当前原件位置/指纹规则，本报告按 open 计算；运行历史需重新锚定与核查。`
      : `**Evidence check**: ${invalidSurfaceLinks.map((item) => item.id).join(", ")} have invalid examined links; this report counts them as open pending reanchoring.`);
    lines.push("");
  }
  // WHICH MODEL: recorded because a report that does not say what wrote it cannot be judged, and because a
  // run that turned bad halfway through is usually a model switch (AuditLoopState.model is updated on it).
  const modelId = loop?.model ?? snapshot.loop?.model;
  if (modelId) {
    lines.push(t.modelLine(modelId, loop?.thinkingLevel ?? snapshot.loop?.thinkingLevel ?? ""));
    lines.push("");
  }
  // A DEEP REPORT AND A SWEEP REPORT ARE OTHERWISE ALMOST IDENTICAL — same sections, same finding
  // format — and the difference is the first thing a reader needs: this run worked ONE finding for
  // many rounds, so "20 rounds, 1 finding" is not a thin result, it is the shape of the run.
  const deep = loop?.deep ?? snapshot.loop?.deep;
  if (deep) {
    lines.push(t.deepBanner(deep.findingId, deep.title, deep.parentDir));
    // The steer is printed because a reader of a deep report has to know whether the run chose its
    // direction or was pointed at one — otherwise a thin result along the operator's axis reads as the
    // run's own judgement.
    if (deep.directive) {
      lines.push(">");
      lines.push(t.deepDirective(deep.directive));
    }
    lines.push("");
  }
  lines.push(`- **${t.objective}**: \`${snapshot.objective || loop?.objective || "(none)"}\``);
  lines.push(`- **${t.generatedAt}**: ${at}`);
  if (loop) {
    const mode = Array.isArray(loop.goals) ? "goalsec" : "sec";
    lines.push(`- **${t.run}**: ${mode} · ${loop.status} · round ${loop.round}${loop.maxRounds > 0 ? `/${loop.maxRounds}` : ""}`);
    const timing = loopTiming(loop, Date.parse(at) || Date.now());
    if (timing) lines.push(`- **${t.duration}**: ${formatDuration(timing.activeMs)}`);
    lines.push(`- **${t.stoppedBecause}**: ${loop.stopReason ?? loop.pausedReason ?? t.stillRunning}`);
  }
  lines.push("");

  if (snapshot.auditTasks.length > 0) {
    const accepted = snapshot.proposalReviews.filter((item) => item.decision === "accepted").length;
    const completed = snapshot.auditTasks.filter((item) => item.state === "completed").length;
    lines.push(lang === "zh" ? "## 子任务与提议" : "## Subagent tasks and proposals");
    lines.push("");
    lines.push(`- ${completed}/${snapshot.auditTasks.length} tasks completed; ${accepted} proposal(s) accepted; ${findings.length} formal finding(s). Goal status is evaluated separately.`);
    const knownChildCost = snapshot.auditTasks.reduce((sum, task) => sum + (task.childCostUsd ?? 0), 0);
    const costMissing = snapshot.auditTasks.filter((task) => task.childCostUsd === undefined).length;
    lines.push(`- Child model cost: $${knownChildCost.toFixed(4)}${costMissing ? ` (${costMissing} task(s) unavailable; lower bound)` : ""}. maxCostCents currently covers the parent run only.`);
    for (const task of snapshot.auditTasks) {
      const first = projectRoot && opts.runDir ? readTaskProposals(projectRoot, opts.runDir, task.taskId).proposals[0] : undefined;
      const firstMs = first ? Math.max(0, Date.parse(first.createdAt) - Date.parse(task.createdAt)) : undefined;
      lines.push(`- ${task.taskId} · ${task.role} · ${task.state}${task.childReportedState ? ` · child ${task.childReportedState}` : ""}${task.subagentRunId ? ` · run ${task.subagentRunId}` : ""}${task.expectedModel ? ` · expected ${task.expectedModel}` : ""}${task.actualModel ? ` · actual ${task.actualModel}` : ""}${task.actualThinkingLevel ? ` · thinking ${task.actualThinkingLevel}` : ""}${task.modelAttribution ? ` · attribution ${task.modelAttribution}` : ""}${task.childTurnCount !== undefined ? ` · ${task.childTurnCount} turns` : ""}${task.childToolCount !== undefined ? ` · ${task.childToolCount} tools` : ""}${task.childTokens !== undefined ? ` · ${task.childTokens} tokens` : ""}${firstMs !== undefined ? ` · first proposal ${Math.round(firstMs / 1_000)}s` : " · no proposal"}${task.note ? ` · ${clip(task.note, 160)}` : ""}`);
    }
    if (projectRoot && opts.runDir) {
      const board = boardSummary(projectRoot, opts.runDir);
      if (board.ok) {
        const proposals = board.value.proposals as Array<{ proposalId: string; taskId: string; verdict: string; phase?: string;
          claim?: string; claimScope?: string; experimentOutcome?: string; experimentClaim?: string;
          review?: { decision?: string; partialTask?: boolean; taskStateAtReview?: string } }>;
        for (const proposal of proposals) lines.push(`  - ${proposal.proposalId} (${proposal.taskId}) ${proposal.phase ?? "legacy-final"} child claim [${proposal.claimScope ?? "legacy-unspecified"}]: ${clip(proposal.claim ?? "scope unspecified", 160)} → ${proposal.verdict} · ${proposal.review?.decision ?? "unaccepted"}${proposal.review?.partialTask ? ` (partial task ${proposal.review.taskStateAtReview}; independently reviewed evidence only)` : ""}${proposal.experimentOutcome ? ` · child experiment ${proposal.experimentOutcome}: ${clip(proposal.experimentClaim ?? "scope unspecified", 100)} (not a main-session reproduction verdict)` : ""}`);
      }
    }
    lines.push("");
  }

  // ---- WHAT THE RUN ACTUALLY DID ----------------------------------------------------------------
  //
  // BEFORE the goal section, because a run that stopped one goal short still produced something, and the
  // report used to leave the reader to assemble that from five later sections. Measured on a real goal run:
  // 25 rounds, 3 findings, one pursuit refuted four ways — and the only thing at the top was "0/1 目标达成".
  // "这 25 轮换来了什么" is the first question a reader has, and it deserves its own section rather than an
  // unwritten implication.
  {
    const runRounds = secRunRounds(snapshot);
    const kindCounts = new Map<string, number>();
    for (const r of runRounds) kindCounts.set(r.kind, (kindCounts.get(r.kind) ?? 0) + 1);
    const kinds = [...kindCounts.entries()]
      .sort((a, b) => b[1] - a[1])
      .map(([k, n]) => `${k} ${n}`)
      .join(" / ");
    const timing = loop ? loopTiming(loop, Date.parse(at) || Date.now()) : null;
    const progress = surfaceProgress(snapshot);
    const sevCounts = ["critical", "high", "medium", "low"]
      .map((sv) => `${sv} ${findings.filter((f) => f.severity === sv).length}`)
      .filter((x) => !x.endsWith(" 0"))
      .join(" / ");
    const unverified = findings.filter(
      (f) => !!f.severity && severityRank(f.severity) <= severityRank(PURSUIT_MIN_SEVERITY) &&
        !f.verification && !runtimeEffectFindingIds.has(f.id),
    ).length;
    // A CLOSED PURSUIT IS A CONCLUSION THE OPERATOR SHOULD NOT HAVE TO REDISCOVER. The reason is the run's own
    // account of why that door does not open, and it is the most reusable thing a failed run produces.
    const excluded = findings.filter((f) => f.pursuitClosed);
    const neverAnalysed = snapshot.surfaces.filter((s) => s.status === "open" && (s.attempts ?? 0) === 0);

    lines.push(t.runSummaryTitle);
    lines.push("");
    const totalRounds = loop?.round ?? runRounds.length;
    const kindSummary = totalRounds > runRounds.length
      ? `最近 ${runRounds.length} 轮分布：${kinds}` : kinds;
    lines.push(t.runSummaryRounds(totalRounds, kindSummary, timing ? formatDuration(timing.activeMs) : ""));
    if (projectRoot) {
      const dir = opts.runDir === undefined ? secStateDir(projectRoot) : resolveRunDir(projectRoot, opts.runDir);
      const perf = dir ? readRunPerformance(dir) : undefined;
      if (perf?.sampledRounds) lines.push(lang === "zh"
        ? `**运行耗时样本** ${perf.sampledRounds} 轮 · p95 ${Math.round(perf.p95RoundMs)} ms · 工具活动计数 ${perf.toolCalls}；详细阶段耗时用 sec_metrics 查看。`
        : `**Timing samples** ${perf.sampledRounds} rounds · p95 ${Math.round(perf.p95RoundMs)} ms · tool activity count ${perf.toolCalls}; use sec_metrics for stage timings.`);
    }
    lines.push(t.runSummaryProduced(findings.length, sevCounts, progress.cleared, snapshot.observations.length));
    if (unverified > 0) lines.push(t.runSummaryUnverified(unverified));
    if (excluded.length > 0) {
      lines.push("");
      lines.push(t.runSummaryExcludedTitle);
      for (const f of excluded.slice(0, 8)) {
        lines.push(t.runSummaryExcludedLine(f.id, f.severity ?? t.rowUnrated.replace(/\*/g, ""), clip(f.pursuitClosed ?? "", 200)));
      }
      if (excluded.length > 8) lines.push(t.runSummaryExcludedMore(excluded.length - 8));
    }
    lines.push("");
    // Nothing to say when the run never had a list: the 攻击面 section already says "这次运行没有枚举攻击面", and
    // "every item was visited" over an empty list would be a claim about work that did not exist.
    if (snapshot.surfaces.length > 0) {
    // A DEEP RUN ENUMERATES SUB-QUESTIONS. Calling them "攻击面没分析" tells the reader the run covered a
    // sweep it never attempted.
    const deepRun = Boolean(snapshot.loop?.deep);
    lines.push(
      neverAnalysed.length === 0
        ? deepRun
          ? t.runSummaryNothingLeftDeep
          : t.runSummaryNothingLeft
        : (deepRun ? t.runSummaryLeftDeep : t.runSummaryLeft)(
            neverAnalysed.length,
            neverAnalysed
              .slice(0, 6)
              .map((s) => s.id)
              .join(", ") + (neverAnalysed.length > 6 ? ", …" : ""),
          ),
    );
    lines.push("");
    }
  }

  // ---- THE RESEARCH RECORD --------------------------------------------------------------
  //
  // A goal run's deliverable is not "what was checked" but "what is now known, what is still open, and what
  // was ruled out". Printed before the findings because it frames them: a `suspected` lead sitting under
  // "已证实 0" is a different report from the same list without the distinction.
  if (snapshot.loop?.research) {
    const r = snapshot.loop.research;
    const counts = evidenceCounts(snapshot);
    lines.push("## 研究进展");
    lines.push("");
    if (r.direction) lines.push(`- **当前方向**（第 ${r.round} 轮）：${r.direction}`);
    if (r.why) lines.push(`- **为什么**：${r.why}`);
    if (r.next) lines.push(`- **下一步**：${r.next}`);
    if (r.handoff) lines.push(`- **最近交接（模型判断，非漏洞结论）**：第 ${r.handoff.round} 轮 ${r.handoff.status}；${r.handoff.summary}` +
      (r.handoff.evidenceIds.length ? `；证据 ${r.handoff.evidenceIds.join(", ")}` : ""));
    if (counts.total > 0) {
      const parts: string[] = [];
      if (counts.confirmed > 0) parts.push(`有物证且无记录前提 ${counts.confirmed}`);
      if (counts.suspected > 0) parts.push(`待验证 ${counts.suspected}`);
      if (counts.blocked > 0) parts.push(`被阻塞 ${counts.blocked}`);
      if (counts.rejected > 0) parts.push(`已排除 ${counts.rejected}`);
      lines.push(`- **证据状态**：${parts.join(" · ")} —— 「待验证」不会被算成漏洞，也不会被丢掉。`);
    }
    if (r.model.length > 0) {
      lines.push("");
      lines.push("**项目认知**（这一轮建立起来的，不是扫描日志）：");
      for (const line of r.model.slice(0, 24)) lines.push(`- ${line}`);
    }
    if (r.open.length > 0) {
      lines.push("");
      lines.push(`**尚未解决**（${r.open.length}）：`);
      for (const q of r.open.slice(0, 12)) lines.push(`- ${q}`);
    }
    if (r.ruledOut.length > 0) {
      lines.push("");
      lines.push("**已排除的方向**（连同理由，不必重走）：");
      for (const item of r.ruledOut.slice(-12)) {
        lines.push(`- ${item.text}${item.reason ? ` —— ${item.reason}` : ""}`);
      }
    }
    lines.push("");
  }

  // ---- GOALS, WHEN THERE ARE ANY ------------------------------------------------
  //
  // FIRST, before the contract and before the findings, because a goal run was started for a RESULT — the
  // findings are evidence toward it, not the deliverable itself. The one question the operator asked is
  // answered at the top: did it get what it went for.
  if (Array.isArray(snapshot.loop?.goals)) {
    const states = goalStates(snapshot, snapshot.loop!.goals, projectRoot);
    lines.push(t.goalsTitle(goalTally(states, lang)));
    lines.push("");
    if (states.length > 0) {
      lines.push(t.goalsNote);
      lines.push("");
      for (const st of states) {
        const g = st.goal;
        const dynamicMet = findings.some((finding) => runtimeEffectFindingIds.has(finding.id) &&
          runtimeProofs.some((proof) => proof.goalId === g.id && proof.findingId === finding.id));
        if (g.publicReach) lines.push(lang === "zh"
          ? `  公网前提：${goalExposureMode(g, snapshot) === "verified" ? "要求真实部署与版本证据" :
            dynamicMet ? "动态见证仅证明本次目标端点可达，不代表公网暴露" : "静态假设；结论仅针对源码中的路由与认证路径，不代表线上可利用"}`
          : `  Public exposure: ${goalExposureMode(g, snapshot) === "verified" ? "live deployment and version evidence required" :
            dynamicMet ? "the witness proves this endpoint was reachable, not public exposure" : "source-audit premise; route and authentication path only, not a claim about a live deployment"}`);
        if (!st.met) {
          const legacy = runtimeProofs.filter((proof) => proof.goalId === g.id && proof.version === 1).at(-1);
          if (legacy) lines.push(lang === "zh"
            ? `  历史动态记录 ${legacy.id} 使用 GP v1 验收标准；记录保留，当前目标需重新核验逐跳路径。`
            : `  Historical witness ${legacy.id} uses GP v1 criteria; the record is retained and the current goal needs path re-verification.`);
        }
        const witnessed = projectRoot ? runtimeProofs.filter((proof) => proof.goalId === g.id &&
          witnessedGoalProofCurrent(projectRoot, proof)).reverse().flatMap((proof) => {
            const finding = findings.find((item) => item.id === proof.findingId);
            if (!finding) return [];
            const assessment = evaluateGoalEvidence(g, finding, g.requireReproduced === true, snapshot, projectRoot);
            return assessment.effectWitnessed ? [{ proof, assessment }] : [];
          })[0] : undefined;
        if (witnessed) {
          lines.push(lang === "zh"
            ? `  目标侧效果已见证：${witnessed.proof.id}；逐跳机制${witnessed.assessment.mechanismVerified ? "已通过当前证据核验" : "尚未完整核验"}。效果见证不能替代攻击路径证明。`
            : `  Target-side effect witnessed: ${witnessed.proof.id}; hop-by-hop mechanism ${witnessed.assessment.mechanismVerified ? "verified against current evidence" : "not fully verified"}. The effect witness does not prove the claimed path.`);
          for (const gap of (witnessed.assessment.mechanismGaps ?? []).slice(0, 5)) lines.push(`    - ${gap}`);
        }
        if (st.met) {
          lines.push(t.goalMetLine(g.id, g.text, st.matched.join(", ")));
          const witness = runtimeProofs.filter((proof) => proof.version >= 2 && proof.goalId === g.id &&
            st.matched.includes(proof.findingId) && projectRoot && witnessedGoalProofCurrent(projectRoot, proof)).at(-1);
          if (witness) {
            lines.push(lang === "zh"
              ? `  动态见证 ${witness.id}：${witness.challengeKind}；${witness.target.host}:${witness.target.port}；原件 ${witness.artifacts.length} 个；认证证据 ${witness.authEvidenceIds.join(", ")}；路径 ${witness.hops.length} 跳。用 sec_show ${witness.id} 查看完整记录。`
              : `  Dynamic witness ${witness.id}: ${witness.challengeKind}; ${witness.target.host}:${witness.target.port}; ${witness.artifacts.length} original artifact(s); authentication evidence ${witness.authEvidenceIds.join(", ")}; ${witness.hops.length} hops. Use sec_show ${witness.id} for the full record.`);
            if (witness.runtimeIdentity?.verifiedAtWitness) lines.push(lang === "zh"
              ? `  运行时 ELF 身份：${witness.runtimeIdentity.id}，PID ${witness.runtimeIdentity.pid}；监听 socket 与映射原件在见证前后匹配。`
              : `  Runtime ELF identity: ${witness.runtimeIdentity.id}, PID ${witness.runtimeIdentity.pid}; listener socket and mapped originals matched around the witness.`);
            else if (witness.hops.some((hop) => hop.from.kind !== "runtime" && hop.to.kind !== "runtime" &&
                hop.from.file !== hop.to.file)) lines.push(lang === "zh"
              ? "  跨产物的运行时加载身份未独立核验；静态 L-id 与目标侧效果不等于已证明具体模块被加载。"
              : "  Cross-artifact runtime loading identity remains unverified; a static L-id plus target-side effect does not prove which module was loaded.");
          }
        } else if (g.state === "abandoned") {
          lines.push(t.goalAbandonedLine(g.id, g.text, g.abandonedReason ?? t.goalNoReason));
        } else if (g.state === "inconclusive") {
          lines.push(lang === "zh"
            ? `目标 ${g.id} 未证实：${g.text}。原因：${g.inconclusiveReason ?? "未记录"}`
            : `Goal ${g.id} inconclusive: ${g.text}. Reason: ${g.inconclusiveReason ?? "not recorded"}`);
        } else if (g.state === "blocked") {
          lines.push(t.goalBlockedLine(g.id, g.text, g.blockedReason ?? t.goalNoReason));
          if (g.publicReach && goalExposureMode(g, snapshot) === "assumed" &&
              goalHasActionableSourceWork(snapshot, projectRoot)) lines.push(lang === "zh"
                ? "  这份旧记录仍有可推进的源码审计工作；恢复运行后应继续核查，不需要先提供真实公网实例。"
                : "  This older record still has actionable source work; resume the audit without requiring a live public host first.");
        } else {
          lines.push(
            t.goalOpenLine(
              g.id,
              g.text,
              `impact=${g.impact}` +
                (g.preAuth !== undefined ? `, preAuth=${g.preAuth}` : "") +
                (goalRequiredVia(g, snapshot).length ? `, via=${goalRequiredVia(g, snapshot).join(",")}` : "") +
                (goalNeedsMechanism(g, snapshot) ?
                  (lang === "zh" ? ", 独立逐跳机制证据" : ", independent hop evidence") : "") +
                (lang === "zh" ? ", 无 assumptions, 无 blockers" : ", no assumptions or blockers") +
                (g.requireReproduced ? (lang === "zh" ? ", 已复现" : ", reproduced") : ""),
            ),
          );
        }
        const via = goalRequiredVia(g, snapshot);
        if (via.length > 0) lines.push(lang === "zh"
          ? `  要求链路经由：${via.join("、")}（同一 chainOf 与逐跳 path）`
          : `  Required chain via: ${via.join(", ")} (same chainOf and located path)`);
        if (!st.met) {
          const nearest = closestToGoal(snapshot, g, projectRoot);
          if (nearest) {
            lines.push(lang === "zh"
              ? `  最近线索 ${nearest.finding.id}：尚未证明目标链成立；${nearest.gaps.length} 项待核实。`
              : `  Nearest lead ${nearest.finding.id}: the goal chain is unproven; ${nearest.gaps.length} gaps remain.`);
            for (const gap of nearest.gaps.slice(0, 8)) lines.push(`    - ${gap}`);
            if (nearest.gaps.length > 8) lines.push(lang === "zh"
              ? `    - 另有 ${nearest.gaps.length - 8} 项，需在记录中逐跳核查。`
              : `    - ${nearest.gaps.length - 8} more gaps require hop-by-hop review.`);
          }
        }
      }
      lines.push("");
      const audit = goalAuditReadiness(snapshot, projectRoot, opts.runDir);
      lines.push(lang === "zh"
        ? `**审计范围状态**：${audit.status === "reviewed" ? "已评估所登记的范围" : audit.status === "pending" ? "仍有未交代项目" : "当前工具无法完整核查"}`
        : `**Audit scope**: ${audit.status === "reviewed" ? "registered scope assessed" : audit.status === "pending" ? "open scope gaps" : "known tool blind spots"}`);
      if (audit.blindSpots.length > 0) lines.push(lang === "zh"
        ? `工具盲区：${audit.blindSpots.join("；")}`
        : `Tool blind spots: ${audit.blindSpots.join("; ")}`);
      if (audit.deferred.length > 0) lines.push(lang === "zh"
        ? `按目标延后、未计入完成判定：${audit.deferred.join("；")}`
        : `Deferred for this objective, not counted as reviewed: ${audit.deferred.join("; ")}`);
      if (projectRoot) {
        const terms = goalScanTerms(snapshot);
        const plan = readSourceScanPlan(projectRoot, opts.runDir);
        if (plan?.signature === sourceScanSignature(terms.impacts, terms.observed)) {
          const pendingShards = plan.shards.filter((item) => item.status === "pending");
          const blockedShards = plan.shards.filter((item) => item.status === "blocked");
          lines.push(lang === "zh"
            ? `源码分片计划快照：${plan.covered}/${plan.eligible} 个文件已覆盖，待扫 ${pendingShards.length} 片、不可扫描 ${blockedShards.length} 片；下一片：${pendingShards[0]?.subPath ?? "无"}。`
            : `Source shard plan snapshot: ${plan.covered}/${plan.eligible} files covered, ${pendingShards.length} pending and ${blockedShards.length} blocked shards; next: ${pendingShards[0]?.subPath ?? "none"}.`);
        }
      }
      for (const gap of audit.pending) lines.push(`- ${scopeGapForLanguage(gap, lang)}`);
      if (projectRoot) {
        const source = goalSourceInventory(snapshot, projectRoot, opts.runDir);
        lines.push(lang === "zh"
          ? `扫描记录：${source.scannedFiles} 个源码文件、${source.scannedLines} 行；非支持格式 ${source.unsupportedFiles} 个文件、排除 ${source.excludedFiles} 个文件和 ${source.excludedDirectories} 个目录、过大源码文件 ${source.skippedOversized.length} 个、不可读目录 ${source.unreadableDirectories.length} 个。`
          : `Scan manifest: ${source.scannedFiles} source files, ${source.scannedLines} lines; ${source.unsupportedFiles} unsupported files, ${source.excludedFiles} excluded files, ${source.excludedDirectories} excluded directories, ${source.skippedOversized.length} oversized source files, ${source.unreadableDirectories.length} unreadable directories.`);
        if (source.languageCoverage.length > 0) lines.push(lang === "zh"
          ? `语言核验覆盖：${source.languageCoverage.map((item) => `${item.language} ${item.files} 文件（${item.checks.length ? "有限逐跳核验" : "仅候选扫描"}）`).join("、")}。`
          : `Language verification: ${source.languageCoverage.map((item) => `${item.language} ${item.files} files (${item.checks.length ? "limited hop checks" : "candidate scan only"})`).join(", ")}.`);
        if (source.exploratory.length > 0) lines.push(lang === "zh"
          ? `探索性跨类别线索 ${source.exploratory.length} 个；未作为必须逐点结案的源码候选点。`
          : `${source.exploratory.length} exploratory cross-category leads were not counted as mandatory source candidates.`);
      }
      lines.push(lang === "zh"
        ? "该状态只覆盖已登记的攻击面与证据；未列入的代码和部署差异仍需单独说明。"
        : "This status covers registered surfaces and evidence; unlisted code and deployment differences remain unknown.", "");
    }
    const constraints = snapshot.loop?.constraints ?? [];
    if (constraints.length > 0) {
      lines.push(t.constraintsTitle);
      lines.push("");
      lines.push(t.constraintsNote);
      lines.push("");
      for (const c of constraints) lines.push(t.constraintLine(c.kind, c.text));
      lines.push("");
    }
  }

  // ---- THE ACCEPTANCE BAR, STATED ------------------------------------------------
  //
  // Before the findings, and with a COUNT, because the whole point of the contract is that a list of
  // findings is not the deliverable — "did this run reach arbitrary command execution from an
  // unauthenticated start" is. A report that prints ten findings and never answers that is the failure
  // mode the bar exists to prevent.
  if (!Array.isArray(snapshot.loop?.goals)) {
    const reached = findings.filter((f) => reachesTheBar(f.impact) && (f.assumptions ?? []).length === 0);
    const withAssumptions = findings.filter((f) => (f.assumptions ?? []).length > 0).length;
    const unassessed = findings.filter((f) => !f.impact).length;
    lines.push(t.contractTitle);
    lines.push("");
    lines.push(t.contractNote);
    lines.push("");
    lines.push(t.contractRows(reached.length, findings.length, withAssumptions, unassessed));
    lines.push("");
  }

  // ---- THE CAVEAT, BEFORE THE FINDINGS ------------------------------------
  //
  // Placed here rather than at the foot, and that is deliberate. Everywhere else in
  // this extension the non-claims go last; here the reader is about to scroll a list
  // of findings GROUPED BY SEVERITY, and severity is exactly the field this mode
  // does not check. A reader who meets the caveat afterwards has already formed the
  // wrong impression.
  lines.push(t.caveatTitle);
  lines.push("");
  lines.push(t.caveatIntro);
  lines.push("");
  lines.push(`| ${t.caveatColMissing} | ${t.caveatColMeans} |`);
  lines.push("|---|---|");
  lines.push(`| ${t.caveatNoTier} | ${t.caveatNoTierWhy} |`);
  lines.push(`| ${t.caveatNoFalsification} | ${t.caveatNoFalsificationWhy} |`);
  lines.push(`| ${t.caveatNoChallenge} | ${t.caveatNoChallengeWhy} |`);
  lines.push(`| ${t.caveatNoSeverity} | ${t.caveatNoSeverityWhy} |`);
  lines.push(`| ${t.caveatNoGate} | ${t.caveatNoGateWhy} |`);
  lines.push("");
  lines.push(t.caveatEnforced);
  lines.push("");
  lines.push(t.caveatRerun);
  lines.push("");

  // ---- summary ------------------------------------------------------------
  lines.push(t.summaryTitle);
  lines.push("");
  lines.push("| | |");
  lines.push("|---|---|");
  lines.push(`| ${t.rowFindings} | ${findings.length} |`);
  for (const sev of SEVERITIES) {
    const n = rated.filter((f) => f.severity === sev).length;
    if (n > 0) lines.push(`| ${severityLabel(sev, lang)} | ${n} |`);
  }
  if (unrated.length > 0) lines.push(`| ${t.rowUnrated} | **${unrated.length}** |`);
  // Chains first among the counts, because they are the findings that say something no
  // single finding can.
  const chains = findings.filter((f) => f.chainOf && f.chainOf.length >= 2);
  if (chains.length > 0) lines.push(`| ${t.rowChains} | **${chains.length}** |`);
  // THE NEAR MISSES, counted separately, because they are what the run is DOING rather than what it
  // HAS. A high finding whose gate is still open is one pursuit away from the objective, and a
  // reader watching a run should be able to see that at a glance instead of inferring it from the
  // per-finding blocks.
  // `gatesOfFinding`, not `f.blockers`: a POST-AUTH finding has an IMPLICIT gate, and counting only
  // explicit blockers made exactly the near miss this report exists to surface invisible in the
  // summary — the finding that is one step from the objective did not appear in the count.
  const gated = findings.filter((f) => gatesOfFinding(f, depthCtx.implicitAuth).length > 0 && !f.pursuitClosed);
  if (gated.length > 0) {
    lines.push(`| ${t.rowGated(gated.length, findings.length)} | **${gated.length}/${findings.length}** |`);
  }
  lines.push(`| ${t.rowPreAuth} | ${preAuth} |`);
  lines.push(`| ${t.rowPostAuth} | ${findings.filter((f) => f.preAuth === false).length} |`);
  lines.push(`| ${t.rowUnassessed} | ${findings.filter((f) => typeof f.preAuth !== "boolean").length} |`);
  lines.push(`| ${t.rowNote} | ${snapshot.secNote ? t.yes : t.no} |`);
  // How much reconnaissance the run actually did, because it bounds every finding below it:
  // "1 section" means the surface list was built from a single pass over a codebase that did
  // not fit in one turn. The note itself is not printed here (it is long) — it is at
  // `.pi-loopsec/recon.md`, and a reader who wants to judge the coverage should read it.
  const sections = reconSections(snapshot);
  if (snapshot.loop?.deep) {
    // A DEEP RUN HAS NO RECON PHASE, and printing "0 rounds" would read as a gap where there is a
    // different design: it was opened FROM a finding, so the context is the seed, not a pass over the
    // project. The count would be misleading in either direction, so the row says what happened.
    lines.push(`| ${t.rowDeepSeed} | ${snapshot.secNote ? t.yes : t.no} |`);
  } else if (sections > 0) {
    lines.push(`| ${t.rowReconRounds} | ${sections}（\`${SEC_STATE_DIR_NAME}/recon.md\`） |`);
  }
  lines.push("");
  // THE VERIFICATION SPLIT, stated in the summary rather than left for the reader to
  // reconstruct from per-finding blocks. "How many of these did somebody actually RUN" is
  // the first question a reader has about a list grouped by severity, and the answer is a
  // count, not a scrolling exercise.
  //
  // `confirmed` is exact (the stored verdict) and "run at all" is a different, weaker fact
  // — a DISCONFIRMED run is still a run, and it belongs in the second bucket's denominator,
  // not hidden inside "static claims".
  const currentVerified = (finding: SecFinding): boolean => runtimeEffectFindingIds.has(finding.id) ||
    finding.verification?.confirmed === true && (!projectRoot ||
      reproducedWithCurrentProvenance(finding, projectRoot, snapshot));
  const verified = findings.filter(currentVerified).length;
  const ranUnconfirmed = findings.filter((f) => f.verification && !currentVerified(f)).length;
  const staticCount = Math.max(0, findings.length - verified - ranUnconfirmed);
  if (findings.length > 0) {
    lines.push(`| ${t.rowVerified} | **${verified}/${findings.length}** |`);
    if (staticCount > 0) lines.push(`| ${t.rowUnverified} | ${staticCount} |`);
    lines.push("");
    if (verified > 0 || ranUnconfirmed > 0) {
      lines.push(t.probesOnNote(verified, findings.length));
    } else {
      lines.push(t.probesOffNote(verified, findings.length));
    }
    lines.push("");
  }
  if (findings.length === 0) {
    lines.push(deep ? t.noFindingsDeep : t.noFindings);
    lines.push("");
  }

  // ---- coverage -----------------------------------------------------------
  if (coverage) {
    lines.push(t.coverageTitle);
    lines.push("");
    lines.push(`| | |`);
    lines.push(`|---|---|`);
    lines.push(`| ${t.rowCited} | ${coverageHeadline(coverage, lang)} |`);
    // A COVERAGE NUMBER WITH NO TIMESTAMP READS AS CURRENT, and a memoised one can be several rounds old.
    if (coverage.measuredAtRound !== undefined && coverage.measuredAtRound !== snapshot.rounds) {
      lines.push("");
      lines.push(t.coverageMeasuredAt(coverage.measuredAtRound));
    }
    lines.push(`| ${t.rowGapDirs} | ${coverage.gaps.length} |`);
    lines.push("");
    if (coverage.projectFiles === null) {
      lines.push(t.coverageNotMeasured(coverage.reason));
    } else if (coverage.gaps.length === 0) {
      lines.push(t.coverageNoGap);
    } else {
      lines.push(t.coverageGapNote);
      lines.push("");
      for (const gap of coverage.gaps) lines.push(t.coverageGapLine(gap.dir, gap.files));
    }
    lines.push("");
  }

  // ---- the attack surface ---------------------------------------------
  //
  // BEFORE the findings, because it is the answer to the question the findings cannot
  // answer: how much of this project did the run actually analyse. A list of findings
  // with no denominator reads as "this is what there is"; with one it reads as "this is
  // what was found in the part that was looked at".
  const progress = surfaceProgress(snapshot);
  lines.push(deep ? t.questionTitle : t.surfaceTitle);
  lines.push("");
  if (progress.total === 0) {
    lines.push(t.surfaceNone);
    lines.push("");
  } else {
    lines.push(deep ? t.questionIntro : t.surfaceIntro);
    lines.push("");
    lines.push("| | |");
    lines.push("|---|---|");
    lines.push(`| ${t.rowSurfaceTotal} | ${progress.total} |`);
    lines.push(`| ${t.rowSurfaceExamined} | **${progress.examined}** (${pct(progress.examined, progress.total)}%) |`);
    lines.push(`| ${t.rowSurfaceCleared} | ${progress.cleared} |`);
    lines.push(`| ${t.rowSurfaceProductive} | ${progress.productive} |`);
    // THE SECOND LEDGER, printed only when the run declared any classes at all.
    //
    // An item-level count cannot tell "60 of 60 places were checked" from "60 of 60 places had ONE of its
    // three questions answered". Both numbers are printed so the gap is visible — and the gap is the debt
    // the work list is still carrying, which is exactly what the old single count hid.
    if (progress.classesTotal > 0) {
      const unchecked = progress.classesTotal - progress.classesCleared;
      lines.push(`| ${t.rowClasses} | **${progress.classesCleared}/${progress.classesTotal}** (${pct(progress.classesCleared, progress.classesTotal)}%) |`);
      if (unchecked > 0) lines.push(`| ${t.rowClassesUnchecked} | ${unchecked} |`);
    }
    if (progress.digging > 0) lines.push(`| ${t.rowSurfaceDigging} | ${progress.digging} |`);
    if (progress.unlocated > 0) lines.push(`| ${t.rowSurfaceUnlocated} | ${progress.unlocated} |`);
    const unresolved = snapshot.surfaces.filter((x) => x.status === "open" && (x.attempts ?? 0) > 0).length;
    if (unresolved > 0) lines.push(`| ${t.rowSurfaceAttempted} | ${unresolved} |`);
    // WHERE THE MAP CAME FROM. Without this the coverage table implies the run found every entry itself,
    // and part of the list may be an earlier run's enumeration inherited from the project asset index.
    //
    // COUNT BOTH HALVES, and say "overlaps" rather than "came from": a fresh match is strong evidence the
    // entry was inherited, a stale one is still provenance, and NEITHER is proof — this run may genuinely
    // have re-found the same route. Two bugs lived here: counting only the fresh half meant the row NEVER
    // appeared outside a git repository (most audit targets are extracted directories), and taking the run
    // name from the ACTIVE run rather than the one being written made the filter wrong whenever
    // `writeSecReport` was handed a non-active run.
    if (projectRoot && snapshot.surfaces.length > 0) {
      const { fresh, stale } = adoptableAssets(
        projectRoot,
        opts.runName ?? readActiveRun(projectRoot)?.run ?? "main",
        snapshot.loop?.projectStamp ?? "",
      );
      const titles = new Set([...fresh, ...stale].map((a) => a.title.trim().toLowerCase()));
      const shared = snapshot.surfaces.filter((x) => titles.has(x.title.trim().toLowerCase())).length;
      if (shared > 0) {
        lines.push(t.rowSurfaceAdopted(shared, snapshot.loop?.projectStamp ?? "?"));
      }
    }
    // THE COST OF ENUMERATION, stated rather than hidden.
    //
    // A surface round is a full model turn, and the loop runs one every time the list
    // empties — so the share is 1/(k+1) for a sweep of k items. A model that sweeps
    // 10-30 items spends under 10% of its turns here; one that adds a single item per
    // sweep spends HALF. Nothing about that is wrong (the run still progresses, and
    // measured over 200 rounds a one-item sweep still produced 12 findings and never
    // repeated an item) but it is the operator's compute and they should be able to
    // see where it went.
    const secRounds = snapshot.roundRecords.filter((r) => r.findingCountAtStart !== undefined);
    const surfaceRounds = secRounds.filter((r) => r.kind === "surface").length;
    if (secRounds.length > 0) {
      lines.push(
        `| ${t.rowSurfaceRounds} | ${surfaceRounds}/${secRounds.length} (${pct(surfaceRounds, secRounds.length)}%) |`,
      );
    }
    lines.push("");
    if (progress.open === 0) {
      lines.push(t.surfaceAllExamined);
      lines.push("");
    }
    // Items cleared WHOLE on one reason, when the place had several classes to check: the untraced angles
    // were never recorded separately, so they are counted here rather than quietly folded into "checked".
    //
    // The signal needs no extra field: a per-class clearance that records a DISTINCT guard per class cannot
    // have every entry sharing one reason. Matching reasons mean one reason was applied to several classes,
    // which is exactly the claim being flagged.
    const byAssertion = snapshot.surfaces.filter((x) => {
      const cc = x.clearedClasses ?? [];
      return cc.length > 1 && new Set(cc.map((c) => c.reason)).size === 1;
    });
    if (byAssertion.length > 0) {
      lines.push(t.classesByAssertion(byAssertion.length));
      lines.push("");
    }
  }

  // ---- the chains ---------------------------------------------------------
  //
  // BEFORE the findings, because they are the heaviest thing in the document and a
  // reader who scrolls a list of individual findings has to assemble them by hand.
  if (chains.length > 0) {
    lines.push(t.chainTitle);
    lines.push("");
    lines.push(t.chainNote);
    lines.push("");
    const byId = new Map(findings.map((f) => [f.id, f]));
    for (const c of chains) {
      const parts = (c.chainOf ?? [])
        .map((id) => (byId.has(id) ? `${id} (${clip(byId.get(id)!.title, 70)})` : id))
        .join(" + ");
      lines.push(t.chainLine(c.id, c.severity ? severityLabel(c.severity, lang) : t.rowUnrated.replace(/\*/g, ""), c.title, parts));
    }
    lines.push("");
  }

  // ---- the findings -------------------------------------------------------
  lines.push(t.findingsTitle(findings.length));
  lines.push("");
  if (findings.length === 0) {
    lines.push(t.noneRecorded);
    lines.push("");
  } else {
    [...rated, ...unrated].forEach((f, i) => {
      lines.push(...renderSecFinding(f, i + 1, t, lang, fenceLanguage, depthCtx,
        runtimeEffectFindingIds.has(f.id)));
      for (const proof of runtimeProofs.filter((item) => item.findingId === f.id).slice(-2)) {
        const current = Boolean(projectRoot && witnessedGoalProofCurrent(projectRoot, proof));
        lines.push(lang === "zh"
          ? `  动态见证 ${proof.id}：${proof.status}${current ? "（当前原件）" : "（当前有效性未确认）"}；${proof.reason}。用 sec_show ${proof.id} 查看目标侧效果与原件；E-id 不能单独证明内部调用语义。`
          : `  Dynamic witness ${proof.id}: ${proof.status}${current ? " (current original)" : " (current validity unconfirmed)"}; ${proof.reason}. Use sec_show ${proof.id} for the target-side effect and original artifacts. An E-id alone does not prove internal call semantics.`);
      }
    });
  }

  if (jvmProofs.length > 0) {
    lines.push("", lang === "zh" ? "### JVM 字节码调用核验" : "### JVM bytecode invoke checks", "");
    lines.push(lang === "zh"
      ? "J-id 仅核对原始类字节码中的符号调用点；虚方法的实际实现、认证边界与漏洞效果需要另行验证。"
      : "A J-id checks a symbolic invoke in original class bytes. Virtual dispatch, authentication and exploit effects need separate checks.");
    lines.push("");
    for (const proof of jvmProofs.slice(-10)) {
      const current = Boolean(projectRoot && jvmVerificationCurrent(projectRoot, proof));
      const from = `${proof.claim.from.className}.${proof.claim.from.method}${proof.claim.from.descriptor}`;
      const to = `${proof.claim.to.className}.${proof.claim.to.method}${proof.claim.to.descriptor}`;
      lines.push(`- ${proof.id} ${proof.status}${proof.status === "supported" && !current ? " (stale)" : ""}: ` +
        `${proof.claim.file} ${from} → ${to}${proof.observed ? ` @${proof.observed.at}` : ""}`);
    }
    if (jvmProofs.length > 10) lines.push(lang === "zh"
      ? `- 另有 ${jvmProofs.length - 10} 条旧记录；用 sec_show J-id 回读。`
      : `- ${jvmProofs.length - 10} older records; use sec_show J-id to inspect them.`);
    lines.push("");
  }

  if (compiledProofs.length > 0) {
    const currentIds = new Set(projectRoot
      ? currentCompiledHops(projectRoot, opts.runDir).map((item) => item.id) : []);
    lines.push("", lang === "zh" ? "### 编译产物调用点核验" : "### Compiled call-site checks", "");
    lines.push(lang === "zh"
      ? "H-id 只核对一个 PYC/.NET 符号调用点或 ELF/PE 直接调用；不能代替传参、入口、认证和效果验证。"
      : "An H-id checks one PYC/.NET symbolic or ELF/PE direct call site; argument flow, entry, auth and effect require other evidence.");
    lines.push("");
    for (const proof of compiledProofs.slice(-10)) lines.push(`- ${proof.id} ${proof.status}` +
      `${proof.status === "supported" && !currentIds.has(proof.id) ? " (stale)" : ""}: ` +
      `${proof.claim.file} ${proof.claim.from}@${proof.claim.at} → ${proof.claim.to}`);
    if (compiledProofs.length > 10) lines.push(lang === "zh"
      ? `- 另有 ${compiledProofs.length - 10} 条旧记录；用 sec_show H-id 回读。`
      : `- ${compiledProofs.length - 10} older records; use sec_show H-id.`);
    lines.push("");
  }

  // ---- what was not read --------------------------------------------------
  const diggingItems = snapshot.surfaces.filter((s) => s.status === "digging");
  if (diggingItems.length > 0) {
    lines.push(t.diggingTitle);
    lines.push("");
    lines.push(t.diggingNote);
    lines.push("");
    for (const s of diggingItems) {
      lines.push(t.diggingLine(s.id, s.title, s.digRounds ?? 0, SEC_DIG_BUDGET));
    }
    lines.push("");
  }
  // SPLIT IN TWO, because the old single list was lying. Every `open` item was printed under
  // 尚未分析 with "没看过" — including items the run HAD looked at and left unresolved, which is
  // the ordinary outcome of a round that produces nothing. On a run with unproductive rounds
  // that was most of the list, and the section that exists to bound the audit's honesty was
  // making the audit look narrower than it was.
  const openItems = snapshot.surfaces.filter((s) => s.status === "open" && (s.attempts ?? 0) === 0);
  if (openItems.length > 0) {
    lines.push(t.surfaceOpenTitle);
    lines.push("");
    lines.push(t.surfaceOpenNote);
    lines.push("");
    for (const s of openItems) {
      lines.push(t.surfaceOpenLine(s.id, s.kind, s.title, surfaceCoordinate(s)));
      if (s.reopenReason) lines.push(`  ${lang === "zh" ? "重新打开" : "Reopened"}: ${clip(s.reopenReason, 280)}`);
      // A half-checked item says what it still owes. Without this the line reads like any other open item,
      // and the reader cannot tell "nobody looked" from "the sqli angle is done, the auth-bypass one is not".
      const cc = s.clearedClasses ?? [];
      if (cc.length > 0) {
        const done = new Set(cc.map((c) => c.category));
        const left = (s.categories ?? []).filter((c) => !done.has(c.trim().toLowerCase()));
        if (left.length > 0) lines.push(`  ${t.classesRemaining(s.id, left.join(", "))}`);
      }
    }
    lines.push("");
  }
  const touchedItems = snapshot.surfaces.filter((s) => s.status === "open" && (s.attempts ?? 0) > 0);
  if (touchedItems.length > 0) {
    lines.push(t.surfaceTouchedTitle);
    lines.push("");
    lines.push(t.surfaceTouchedNote);
    lines.push("");
    for (const s of touchedItems) {
      lines.push(t.surfaceOpenLine(s.id, s.kind, s.title, surfaceCoordinate(s)));
      if (s.reopenReason) lines.push(`  ${lang === "zh" ? "重新打开" : "Reopened"}: ${clip(s.reopenReason, 280)}`);
      const cc = s.clearedClasses ?? [];
      if (cc.length > 0) {
        const done = new Set(cc.map((c) => c.category));
        const left = (s.categories ?? []).filter((c) => !done.has(c.trim().toLowerCase()));
        if (left.length > 0) lines.push(`  ${t.classesRemaining(s.id, left.join(", "))}`);
      }
    }
    lines.push("");
  }
  const clearedItems = snapshot.surfaces.filter((s) => s.status === "cleared");
  if (clearedItems.length > 0) {
    lines.push(t.surfaceClearedTitle);
    lines.push("");
    lines.push(t.surfaceClearedNote);
    lines.push("");
    for (const s of clearedItems) {
      const guard = s.guardLocation ? `${s.guardLocation.file}:${s.guardLocation.line}` : "（未记录位置）";
      lines.push(t.surfaceClearedLine(s.id, s.title, s.clearedReason ?? "", guard));
      // ONE LINE PER CLASS, each with its own guard. A place cleared from three angles has three lines to
      // open, and printing only the item-level guard showed one — which made the per-class ledger a record
      // nobody could read back out of the report.
      const classes = s.clearedClasses ?? [];
      if (classes.length > 1) {
        for (const c of classes) {
          const at = c.guardLocation ? `${c.guardLocation.file}:${c.guardLocation.line}` : "（未记录位置）";
          lines.push(t.surfaceClearedClass(c.category, c.reason, at));
        }
      }
    }
    lines.push("");
  }
  // A DEEP RUN DOES NOT PRINT THE COVERAGE-GAP LIST.
  //
  // "These directories were never read" is a statement about a SWEEP — it answers "how much of this
  // project did the run analyse". A deep run has one target and never claimed to read the rest, so the
  // list is a category error: it reads as a gap where there is a different design, and on a large
  // project it buries the single finding the report is about. The deep banner already says the run is
  // scoped to one finding, which is the honest version of the same fact.
  if (coverage && coverage.gaps.length > 0 && !deep) {
    lines.push(t.notReadTitle);
    lines.push("");
    lines.push(t.notReadNote);
    lines.push("");
    for (const gap of coverage.gaps) lines.push(t.coverageGapLine(gap.dir, gap.files));
    lines.push("");
  }

  lines.push("---");
  lines.push("");
  lines.push(t.footer);
  lines.push("");
  return lines.join("\n");
}

/** A whole-number percentage, for the examined/total ratio. */
function pct(part: number, whole: number): number {
  return whole === 0 ? 0 : Math.round((part / whole) * 100);
}

/**
 * One finding, ordered the way a hunter reads it.
 *
 *   what it is       the title, as a blockquote so it reads as the CLAIM
 *   where / auth     ONE line, not four labelled ones
 *   how to run it    the PoC — BEFORE the chain, because a hunter wants to paste it
 *   the call chain   a fenced NUMBERED list of file:line steps, when one was recorded
 *   notes            the prose, when a structured chain exists as well
 *   the evidence     the artifact
 *
 * The old order was 位置 / 来自攻击面 / 是否需要身份认证 / 记录于 / 为什么 / 物证 / PoC —
 * seven blocks, four of them labels, the PoC LAST, and the chain buried in Chinese prose
 * where the `file:line` references could not be scanned. Measured on a real X-Road
 * report: 27-102 lines per finding, 8-9 of them metadata and 2 a disclaimer the preamble
 * already carried.
 */
/** What `renderSecFinding` needs to name the SAME depth judgement the loop made. */
interface DepthCtx {
  probesAllowed: boolean;
  pursuitBudget: number;
  implicitAuth: boolean;
}

function renderSecFinding(
  f: SecFinding,
  index: number,
  t: SecStrings,
  lang: ReportLanguage,
  fenceLanguage: string,
  depthCtx: DepthCtx,
  effectWitnessed = false,
): string[] {
  const lines: string[] = [];
  const sev = f.severity ? severityLabel(f.severity, lang) : t.rowUnrated.replace(/\*/g, "");
  lines.push(`### ${index}. ${f.id} · ${sev} · ${f.category}`);
  lines.push("");
  lines.push(`> ${f.title}`);
  lines.push("");

  // ONE metadata line. A hunter needs to know where it is and whether it needs auth;
  // the round and the surface item are for tracing it back, and none of them deserves
  // a label of its own.
  const meta: string[] = [];
  if (f.location && f.location.file !== f.artifactLocation?.file) meta.push(`\`${f.location.file}:${f.location.line}\``);
  if (f.artifactLocation) meta.push(`\`${f.artifactLocation.file}@${f.artifactLocation.address}\` (${f.artifactLocation.sha256.slice(0, 12)})${f.artifactLocation.symbol ? ` ${f.artifactLocation.symbol}` : ""}`);
  if (f.binaryVerificationId) meta.push(`二进制逐跳核验 \`${f.binaryVerificationId}\``);
  meta.push(
    `${t.authShort}${f.preAuth === true ? t.authPre : f.preAuth === false ? t.authPost : t.authUnassessed}`,
  );
  meta.push(t.roundShort(f.round));
  if (f.surfaceId) meta.push(t.surfaceShort(f.surfaceId));
  if (f.executionIds?.length) meta.push(`${lang === "zh" ? "执行证据" : "Execution evidence"} ${f.executionIds.map((id) => `\`${id}\``).join(", ")}`);
  if (f.chainOf && f.chainOf.length > 0) {
    meta.push(t.chainOfLabel(f.chainOf.map((id) => `\`${id}\``).join(" + ")).replace(/\*\*/g, ""));
  }
  lines.push(meta.join(t.metaSeparator));
  lines.push("");

  // WHY THE RUN WENT DEEP ON THIS ONE, and how much of the budget that has cost.
  //
  // The depth reflex is the whole reason a breakthrough is pursued instead of filed, and it left no
  // trace in the report: a reader could see that a finding had been pursued only when it carried a
  // gate, because that is the one case the gate block prints. An UNGATED finding that the run
  // stopped everything to finish looked exactly like one it never touched.
  //
  // The reasons come from `depthReasons`, the same function the loop ranks with, fed the same
  // `probesAllowed` — so the report cannot describe a different judgement than the one made.
  if (f.deepen === true || (f.pursuitSpent ?? 0) > 0) {
    const reasons = depthReasons(f, depthCtx.probesAllowed, depthCtx.implicitAuth);
    const named = reasons
      .map((r) =>
        r === "gate" ? t.depthReasonGate : r === "deepen" ? t.depthReasonDeepen : t.depthReasonUnproven,
      )
      .join("；");
    lines.push(t.depthLine(named, f.pursuitSpent ?? 0, depthCtx.pursuitBudget));
    lines.push("");
  }

  // The tag goes on the OPENING fence only: a closing fence must be bare, or the
  // renderer reads it as content.
  const fenced = (label: string, body: string): void => {
    lines.push(label);
    lines.push("");
    const fence = fenceFor(body);
    lines.push(fence + fenceLanguage);
    for (const line of body.split("\n")) lines.push(line);
    lines.push(fence);
    lines.push("");
  };

  if (f.poc) fenced(t.pocHeading, f.poc);

  // ---- the GATE, when the finding is real but not yet reachable -----------------------
  //
  // BEFORE the PoC, because it changes how everything below should be read: a post-auth RCE on a
  // pre-auth objective is not a pre-auth finding, and the gate is the difference. It also carries
  // the PURSUIT outcome, so "we attacked this gate and could not open it" is distinguishable from
  // "nobody ever tried" — the same distinction the rest of this report is built on.
  //
  // `gatesOfFinding` decides, not `f.blockers`: a POST-AUTH finding has an IMPLICIT gate even when
  // nobody wrote a blocker list, and printing the gate is how a reader sees that the run treated it
  // as a near miss rather than filing it.
  const gateList = gatesOfFinding(f, depthCtx.implicitAuth);
  if (gateList.length > 0 || f.pursuitClosed) {
    const gateBody: string[] = [];
    for (const b of gateList) gateBody.push(`- ${b}`);
    if (gateList.length === 0) gateBody.push(t.gateOpen);
    gateBody.push("");
    gateBody.push(f.pursuitClosed ? t.pursuitClosed(f.pursuitSpent ?? 0, f.pursuitClosed) : t.pursuitOpen(f.pursuitSpent ?? 0));
    fenced(t.gateHeading, gateBody.join("\n"));
  }

  if (f.path && f.path.length > 0) {
    // The numbered list, with the location on its own line above the detail — so the
    // `file:line` column can be read down the page instead of hunted for in a sentence.
    const body = f.path
      .map((step, i) =>
        step.file
          ? `${i + 1}. ${step.file}${step.line ? `:${step.line}` : ""}\n   ${step.detail}${step.toNext ? `\n   ${pathTransitionText(step)}` : ""}`
          : `${i + 1}. ${step.detail}`,
      )
      .join("\n");
    fenced(t.chainHeading, body);
  }

  if (f.reasoning) {
    // The sink→source reasoning ALWAYS gets the fence, whether or not a structured
    // chain exists beside it. Unfenced prose broke the page in the reader's eyes:
    // `**` markers render as literal asterisks in plain text, `file:line` refs get
    // lost in the paragraph, and the section stopped looking like the sibling of
    // 怎么打 / 调用链 above it. Same section, same shape.
    fenced(t.notesHeading, f.reasoning);
  }

  if (f.evidence) fenced(t.evidenceHeading, f.evidence);

  // ---- what RUNNING it produced, when it was run ------------------------------------
  //
  // Fenced like every other block, and it carries the command VERBATIM: a reader who does not
  // trust the verdict can re-run the line. The pre-stated expectation is printed beside the
  // output so a reader can see for themselves whether the two match — the report does not ask
  // to be believed about it.
  if (f.verification) {
    const v = f.verification;
    const body: string[] = [
      `${t.verifyCommand}  ${v.command}`,
      `${t.verifyExit}  ${v.timedOut ? t.verifyTimeout : (v.exitCode ?? "?")}`,
      `${t.verifyExpect}  ${v.expect}`,
      ...(v.expectOutput ? [`${lang === "zh" ? "机器断言" : "Checked assertion"}  ${v.expectOutput}`] : []),
      ...(v.workingDirectory ? [`${lang === "zh" ? "工作目录" : "Working directory"}  ${v.workingDirectory}`] : []),
      ...(v.targetFingerprint ? [`${lang === "zh" ? "目标文件 SHA-256" : "Target file SHA-256"}  ${v.targetFingerprint}`] : []),
      ...(v.outputTruncated ? [lang === "zh" ? "输出已截断" : "Output truncated"] : []),
      ...(v.proofVersion !== 2 ? [lang === "zh" ? "旧版验证记录：缺少新版执行上下文" : "Legacy verification: execution context may be missing"] : []),
      ...(v.precondition ? [`${t.verifyPrecondition}  ${v.precondition}`] : []),
      "",
      t.verifyOutput,
    ];
    for (const line of v.output.split("\n")) body.push(`  ${line}`);
    fenced(t.verifyHeading, body.join("\n"));
    // THREE STATES. The old line said "not confirmed" for a timeout and for a genuine mismatch alike,
    // which told the reader a vulnerability did not hold on the strength of a run that never tested it.
    lines.push(
      v.verdict === "reproduced"
        ? t.verifyReproduced
        : v.verdict === "disconfirmed"
          ? t.verifyDisconfirmed
          : t.verifyInconclusive(v.inconclusiveCause ?? "other"),
    );
    // THE OUTPUT IS NOT VERBATIM WHEN SECRETS WERE FOUND, and the report has to say so: a reader who
    // assumes these are the exact bytes would draw a wrong conclusion about a value that is now "***".
    if (v.redacted === true) {
      lines.push(t.verifyRedacted);
    }
    lines.push("");
  }

  // The remaining gaps, stated per finding. A finding that WAS run is not thereby verified —
  // nobody tried to refute it — and saying only "VERIFIED" would overclaim in exactly the way
  // this report exists to avoid.
  lines.push(effectWitnessed
    ? lang === "zh" ? "_目标侧效果已见证；攻击路径、认证前提与严重性按对应证据分别核查。_"
      : "_Target-side effect witnessed; review path, authentication premises and severity against their own evidence._"
    : f.verification ? t.notFalsifiedShort : t.notVerifiedShort);
  lines.push("");
  return lines;
}

/** A fence longer than anything inside it. See reportText.ts on why this matters. */
function fenceFor(text: string): string {
  let longest = 0;
  for (const m of text.match(/`+/g) ?? []) longest = Math.max(longest, m.length);
  return "`".repeat(Math.max(3, longest + 1));
}

function severityZh(sev: Severity): string {
  switch (sev) {
    case "critical":
      return "严重";
    case "high":
      return "高危";
    case "medium":
      return "中危";
    case "low":
      return "低危";
    case "info":
      return "信息";
  }
}

/** Kept for the renderers that have no language in hand (the `/loopsec tree` line). */
export { severityZh };

/** A compact view of the findings, for `/loopsec tree`. */
export function renderSecFindings(snapshot: TreeSnapshot): string[] {
  const p = surfaceProgress(snapshot);
  const lines: string[] = [];
  if (p.total > 0) {
    lines.push(
      `Attack surface: ${p.examined}/${p.total} examined · ${p.cleared} cleared · ${p.productive} produced a finding · ${p.open} open`,
    );
    for (const s of snapshot.surfaces.filter((x) => x.status === "open").slice(0, 8)) {
      const where = surfaceCoordinate(s) ? `  ${surfaceCoordinate(s)}` : "";
      lines.push(`  ${s.id} [${s.kind}] ${clip(s.title, 80)}${where}`);
    }
    const open = p.open;
    if (open > 8) lines.push(`  … +${open - 8} more open`);
    lines.push("");
  }
  if (snapshot.findings.length === 0) {
    // The surface still has to show — a sec run with a work list and no findings is
    // the NORMAL case early on, and the old early-return here hid the one thing that
    // says whether it is working.
    lines.push(snapshot.secNote ? "No findings recorded yet." : "No recon note and no findings yet — round 1 reads the project.");
    return lines;
  }
  lines.push(`${snapshot.findings.length} finding(s):`, "");
  for (const f of [...snapshot.findings].sort(compareFinding)) {
    const where = f.location ? `  ${f.location.file}:${f.location.line}` : f.artifactLocation ? `  ${f.artifactLocation.file}@${f.artifactLocation.address}` : "  (evidence only)";
    const auth = f.preAuth === true ? " [pre-auth]" : f.preAuth === false ? " [auth]" : " [auth NOT assessed]";
    const chain = f.chainOf && f.chainOf.length > 0 ? `  ⛓ ${f.chainOf.join("+")}` : "";
    lines.push(`  ${f.id} [${f.severity ?? "unrated"}] ${f.category}${auth}${where}${chain}`);
    lines.push(`     ${clip(f.title, 100)}`);
  }
  return lines;
}

// -----------------------------------------------------------------
// Writing
// -----------------------------------------------------------------

export function writeSecReport(
  projectRoot: string,
  snapshot: TreeSnapshot,
  loop: AuditLoopState | null,
  opts: SecReportOptions = {},
): Result<string> {
  const started = performance.now();
  const dir = opts.runDir === undefined ? secStateDir(projectRoot) : resolveRunDir(projectRoot, opts.runDir);
  if (dir === null) return { ok: false, errors: ["the report directory is outside the audit state directory"] };
  const reportPath = path.join(dir, SEC_REPORT_FILE);
  try {
    fs.mkdirSync(dir, { recursive: true });
    const settings = loadSettings(projectRoot, opts.runDir).settings;
    const effectiveRunDir = opts.runDir ?? (path.relative(secBaseDir(projectRoot), dir) || ".");
    const text = renderSecReport(snapshot, loop, {
      ...opts,
      runDir: effectiveRunDir,
      // Read here rather than taken from the caller, for the same reason
      // `writeReport` does: a caller that forgets the language produces an English
      // report for a Chinese operator, and the setting looks broken.
      language: opts.language ?? settings.reportLanguage,
      fenceLanguage: opts.fenceLanguage ?? settings.fenceLanguage,
      projectRoot,
      ...(opts.runDir && opts.runDir !== "." ? { runName: path.basename(opts.runDir) } : {}),
      coverageReport: opts.coverageReport ?? secCoverage(snapshot, projectRoot),
      // Read here for the same reason as the language: a caller that forgets them would print a depth
      // budget of 0/M and silently omit the `unproven` reason, making the report describe a judgement
      // the run did not make.
      probesAllowed: opts.probesAllowed ?? settings.allowCommandProbes,
      pursuitBudget: opts.pursuitBudget ?? settings.pursuitRounds,
    });
    // Only the append-and-truncate pair this project uses everywhere: no rename,
    // no held fd, so a non-NTFS volume cannot fail the write.
    fs.writeFileSync(reportPath, text, "utf-8");
    const freshness = markReportFresh(projectRoot, effectiveRunDir);
    if (!freshness.ok) return { ok: true, value: reportPath,
      warnings: [`report written, but freshness metadata failed: ${freshness.error}`] };
  } catch (error) {
    return { ok: false, errors: [`could not write the report: ${(error as Error).message}`] };
  } finally {
    if (loop?.round && dir) recordRoundMetric(dir, loop.round, "report_ms", performance.now() - started);
  }
  return { ok: true, value: reportPath, warnings: [] };
}

/**
 * Append one round to the journal.
 *
 * CUMULATIVE, like the hypothesis ledger and for the same reason: this is written
 * when the round is PREPARED, so it cannot contain the round's own output. Listing
 * only `finding.round === round` therefore printed "no finding recorded this round"
 * for every round and showed the findings in NONE of them — measured, 2 findings and
 * five entries all claiming zero.
 *
 * The full list also makes the journal readable on its own: a reader can see what
 * the run knew at each point without diffing consecutive entries.
 */
export function appendSecLedger(
  projectRoot: string,
  snapshot: TreeSnapshot,
  round: number,
  summary: readonly string[],
  at = nowIso(),
): boolean {
  const findings = [...snapshot.findings].sort(compareFinding);
  const body: string[] = [];
  body.push("");
  body.push(`## Round ${round} — ${at}`);
  body.push("");
  const fence = fenceFor(summary.join("\n"));
  body.push(fence);
  body.push(...summary);
  body.push(fence);
  body.push("");
  body.push(`### Findings so far (${findings.length})`);
  body.push("");
  if (findings.length === 0) {
    body.push("_none yet_");
  } else {
    for (const f of findings) {
      const where = f.location ? ` — ${f.location.file}:${f.location.line}` : "";
      const when = f.round > 0 ? ` (r${f.round})` : "";
      body.push(`- [${f.severity ?? "unrated"}] **${f.id}** ${f.title} — ${f.category}${where}${when}`);
    }
  }
  body.push("");
  try {
    fs.mkdirSync(secStateDir(projectRoot), { recursive: true });
    fs.appendFileSync(secLedgerPath(projectRoot), body.join("\n"), "utf-8");
    return true;
  } catch {
    return false;
  }
}

/**
 * The skill guidance is NOT appended here.
 *
 * `loop.ts` owns brief assembly — it appends the operator's notes, the run's scope,
 * the output requirements and the skill guidance to every brief in every mode, in
 * one place. Doing it here as well would apply it twice in sec mode and would put
 * the same decision in two files.
 */
export function secRoundBrief(
  snapshot: TreeSnapshot,
  objective: string,
  round: number,
  opts: SecBriefOptions = {},
): string {
  // THE WRAP-UP GOES FIRST, on every kind of round: if a stop is one unproductive round away, the model needs
  // to know BEFORE it spends the round reading something it will never get to write down.
  const wrapUp = renderWrapUp(opts.loop ?? snapshot.loop);

  // A GOAL RUN DECLARES BEFORE IT EXPLORES. An RCE objective stays in declaration until it has an RCE goal.
  if (goalDeclarationNeeded(snapshot)) {
    return withWrapUp(renderSecGoalBrief(snapshot, objective, round, opts.loop ?? snapshot.loop), wrapUp);
  }
  // THE RECON PHASE IS COUNTED IN SECTIONS — see `reconSections`. The brief is told which round
  // of the phase it is by the number of sections already recorded, so a run that recorded nothing
  // gets round 1 again rather than moving on with an empty ceiling.
  //
  // A GOAL RUN HAS NO RECON PHASE — see the same guard in `tickLoop`. Its understanding is recorded by the
  // model as its own first research note, not by a stage it was marched through.
  const autonomous = Array.isArray(snapshot.loop?.goals);
  const reconRounds = opts.reconRounds ?? 1;
  if (!autonomous && !reconPhaseOver(snapshot, reconRounds)) {
    return withWrapUp(renderSecReconBrief(snapshot, objective, round, reconSections(snapshot) + 1, reconRounds), wrapUp);
  }
  // DEPTH OUTRANKS THE WORK LIST. A finding that came out of a breakthrough is one step from the
  // objective, and finishing it is what converts a lead into a result — so it is deepened before
  // the next item on the plan. Two things bound it: the per-finding budget, and the RUN's share
  // (`pursuitAllowed`, see `depthAllowed`) so the sweep cannot be starved.
  const pursuitTarget = nextPursuit(snapshot, (finding) =>
    (opts.pursuitBudget ?? 0) + (opts.pursuitBonusFor?.(finding.id) ?? 0), opts.probesAllowed === true);
  const depthBlocked = pursuitTarget !== null && opts.pursuitAllowed === false;
  // FULL AXES ONCE, DIGEST AFTER — decided HERE rather than threaded from the loop, because this function
  // already looks the target up and the caller should not have to know how the brief is laid out. An
  // explicit `opts.firstLook` still wins, for a caller that knows better.
  const firstLookFor = (spent: number): boolean => opts.firstLook ?? spent === 0;
  if (pursuitTarget && !depthBlocked) {
    return withWrapUp(
      renderSecPursuitBrief(snapshot, objective, round, pursuitTarget, {
        ...opts,
        firstLook: firstLookFor(pursuitTarget.pursuitSpent ?? 0),
      }),
      wrapUp,
    );
  }
  // A COMBINE ROUND SITS BETWEEN DEPTH AND THE WORK LIST: a gate to open outranks it (that is a
  // specific finding one hop from the objective), and the plan sits below it (a pair that reaches
  // further is worth more than the next item's turn).
  if (shouldCombine(snapshot)) return withWrapUp(renderSecCombineBrief(snapshot, objective, round), wrapUp);
  // THE ENUMERATION PHASE, in the SAME position the loop puts it: AFTER depth and AFTER combine.
  //
  // `surfaceSections` counted against `surfaceRounds`, and two sides one rule — a round labelled `surface`
  // that carried an analyze brief (or the reverse) is counted by the plateau as work the model never had the
  // chance to do. The first version of this block sat ABOVE the depth checks, so while a pursuit was due the
  // loop labelled the round `pursue` and this function rendered a SURFACE brief: measured live, `records=
  // recon,pursue` with a brief reading `SURFACE 1/2`.
  //
  // A breakthrough outranking the enumeration is the same principle the rest of the run follows: finishing a
  // trace you started beats starting a sweep.
  const surfaceRounds = Math.max(0, opts.surfaceRounds ?? 0);
  if (surfaceRounds > 0 && !autonomous && !snapshot.loop?.deep && surfaceSections(snapshot) < surfaceRounds) {
    return withWrapUp(renderSecSurfaceBrief(snapshot, objective, round, opts), wrapUp);
  }
  // THE AUTONOMOUS ROUND, in the SAME position the loop puts it: after the declaration, after depth, after
  // combine. A goal run's default round is this one — the model reads its memory and decides — and there is
  // no assigned item, because assigning one would be the pipeline taking the decision back.
  if (autonomous) {
    // A THREAD IS OPEN UNTIL THE MODEL SAYS OTHERWISE. `threadRound >= 2` means the last update did not change
    // the direction, i.e. the previous round was still on the same line — so this round is a CONTINUATION, not a
    // fresh assignment. That distinction is what makes depth possible: a fresh brief every round invites the
    // model to treat an inconclusive attempt as a finished line and pick something easier.
    const threadRound = snapshot.loop?.research?.threadRound ?? 0;
    if (threadRound >= 2 || nextGoalThread(snapshot)) {
      return withWrapUp(renderContinueBrief(snapshot, objective, round, opts), wrapUp);
    }
    return withWrapUp(renderResearchBrief(snapshot, objective, round, opts), wrapUp);
  }
  const item = nextOpenSurface(snapshot, opts.digBudget ?? SEC_DIG_BUDGET);
  // A DEEP RUN WITH AN EMPTY LIST IS NOT A SWEEP SHORT OF PLACES — it is a deep run that needs its
  // next sub-questions. Same round kind, opposite instruction, so the branch lives here rather than
  // being inferred by the loop.
  const brief = item
    ? renderSecAnalyzeBrief(snapshot, objective, round, item, { ...opts, firstLook: firstLookFor(item.attempts ?? 0) })
    : snapshot.loop?.deep
      ? renderSecDeepQuestionBrief(snapshot, objective, round)
      : renderSecSurfaceBrief(snapshot, objective, round);
  // A BLOCKED DEPTH TARGET IS SAID OUT LOUD, not silently dropped. Without this line the model
  // cannot tell "there is nothing worth deepening" from "the ratio cap is holding it", and the
  // second one must not read as the first: the finding keeps its budget and comes back.
  if (!depthBlocked) return withWrapUp(brief, wrapUp);
  return withWrapUp([
    `(DEPTH QUEUED, NOT DROPPED: ${pursuitTarget!.id} still has ${(opts.pursuitBudget ?? 0) - (pursuitTarget!.pursuitSpent ?? 0)} depth round(s)`,
    " left, but the run's share of depth rounds is used up for now — the sweep goes first, and this",
    " finding is picked again once it has caught up. Do not close it.)",
    "",
    brief,
  ].join("\n"), wrapUp);
}
