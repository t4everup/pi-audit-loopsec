/** Human review ledger for analyzer-discovered units; it never certifies unseen code. */
import * as fs from "node:fs";
import * as path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { compiledAnalysisFor, compiledUnitFor, readCompiledInspections } from "./compiledIndex.js";
import { uniqueExecution } from "./execution.js";
import { readBinaryVerifications } from "./binaryPathVerifier.js";
import { compiledHopBytesCurrent, readCompiledHops } from "./compiledHopVerifier.js";
import { linkVerificationCurrent, readLinkVerifications } from "./artifactLinks.js";
import { openProjectDb } from "./projectDb.js";
import { nowIso, resolveRunDir, secBaseDir, secStateDir } from "./store.js";

export interface CompiledUnitReview {
  at: string; analysisId: string; unitId: string;
  status: "assessed" | "unresolved";
  reason: string; evidenceIds: string[];
  originalSha256: string; outputSha256: string; inspectionAt: string;
}
export interface CompiledCoverageSummary {
  analysisId: string; original: string; discovered: number;
  assessed: number; unresolved: number; notReviewed: number;
  /** This only describes analyzer-discovered units; unseen byte ranges remain unknown. */
  basis: "analyzer-discovered-units";
}

function runKey(root: string, runDir?: string): string | undefined {
  const dir = runDir === undefined ? secStateDir(root) : resolveRunDir(root, runDir);
  return dir ? path.relative(secBaseDir(root), dir).split(path.sep).join("/") || "." : undefined;
}

export function compiledReviewLogPath(root: string, runDir?: string): string {
  const dir = runDir === undefined ? secStateDir(root) : resolveRunDir(root, runDir);
  if (!dir) throw new Error("invalid compiled review run directory");
  return path.join(dir, "compiled-unit-reviews.jsonl");
}

export function readCompiledReviews(root: string, runDir?: string): CompiledUnitReview[] {
  try {
    const latest = new Map<string, CompiledUnitReview>();
    for (const line of fs.readFileSync(compiledReviewLogPath(root, runDir), "utf8").split("\n")) {
      if (!line.trim()) continue;
      try {
        const item = JSON.parse(line) as CompiledUnitReview;
        if (!/^E-\d+$/.test(item.analysisId) || !/^U-[0-9a-f]{24}$/.test(item.unitId) ||
            !["assessed", "unresolved"].includes(item.status) ||
            !/^[a-f0-9]{64}$/.test(item.originalSha256) ||
            !/^[a-f0-9]{64}$/.test(item.outputSha256)) continue;
        latest.set(`${item.analysisId}\0${item.unitId}`, item);
      } catch { /* A torn record cannot review a unit. */ }
    }
    return [...latest.values()];
  } catch { return []; }
}

export function recordCompiledReview(root: string, input: { analysisId: string; unitId: string;
  status: "assessed" | "unresolved"; reason: string; evidenceIds?: string[] }):
  { ok: true; value: CompiledUnitReview } | { ok: false; error: string } {
  if (!/^E-\d+$/.test(input.analysisId) || !/^U-[0-9a-f]{24}$/.test(input.unitId) ||
      !["assessed", "unresolved"].includes(input.status) ||
      typeof input.reason !== "string" || input.reason.trim().length < 20 ||
      (input.evidenceIds && (!Array.isArray(input.evidenceIds) ||
        input.evidenceIds.length > 16 || input.evidenceIds.some((id) => !/^(?:E|B|H|L)-\d+$/.test(id))))) {
    return { ok: false, error: "review needs one E-id/U-id, status and a concrete reason of at least 20 characters" };
  }
  const analysis = compiledAnalysisFor(root, input.analysisId);
  const unit = compiledUnitFor(root, input.analysisId, input.unitId);
  if (!analysis || analysis.status !== "complete" || !unit) {
    return { ok: false, error: "unit analysis is missing, incomplete or stale" };
  }
  const related = (id: string): boolean => {
    if (/^E-/.test(id)) {
      const execution = uniqueExecution(root, id);
      return Boolean(execution?.exitCode === 0 && execution.inputHashes.some((item) =>
        item.file === analysis.original && item.sha256 === analysis.sha256));
    }
    if (/^B-/.test(id)) return readBinaryVerifications(root).some((item) =>
      item.id === id && item.status === "supported" && item.claim.file === analysis.original &&
      item.claim.sha256 === analysis.sha256);
    if (/^H-/.test(id)) return readCompiledHops(root).some((item) =>
      item.id === id && item.claim.file === analysis.original &&
      item.claim.sha256 === analysis.sha256 && compiledHopBytesCurrent(root, item));
    if (/^L-/.test(id)) return readLinkVerifications(root).some((item) =>
      item.id === id && linkVerificationCurrent(root, item) &&
      [item.claim.from, item.claim.to].some((anchor) =>
        anchor.file === analysis.original && anchor.sha256 === analysis.sha256));
    return false;
  };
  if ((input.evidenceIds ?? []).some((id) => !related(id))) {
    return { ok: false, error: "evidenceIds must name current E/B/H/L records bound to this original" };
  }
  const inspection = readCompiledInspections(root).findLast((item) =>
    item.analysisId === input.analysisId && item.unitId === input.unitId &&
    item.originalSha256 === analysis.sha256 && item.outputSha256 === analysis.outputSha256);
  if (!inspection) return { ok: false, error: "inspect this exact U-id with sec_compiled_map id=<E> unitId=<U> first" };
  const review: CompiledUnitReview = { at: nowIso(), analysisId: input.analysisId,
    unitId: input.unitId, status: input.status, reason: input.reason.trim(),
    evidenceIds: [...new Set(input.evidenceIds ?? [])], originalSha256: analysis.sha256,
    outputSha256: analysis.outputSha256, inspectionAt: inspection.at };
  try { fs.appendFileSync(compiledReviewLogPath(root), JSON.stringify(review) + "\n"); }
  catch (error) { return { ok: false, error: `unit review could not be recorded: ${String(error)}` }; }
  return { ok: true, value: review };
}

export function compiledCoverageSummary(root: string, analysisId: string,
  runDir?: string): CompiledCoverageSummary | undefined {
  const analysis = compiledAnalysisFor(root, analysisId, runDir);
  const key = runKey(root, runDir);
  if (!analysis || analysis.status !== "complete" || !key) return undefined;
  let db: DatabaseSync;
  try { db = openProjectDb(root); } catch { return undefined; }
  try {
    const row = db.prepare(`SELECT key,indexed_units FROM compiled_analyses
      WHERE run_key=? AND evidence_id=? AND status='complete' ORDER BY indexed_at DESC LIMIT 1`)
      .get(key, analysisId) as { key: string; indexed_units: number } | undefined;
    if (!row) return undefined;
    const reviews = readCompiledReviews(root, runDir).filter((item) => item.analysisId === analysisId &&
      item.originalSha256 === analysis.sha256 && item.outputSha256 === analysis.outputSha256);
    const present = db.prepare("SELECT 1 FROM compiled_units WHERE analysis_key=? AND unit_id=?");
    let assessed = 0;
    let unresolved = 0;
    for (const review of reviews) {
      if (!present.get(row.key, review.unitId)) continue;
      if (review.status === "assessed") assessed++;
      else unresolved++;
    }
    return { analysisId, original: analysis.original, discovered: row.indexed_units,
      assessed, unresolved, notReviewed: Math.max(0, row.indexed_units - assessed - unresolved),
      basis: "analyzer-discovered-units" };
  } catch { return undefined; } finally { db.close(); }
}
