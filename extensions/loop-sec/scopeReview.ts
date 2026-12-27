/** Explicit scope accounting for broad /goalsec objectives. */
import * as fs from "node:fs";
import * as path from "node:path";

import { nowIso, secStateDir, resolveRunDir } from "./store.js";
import type { TargetManifest } from "./targetManifest.js";

export interface ScopeItem { kind: "module" | "category"; name: string }
export interface ScopeReview extends ScopeItem {
  at: string;
  status: "assessed" | "excluded";
  evidenceIds: string[];
  note: string;
}

export function broadAuditObjective(objective: string): boolean {
  return /全面|全方位|所有漏洞|尽可能多|comprehensive\s+(?:security\s+)?audit|audit\s+all\s+vulnerabilities/i.test(objective);
}

export function scopePlan(manifest: TargetManifest, objective: string): ScopeItem[] {
  if (!broadAuditObjective(objective)) return [];
  const modules = Object.keys(manifest.modules ?? {});
  const source = manifest.sourceLanguages;
  const categories = new Set<string>();
  if (source.php || source.java || source.javascript || source.typescript || source.python || source.go ||
      source.ruby || source.kotlin || source.rust) {
    for (const name of ["auth", "injection", "file", "serialization", "frontend", "configuration", "business-logic"]) categories.add(name);
  }
  if (manifest.artifacts.some((artifact) => artifact.kind === "elf" || artifact.kind === "pe")) {
    for (const name of ["memory-safety", "input-parsing", "privilege", "command-exec"]) categories.add(name);
  }
  if (manifest.dependencyManifests?.length) categories.add("dependency");
  return [...modules.map((name) => ({ kind: "module" as const, name })),
    ...[...categories].map((name) => ({ kind: "category" as const, name }))];
}

export function scopeReviewPath(projectRoot: string, runDir?: string): string {
  const dir = runDir === undefined ? secStateDir(projectRoot) : resolveRunDir(projectRoot, runDir);
  if (!dir) throw new Error("invalid scope review run directory");
  return path.join(dir, "scope-review.jsonl");
}

export function readScopeReviews(projectRoot: string, runDir?: string): ScopeReview[] {
  try {
    const latest = new Map<string, ScopeReview>();
    for (const line of fs.readFileSync(scopeReviewPath(projectRoot, runDir), "utf8").split("\n")) {
      if (!line.trim()) continue;
      try {
        const review = JSON.parse(line) as ScopeReview;
        if ((review.kind === "module" || review.kind === "category") && typeof review.name === "string" &&
            (review.status === "assessed" || review.status === "excluded") && Array.isArray(review.evidenceIds)) {
          latest.set(`${review.kind}:${review.name}`, review);
        }
      } catch { /* Ignore an incomplete append. */ }
    }
    return [...latest.values()];
  } catch { return []; }
}

export function recordScopeReview(projectRoot: string, plan: ScopeItem[], input: Omit<ScopeReview, "at">):
  { ok: true; review: ScopeReview } | { ok: false; error: string } {
  if (!plan.some((item) => item.kind === input.kind && item.name === input.name)) return { ok: false, error: "item is not in the current broad-audit scope plan" };
  if ((input.status !== "assessed" && input.status !== "excluded") || !input.note?.trim() || !input.evidenceIds?.length) {
    return { ok: false, error: "status, reason and at least one evidence ID are required" };
  }
  const review: ScopeReview = { ...input, at: nowIso(), note: input.note.trim(), evidenceIds: [...new Set(input.evidenceIds)] };
  try {
    const file = scopeReviewPath(projectRoot);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.appendFileSync(file, JSON.stringify(review) + "\n", "utf8");
    return { ok: true, review };
  } catch (error) { return { ok: false, error: `could not record scope review: ${String(error)}` }; }
}
