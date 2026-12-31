/** Detect a report that predates the run records it summarizes. */
import * as fs from "node:fs";
import * as path from "node:path";

import { resolveRunDir, secStateDir } from "./store.js";

const REPORT = "SEC-REPORT.md";
const META = "SEC-REPORT.meta.json";
type Stamp = { bytes: number; mtimeMs: number };
type ReportMeta = { version: 1; generatedAt: string; report: Stamp; inputs: Record<string, Stamp> };

function runRoot(projectRoot: string, runDir?: string): string | null {
  return runDir === undefined ? secStateDir(projectRoot) : resolveRunDir(projectRoot, runDir);
}

function stamp(file: string): Stamp {
  const stat = fs.statSync(file);
  return { bytes: stat.size, mtimeMs: stat.mtimeMs };
}

function reportInputs(dir: string): Record<string, Stamp> {
  const files: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isFile() && /\.(?:jsonl|json|md)$/.test(entry.name) &&
        entry.name !== REPORT && entry.name !== META) files.push(entry.name);
  }
  const outbox = path.join(dir, "blackboard", "outbox");
  if (fs.existsSync(outbox) && fs.lstatSync(outbox).isDirectory()) {
    for (const entry of fs.readdirSync(outbox, { withFileTypes: true })) {
      if (entry.isFile() && entry.name.endsWith(".jsonl")) files.push(path.join("blackboard", "outbox", entry.name));
    }
  }
  const manifests = path.join(dir, "artifact-manifests");
  if (fs.existsSync(manifests) && fs.lstatSync(manifests).isDirectory()) {
    for (const entry of fs.readdirSync(manifests, { withFileTypes: true })) {
      if (entry.isFile() && entry.name.endsWith(".jsonl")) files.push(path.join("artifact-manifests", entry.name));
    }
  }
  const coverage = path.join(dir, "archive-coverage");
  if (fs.existsSync(coverage) && fs.lstatSync(coverage).isDirectory()) {
    for (const entry of fs.readdirSync(coverage, { withFileTypes: true })) {
      if (entry.isFile() && entry.name.endsWith(".jsonl")) files.push(path.join("archive-coverage", entry.name));
    }
  }
  return Object.fromEntries(files.sort().map((file) => [file, stamp(path.join(dir, file))]));
}

export function markReportFresh(projectRoot: string, runDir?: string): { ok: boolean; error?: string } {
  const dir = runRoot(projectRoot, runDir);
  if (!dir) return { ok: false, error: "invalid run directory" };
  try {
    const meta: ReportMeta = { version: 1, generatedAt: new Date().toISOString(),
      report: stamp(path.join(dir, REPORT)), inputs: reportInputs(dir) };
    const metaPath = path.join(dir, META);
    if (fs.existsSync(metaPath) && fs.lstatSync(metaPath).isSymbolicLink()) {
      return { ok: false, error: "report freshness file must not be a symlink" };
    }
    fs.writeFileSync(metaPath, JSON.stringify(meta) + "\n", "utf8");
    return { ok: true };
  } catch (error) { return { ok: false, error: error instanceof Error ? error.message : String(error) }; }
}

export function reportFreshness(projectRoot: string, runDir?: string): { status: "missing" | "current" | "stale"; reason: string } {
  const dir = runRoot(projectRoot, runDir);
  if (!dir) return { status: "missing", reason: "invalid run directory" };
  if (!fs.existsSync(path.join(dir, REPORT))) return { status: "missing", reason: "report has not been generated" };
  try {
    const meta = JSON.parse(fs.readFileSync(path.join(dir, META), "utf8")) as ReportMeta;
    if (meta.version !== 1 || !meta.inputs || typeof meta.inputs !== "object" || !meta.report) {
      return { status: "stale", reason: "report freshness record is invalid" };
    }
    const current = reportInputs(dir);
    const same = (a: Stamp, b: Stamp): boolean => a.bytes === b.bytes && a.mtimeMs === b.mtimeMs;
    if (!same(stamp(path.join(dir, REPORT)), meta.report) ||
        Object.keys(current).length !== Object.keys(meta.inputs).length ||
        Object.entries(current).some(([file, value]) => !meta.inputs[file] || !same(value, meta.inputs[file]))) {
      return { status: "stale", reason: "run records changed after the report was generated" };
    }
    return { status: "current", reason: `generated ${meta.generatedAt}` };
  } catch { return { status: "stale", reason: "report has no readable freshness record" }; }
}
