/** Resumable directory shards for source candidate discovery. */
import * as fs from "node:fs";
import * as path from "node:path";

import { walkProject } from "./executor.js";
import { languageForFile } from "./languageRegistry.js";
import { loadSettings } from "./settings.js";
import { sourceCandidateInventory, sourceFileFingerprint, type SourceInventory } from "./sourceInventory.js";
import { nowIso, secStateDir } from "./store.js";

interface ScanRecord { at: string; subPath: string; signature: string; inventory: SourceInventory }

export function sourceScanSignature(impacts: readonly string[], observed: readonly string[]): string {
  const normalized = (values: readonly string[]) => [...new Set(values.map((value) => value.toLowerCase()))].sort();
  return JSON.stringify([normalized(impacts), normalized(observed)]);
}

export function sourceScanLogPath(projectRoot: string): string {
  return path.join(secStateDir(projectRoot), "source-scans.jsonl");
}

export function recordSourceScan(projectRoot: string, subPath: string, impacts: readonly string[], observed: readonly string[]):
  { ok: true; inventory: SourceInventory } | { ok: false; error: string } {
  const root = fs.realpathSync(projectRoot);
  let dir: string;
  try { dir = fs.realpathSync(path.resolve(root, subPath)); }
  catch { return { ok: false, error: `directory does not exist: ${subPath}` }; }
  const relative = path.relative(root, dir);
  if ((relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) || !fs.statSync(dir).isDirectory()) {
    return { ok: false, error: "source scan directory must be inside the audited project" };
  }
  const inventory = sourceCandidateInventory(projectRoot, impacts, observed, relative || ".");
  const record: ScanRecord = { at: nowIso(), subPath: relative || ".", signature: sourceScanSignature(impacts, observed), inventory };
  try {
    const file = sourceScanLogPath(projectRoot);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.appendFileSync(file, JSON.stringify(record) + "\n", "utf8");
    return { ok: true, inventory };
  } catch (error) { return { ok: false, error: `scan finished but could not be recorded: ${String(error)}` }; }
}

function readScans(projectRoot: string, signature: string): ScanRecord[] {
  try {
    const latest = new Map<string, ScanRecord>();
    for (const line of fs.readFileSync(sourceScanLogPath(projectRoot), "utf8").split("\n")) {
      if (!line.trim()) continue;
      try {
        const record = JSON.parse(line) as ScanRecord;
        if (record.signature === signature && Array.isArray(record.inventory?.fileFingerprints) &&
            Array.isArray(record.inventory?.fileLineCounts) && Array.isArray(record.inventory?.candidates)) latest.set(record.subPath, record);
      } catch { /* A torn line is not a completed shard. */ }
    }
    return [...latest.values()];
  } catch { return []; }
}

/** Merge only fresh shard files; root truncation clears only when every eligible source file was seen. */
export function mergeSourceScans(projectRoot: string, base: SourceInventory, impacts: readonly string[], observed: readonly string[]): SourceInventory {
  if (!base.truncated) return base;
  const scans = readScans(projectRoot, sourceScanSignature(impacts, observed));
  if (scans.length === 0) return base;
  const fingerprints = new Map<string, string>();
  const lineCounts = new Map<string, number>();
  const candidates = new Map<string, SourceInventory["candidates"][number]>();
  for (const inventory of [base, ...scans.map((item) => item.inventory)]) {
    const freshFiles = new Set<string>();
    for (const file of inventory.fileFingerprints) {
      if (sourceFileFingerprint(projectRoot, file.file) === file.sha256) {
        fingerprints.set(file.file, file.sha256);
        freshFiles.add(file.file);
      }
    }
    for (const file of inventory.fileLineCounts) if (freshFiles.has(file.file)) lineCounts.set(file.file, file.lines);
    for (const candidate of inventory.candidates) {
      if (!freshFiles.has(candidate.file)) continue;
      candidates.set(`${candidate.kind}\0${candidate.capability ?? ""}\0${candidate.file}\0${candidate.line}`, candidate);
    }
  }
  const settings = loadSettings(projectRoot).settings;
  const all = walkProject(projectRoot, undefined, { ...settings, maxFilesScanned: 200_000 });
  const eligible = all.files.map((file) => path.relative(path.resolve(projectRoot), file).split(path.sep).join("/"))
    .filter((file) => languageForFile(file) &&
      !/(?:^|\/)(?:test|tests|spec|__tests__|fixtures|examples|codefixes)\//i.test(file) &&
      !/(?:\.min\.js|\.test\.[jt]sx?|\.spec\.[jt]sx?)$/i.test(file));
  const missing = eligible.filter((file) => !fingerprints.has(file));
  const complete = !all.truncated && missing.length === 0 &&
    all.unreadableDirectories.length === 0 && all.skippedOversized.length === 0;
  const reasons = [
    ...(missing.length ? [`${missing.length} eligible source files still need a fresh shard scan`] : []),
    ...(all.truncated ? ["full inventory exceeded 200000 files"] : []),
    ...(all.skippedOversized.length ? [`${all.skippedOversized.length} oversized files were not scanned`] : []),
    ...(all.unreadableDirectories.length ? [`${all.unreadableDirectories.length} directories were unreadable`] : []),
  ];
  const languageCounts = new Map<string, { files: number; checks: SourceInventory["languageCoverage"][number]["checks"] }>();
  for (const file of fingerprints.keys()) {
    const support = languageForFile(file);
    if (!support) continue;
    const tally = languageCounts.get(support.id) ?? { files: 0, checks: support.checks };
    tally.files++;
    languageCounts.set(support.id, tally);
  }
  return { ...base, candidates: [...candidates.values()].sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0) || a.file.localeCompare(b.file) || a.line - b.line),
    fileFingerprints: [...fingerprints].map(([file, sha256]) => ({ file, sha256 })),
    fileLineCounts: [...lineCounts].map(([file, lines]) => ({ file, lines })),
    scannedFiles: fingerprints.size, scannedLines: [...lineCounts.values()].reduce((sum, value) => sum + value, 0),
    languageCoverage: [...languageCounts].sort(([a], [b]) => a.localeCompare(b)).map(([language, tally]) => ({ language, ...tally })),
    truncated: !complete, reason: complete ? "" : reasons.join("; ") };
}
