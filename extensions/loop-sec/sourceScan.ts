/** Resumable directory shards for source candidate discovery. */
import * as fs from "node:fs";
import * as path from "node:path";

import { languageForFile } from "./languageRegistry.js";
import { loadSettings, PROBE_SKIP_DIRS } from "./settings.js";
import { sourceCandidateInventory, sourceFileFingerprint, type SourceInventory } from "./sourceInventory.js";
import { currentProjectHashes } from "./fileState.js";
import { readRootScanProjection, readScanProjection, recordRoundMetric, upsertScanProjection,
  writeRootScanProjection, writeScanPlanProjection } from "./runProjection.js";
import { nowIso, resolveRunDir, secStateDir } from "./store.js";

interface ScanRecord { at: string; subPath: string; signature: string; inventory: SourceInventory }
interface SourceFile { file: string; bytes: number }
export interface SourceScanShard { subPath: string; files: number; covered: number; bytes: number;
  status: "current" | "pending" | "blocked" }
export interface SourceScanPlan { at: string; signature: string; eligible: number; covered: number;
  truncated: boolean; reason?: string; shards: SourceScanShard[] }

const OMIT = /(?:^|\/)(?:test|tests|spec|__tests__|fixtures|examples|codefixes)\//i;
const OMIT_FILE = /(?:\.min\.js|\.test\.[jt]sx?|\.spec\.[jt]sx?)$/i;

/** List only candidate source files; copied .class resources never consume the source budget. */
function sourceFiles(projectRoot: string): { files: SourceFile[]; truncated: boolean; reasons: string[] } {
  const root = path.resolve(projectRoot);
  const stack = [root];
  const files: SourceFile[] = [];
  const reasons: string[] = [];
  let directories = 0;
  while (stack.length > 0) {
    if (++directories > 100_000) { reasons.push("source directory inventory exceeded 100000 directories"); break; }
    const dir = stack.pop()!;
    let entries: fs.Dirent[];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); }
    catch { reasons.push(`unreadable source directory: ${path.relative(root, dir)}`); continue; }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const absolute = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!PROBE_SKIP_DIRS.includes(entry.name)) stack.push(absolute);
        continue;
      }
      if (!entry.isFile()) continue;
      const relative = path.relative(root, absolute).split(path.sep).join("/");
      if (!languageForFile(relative) || OMIT.test(relative) || OMIT_FILE.test(relative)) continue;
      try { files.push({ file: relative, bytes: fs.statSync(absolute).size }); }
      catch { reasons.push(`unreadable source file: ${relative}`); }
      if (files.length > 200_000) { reasons.push("source inventory exceeded 200000 eligible files"); break; }
    }
    if (files.length > 200_000) break;
  }
  return { files, truncated: reasons.length > 0, reasons };
}

export function sourceScanSignature(impacts: readonly string[], observed: readonly string[]): string {
  const normalized = (values: readonly string[]) => [...new Set(values.map((value) => value.toLowerCase()))].sort();
  return JSON.stringify([normalized(impacts), normalized(observed)]);
}

/** Reuse a bounded root scan after checking every file it covered and each walked directory. */
export function cachedRootSourceScan(projectRoot: string, impacts: readonly string[], observed: readonly string[],
  runDir?: string): SourceInventory {
  const dir = runDir === undefined ? secStateDir(projectRoot) : resolveRunDir(projectRoot, runDir);
  const settings = loadSettings(projectRoot).settings;
  const signature = `${sourceScanSignature(impacts, observed)}|${settings.maxFilesScanned}:${settings.maxLinesScanned}:${settings.maxFileBytes}`;
  const cached = dir ? readRootScanProjection(dir, signature) as SourceInventory | undefined : undefined;
  if (cached && Array.isArray(cached.fileFingerprints) && Array.isArray(cached.directoryStamps) &&
      Array.isArray(cached.candidates)) {
    try {
      const root = fs.realpathSync(projectRoot);
      const directoriesCurrent = cached.directoryStamps.every((stamp) => {
        const absolute = fs.realpathSync(path.resolve(root, stamp.directory));
        const relative = path.relative(root, absolute);
        return relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative) &&
          fs.statSync(absolute).mtimeMs === stamp.mtimeMs;
      });
      if (directoriesCurrent) {
        const hashes = currentProjectHashes(projectRoot, cached.fileFingerprints.map((item) => item.file)).hashes;
        if (cached.fileFingerprints.every((item) => hashes.get(item.file) === item.sha256)) return cached;
      }
    } catch { /* Changed tree: rescan the bounded root. */ }
  }
  const fresh = sourceCandidateInventory(projectRoot, impacts, observed);
  if (dir && (fresh.truncated || fresh.scannedFiles >= 200)) writeRootScanProjection(dir, signature, fresh);
  return fresh;
}

export function sourceScanLogPath(projectRoot: string, runDir?: string): string {
  const dir = runDir === undefined ? secStateDir(projectRoot) : resolveRunDir(projectRoot, runDir);
  if (!dir) throw new Error("invalid source scan run directory");
  return path.join(dir, "source-scans.jsonl");
}

export function recordSourceScan(projectRoot: string, subPath: string, impacts: readonly string[], observed: readonly string[],
  round = 0):
  { ok: true; inventory: SourceInventory } | { ok: false; error: string } {
  const started = performance.now();
  const root = fs.realpathSync(projectRoot);
  let dir: string;
  try { dir = fs.realpathSync(path.resolve(root, subPath)); }
  catch { return { ok: false, error: `directory does not exist: ${subPath}` }; }
  const relative = path.relative(root, dir);
  if ((relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) ||
      !fs.statSync(dir).isDirectory() && !fs.statSync(dir).isFile()) {
    return { ok: false, error: "source scan path must be a file or directory inside the audited project" };
  }
  const inventory = sourceCandidateInventory(projectRoot, impacts, observed, relative || ".");
  const record: ScanRecord = { at: nowIso(), subPath: relative || ".", signature: sourceScanSignature(impacts, observed), inventory };
  try {
    const file = sourceScanLogPath(projectRoot);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.appendFileSync(file, JSON.stringify(record) + "\n", "utf8");
    upsertScanProjection(secStateDir(projectRoot), record.signature, record.subPath,
      inventory.truncated ? "pending" : "current", inventory.scannedFiles,
      inventory.fileFingerprints.length, 0, inventory);
    if (round > 0) recordRoundMetric(secStateDir(projectRoot), round, "shard_scan_ms", performance.now() - started);
    return { ok: true, inventory };
  } catch (error) { return { ok: false, error: `scan finished but could not be recorded: ${String(error)}` }; }
}

function readScans(projectRoot: string, signature: string, runDir?: string): ScanRecord[] {
  const dir = runDir === undefined ? secStateDir(projectRoot) : resolveRunDir(projectRoot, runDir);
  if (dir) {
    const indexed = readScanProjection(dir, signature);
    if (indexed) return indexed.map((item) => ({ at: "", subPath: item.subPath,
      signature, inventory: item.inventory as SourceInventory }));
  }
  try {
    const latest = new Map<string, ScanRecord>();
    for (const line of fs.readFileSync(sourceScanLogPath(projectRoot, runDir), "utf8").split("\n")) {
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
export function mergeSourceScans(projectRoot: string, base: SourceInventory, impacts: readonly string[], observed: readonly string[],
  runDir?: string, verifyBytes = false): SourceInventory {
  if (!base.truncated) return base;
  const scans = readScans(projectRoot, sourceScanSignature(impacts, observed), runDir);
  if (scans.length === 0) return base;
  const fingerprints = new Map<string, string>();
  const lineCounts = new Map<string, number>();
  const candidates = new Map<string, SourceInventory["candidates"][number]>();
  const currentHashes = verifyBytes ? undefined : currentProjectHashes(projectRoot,
    [base, ...scans.map((item) => item.inventory)]
      .flatMap((inventory) => inventory.fileFingerprints.map((file) => file.file))).hashes;
  for (const inventory of [base, ...scans.map((item) => item.inventory)]) {
    const freshFiles = new Set<string>();
    for (const file of inventory.fileFingerprints) {
      if ((verifyBytes ? sourceFileFingerprint(projectRoot, file.file) : currentHashes?.get(file.file)) === file.sha256) {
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
  const all = sourceFiles(projectRoot);
  const eligible = all.files.map((item) => item.file);
  const missing = eligible.filter((file) => !fingerprints.has(file));
  const complete = !all.truncated && missing.length === 0 &&
    all.reasons.length === 0;
  const reasons = [
    ...(missing.length ? [`${missing.length} eligible source files still need a fresh shard scan`] : []),
    ...all.reasons,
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

export function sourceScanPlanPath(projectRoot: string, runDir?: string): string {
  const dir = runDir === undefined ? secStateDir(projectRoot) : resolveRunDir(projectRoot, runDir);
  if (!dir) throw new Error("invalid source scan plan run directory");
  return path.join(dir, "source-scan-plan.json");
}

export function readSourceScanPlan(projectRoot: string, runDir?: string): SourceScanPlan | undefined {
  try {
    const raw = JSON.parse(fs.readFileSync(sourceScanPlanPath(projectRoot, runDir), "utf8")) as SourceScanPlan;
    return typeof raw.signature === "string" && Number.isSafeInteger(raw.eligible) &&
      Number.isSafeInteger(raw.covered) && Array.isArray(raw.shards) ? raw : undefined;
  } catch { return undefined; }
}

/** Derive a deterministic, resumable queue from current file fingerprints and failed shards. */
export function planSourceScans(projectRoot: string, impacts: readonly string[], observed: readonly string[],
  objective = "", current?: SourceInventory): SourceScanPlan {
  const signature = sourceScanSignature(impacts, observed);
  const all = sourceFiles(projectRoot);
  const inventory = current ?? mergeSourceScans(projectRoot,
    cachedRootSourceScan(projectRoot, impacts, observed), impacts, observed);
  const covered = new Set(inventory.fileFingerprints.map((item) => item.file));
  const forced = new Set(readScans(projectRoot, signature).filter((item) => item.inventory.truncated)
    .map((item) => item.subPath));
  type Node = { path: string; files: number; covered: number; bytes: number;
    direct: Array<SourceFile & { current: boolean }>; children: Map<string, Node> };
  const root: Node = { path: ".", files: 0, covered: 0, bytes: 0, direct: [], children: new Map() };
  for (const file of all.files) {
    const parts = file.file.split("/");
    const currentFile = covered.has(file.file);
    let node = root;
    node.files++; node.bytes += file.bytes; if (currentFile) node.covered++;
    for (const part of parts.slice(0, -1)) {
      const subPath = node.path === "." ? part : `${node.path}/${part}`;
      let child = node.children.get(part);
      if (!child) { child = { path: subPath, files: 0, covered: 0, bytes: 0, direct: [], children: new Map() }; node.children.set(part, child); }
      node = child;
      node.files++; node.bytes += file.bytes; if (currentFile) node.covered++;
    }
    node.direct.push({ ...file, current: currentFile });
  }
  const settings = loadSettings(projectRoot).settings;
  const maxFiles = Math.max(1, Math.min(1_000, settings.maxFilesScanned));
  const maxBytes = Math.max(100_000, Math.min(10_000_000, settings.maxLinesScanned * 20));
  const shards: SourceScanShard[] = [];
  const emit = (node: Node): void => {
    if (!node.files) return;
    if (node.files <= maxFiles && node.bytes <= maxBytes && !forced.has(node.path)) {
      shards.push({ subPath: node.path, files: node.files, covered: node.covered, bytes: node.bytes,
        status: node.covered === node.files ? "current" : "pending" });
      return;
    }
    for (const file of node.direct) shards.push({ subPath: file.file, files: 1, covered: Number(file.current), bytes: file.bytes,
      status: file.current ? "current" : forced.has(file.file) || file.bytes > settings.maxFileBytes ? "blocked" : "pending" });
    for (const child of node.children.values()) emit(child);
  };
  emit(root);
  // A named application subtree comes first, without treating other subtrees as audited.
  const words = objective.toLowerCase().match(/[a-z][a-z0-9]{3,}/g) ?? [];
  shards.sort((a, b) => Number(b.status === "pending") - Number(a.status === "pending") ||
    Number(words.some((word) => b.subPath.toLowerCase().includes(word))) -
      Number(words.some((word) => a.subPath.toLowerCase().includes(word))) ||
    a.subPath.localeCompare(b.subPath));
  const plan: SourceScanPlan = { at: nowIso(), signature, eligible: all.files.length,
    covered: all.files.filter((item) => covered.has(item.file)).length,
    truncated: all.truncated, ...(all.reasons.length ? { reason: all.reasons.join("; ") } : {}), shards };
  try {
    fs.writeFileSync(sourceScanPlanPath(projectRoot), JSON.stringify(plan, null, 2) + "\n");
    writeScanPlanProjection(secStateDir(projectRoot), signature, shards);
  }
  catch { /* The queue is derivable; read-only projects still support manual scans. */ }
  return plan;
}
