/** Resumable unit index for PYC, managed IL and native ELF/PE originals. */
import * as fs from "node:fs";
import * as path from "node:path";
import * as readline from "node:readline";
import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";

import { CompiledParseInterrupted, parseCompiledUnits, type CompiledUnitKind } from "./compiledUnits.js";
import { executionArtifactManifestCurrent, runExecution, uniqueExecution,
  type ExecutionRecord } from "./execution.js";
import { sha256File } from "./fileHash.js";
import { openProjectDb } from "./projectDb.js";
import { recordRoundMetric } from "./runProjection.js";
import { loadSec, nowIso, resolveRunDir, secBaseDir, secStateDir } from "./store.js";
import { artifactHashMatches, readTargetManifest, type TargetArtifact } from "./targetManifest.js";
import { loadToolCatalog } from "./toolCatalog.js";

const PARSER_VERSION = 1;
export interface CompiledIndexResult {
  evidenceId: string; original: string; kind: CompiledUnitKind;
  indexedUnits: number; complete: boolean; rebuilt: boolean;
}
export interface CompiledUnitHit {
  evidenceId: string; original: string; originalSha256: string; kind: CompiledUnitKind;
  unitId: string; unitKind: string; label: string; coordinate: string;
  startLine: number; endLine: number; bytes?: number; candidateEdges: number;
}
export interface CompiledUnitInspection {
  at: string; analysisId: string; unitId: string; originalSha256: string;
  outputSha256: string; textSha256: string; executionId?: string;
}

export function compiledInspectionLogPath(root: string, runDir?: string): string {
  const dir = runDir === undefined ? secStateDir(root) : resolveRunDir(root, runDir);
  if (!dir) throw new Error("invalid unit inspection run directory");
  return path.join(dir, "compiled-unit-inspections.jsonl");
}

export function readCompiledInspections(root: string, runDir?: string): CompiledUnitInspection[] {
  try { return fs.readFileSync(compiledInspectionLogPath(root, runDir), "utf8").split("\n").flatMap((line) => {
    if (!line.trim()) return [];
    try {
      const item = JSON.parse(line) as CompiledUnitInspection;
      return /^E-\d+$/.test(item.analysisId) && /^U-[0-9a-f]{24}$/.test(item.unitId) &&
        /^[0-9a-f]{64}$/.test(item.originalSha256) && /^[0-9a-f]{64}$/.test(item.outputSha256) &&
        /^[0-9a-f]{64}$/.test(item.textSha256) ? [item] : [];
    } catch { return []; }
  }); } catch { return []; }
}

function openDb(root: string): DatabaseSync {
  const db = openProjectDb(root);
  try {
    db.exec(`CREATE TABLE IF NOT EXISTS compiled_analyses (
      key TEXT PRIMARY KEY, run_key TEXT NOT NULL, evidence_id TEXT NOT NULL,
      original_file TEXT NOT NULL, original_sha TEXT NOT NULL, original_kind TEXT NOT NULL,
      output_file TEXT NOT NULL, output_sha TEXT NOT NULL, backend_path TEXT NOT NULL,
      backend_sha TEXT NOT NULL, parser_version INTEGER NOT NULL, indexed_units INTEGER NOT NULL,
      status TEXT NOT NULL, indexed_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS compiled_analyses_run ON compiled_analyses(run_key,evidence_id,status);
    CREATE INDEX IF NOT EXISTS compiled_analyses_original ON compiled_analyses(run_key,original_file,original_sha,status);
    CREATE TABLE IF NOT EXISTS compiled_units (
      analysis_key TEXT NOT NULL, unit_id TEXT NOT NULL, unit_kind TEXT NOT NULL,
      label TEXT NOT NULL, coordinate TEXT NOT NULL, start_line INTEGER NOT NULL,
      end_line INTEGER NOT NULL, byte_length INTEGER,
      PRIMARY KEY(analysis_key,unit_id)
    );
    CREATE INDEX IF NOT EXISTS compiled_units_label ON compiled_units(label,coordinate);
    CREATE TABLE IF NOT EXISTS compiled_candidate_edges (
      analysis_key TEXT NOT NULL, unit_id TEXT NOT NULL, at TEXT NOT NULL,
      opcode TEXT NOT NULL, target TEXT NOT NULL,
      PRIMARY KEY(analysis_key,unit_id,at,opcode,target)
    );
    CREATE INDEX IF NOT EXISTS compiled_edges_target ON compiled_candidate_edges(target);
    CREATE TABLE IF NOT EXISTS compiled_index_jobs (
      analysis_key TEXT PRIMARY KEY, processed_units INTEGER NOT NULL,
      status TEXT NOT NULL, updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS compiled_native_coverage (
      analysis_key TEXT PRIMARY KEY, sections_path TEXT NOT NULL, sections_sha TEXT NOT NULL,
      executable_bytes INTEGER NOT NULL, mapped_bytes INTEGER NOT NULL,
      gap_count INTEGER NOT NULL, gaps_json TEXT NOT NULL
    );`);
    return db;
  } catch (error) { db.close(); throw error; }
}

function runKey(root: string, runDir?: string): string {
  const dir = runDir === undefined ? secStateDir(root) : resolveRunDir(root, runDir);
  if (!dir) throw new Error("invalid compiled-index run directory");
  return path.relative(secBaseDir(root), dir).split(path.sep).join("/") || ".";
}

function within(root: string, file: string): boolean {
  const relative = path.relative(root, file);
  return relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
}

function originalFor(root: string, run: ExecutionRecord): TargetArtifact | undefined {
  const matches = readTargetManifest(root)?.artifacts.filter((item) =>
    ["pyc", "dotnet", "elf", "pe"].includes(item.kind) && item.sha256 &&
    run.inputHashes.some((input) => input.file === item.file && input.sha256 === item.sha256)) ?? [];
  return matches.length === 1 ? matches[0] : undefined;
}

type Prepared = { run: ExecutionRecord; original: TargetArtifact & { sha256: string };
  kind: CompiledUnitKind; output: string; outputSha: string; key: string;
  sections?: string; sectionsSha?: string };

/** Generated output is a lead; the exact original and the producer must still be current. */
function prepare(root: string, id: string): { ok: true; value: Prepared } | { ok: false; error: string } {
  const run = uniqueExecution(root, id);
  if (!run || run.source !== "sec_exec" || run.exitCode !== 0 || run.timedOut ||
      !run.resolvedProgram || !run.programSha256 ||
      sha256File(run.resolvedProgram) !== run.programSha256 ||
      !executionArtifactManifestCurrent(root, run)) {
    return { ok: false, error: `${id} needs a current successful sec_exec E-id and complete output manifest` };
  }
  const original = originalFor(root, run);
  if (!original?.sha256 || !artifactHashMatches(root, original.file, original.sha256)) {
    return { ok: false, error: `${id} must bind exactly one current PYC/.NET/ELF/PE original` };
  }
  const kind = original.kind as CompiledUnitKind;
  const originalPath = path.resolve(root, original.file);
  const profile = loadToolCatalog().tools.find((tool) => tool.available &&
    tool.resolvedPath === run.resolvedProgram && tool.mode === "static" &&
    tool.analysisRole === "primary" && tool.artifactKinds.includes(kind) &&
    run.args.some((arg) => !arg.startsWith("-") && path.resolve(run.cwd, arg) === originalPath));
  if (!profile) return { ok: false, error: `${id} needs a registered analyzer invocation that names the original file` };
  let output: string;
  let outputSha: string;
  let sections: string | undefined;
  let sectionsSha: string | undefined;
  try {
    const base = fs.realpathSync(secBaseDir(root));
    const generated = fs.realpathSync(run.cwd);
    if (!within(base, generated)) throw new Error("generated workspace escapes the project");
    const expected = kind === "pyc" ? /\.pycdas$/i : kind === "dotnet" ? /\.il$/i : /\.afl$/i;
    const rows = fs.readFileSync(run.artifactManifestPath!, "utf8").split("\n").flatMap((line) => {
      if (!line.trim()) return [];
      const row = JSON.parse(line) as { file?: string; sha256?: string };
      return row.file && expected.test(row.file) && row.sha256 ? [row] : [];
    });
    if (rows.length !== 1) throw new Error(`expected exactly one ${expected} output file`);
    output = fs.realpathSync(path.resolve(generated, rows[0]!.file!));
    if (!within(generated, output) || path.relative(generated, output).split(path.sep).join("/") !== rows[0]!.file) {
      throw new Error("output escaped its workspace");
    }
    outputSha = rows[0]!.sha256!;
    if (sha256File(output) !== outputSha) throw new Error("analyzer output changed");
    if (kind === "elf" || kind === "pe") {
      const sectionRows = fs.readFileSync(run.artifactManifestPath!, "utf8").split("\n").flatMap((line) => {
        if (!line.trim()) return [];
        const row = JSON.parse(line) as { file?: string; sha256?: string };
        return row.file === "sections.json" && row.sha256 ? [row] : [];
      });
      if (sectionRows.length === 1) {
        const candidate = fs.realpathSync(path.resolve(generated, "sections.json"));
        if (!within(generated, candidate)) throw new Error("section list escaped its workspace");
        if (sha256File(candidate) !== sectionRows[0]!.sha256) throw new Error("section list changed");
        sections = candidate;
        sectionsSha = sectionRows[0]!.sha256!;
      }
    }
  } catch (error) { return { ok: false, error: `${id} output unavailable: ${String(error)}` }; }
  const key = createHash("sha256").update(`${runKey(root)}\0${id}\0${original.sha256}\0${run.artifactManifestSha256}\0${PARSER_VERSION}`)
    .digest("hex");
  return { ok: true, value: { run, original: original as Prepared["original"],
    kind, output, outputSha, key, ...(sections && sectionsSha ? { sections, sectionsSha } : {}) } };
}

export async function captureCompiledAnalysis(root: string, file: string, signal?: AbortSignal): Promise<
  { ok: true; id: string } | { ok: false; error: string }> {
  const original = readTargetManifest(root)?.artifacts.find((item) => item.file === file);
  if (!original?.sha256 || !["pyc", "dotnet", "elf", "pe"].includes(original.kind) ||
      !artifactHashMatches(root, file, original.sha256)) {
    return { ok: false, error: "file must be a current PYC/.NET/ELF/PE original in sec_target" };
  }
  const format = original.kind === "pyc" ? "pycdas-v1"
    : original.kind === "dotnet" ? "ilspy-il-v1" : "r2-afl-v1";
  const backend = loadToolCatalog().tools.find((tool) => tool.available && tool.resolvedPath &&
    tool.artifactKinds.includes(original.kind) && tool.unitIndex?.format === format);
  if (!backend?.resolvedPath || !backend.unitIndex) return { ok: false,
    error: `no installed ${format} producer is declared; use any native tool for investigation` };
  const args = backend.unitIndex.args.map((arg) => arg === "{input}" ? file : arg);
  const result = await runExecution(root, { program: backend.resolvedPath, args,
    purpose: backend.unitIndex.purpose,
    workspace: "artifact", inputFiles: [file], signal });
  if (!result.ok) return result;
  return result.value.exitCode === 0 ? { ok: true, id: result.value.id }
    : { ok: false, error: `${result.value.id} analyzer failed: ${result.value.error ?? result.value.output.slice(0, 300)}` };
}

function dropAnalysis(db: DatabaseSync, key: string): void {
  for (const table of ["compiled_candidate_edges", "compiled_units", "compiled_index_jobs",
    "compiled_native_coverage"] as const) {
    db.prepare(`DELETE FROM ${table} WHERE analysis_key=?`).run(key);
  }
  db.prepare("DELETE FROM compiled_analyses WHERE key=?").run(key);
}

/** Unclassified executable bytes are an investigation queue, not confirmed hidden code. */
function recordNativeCoverage(db: DatabaseSync, key: string, sectionsFile: string,
  sectionsSha: string): void {
  if (fs.statSync(sectionsFile).size > 8_000_000 || sha256File(sectionsFile) !== sectionsSha) return;
  const raw = JSON.parse(fs.readFileSync(sectionsFile, "utf8")) as unknown;
  if (!Array.isArray(raw)) return;
  const sections = raw.flatMap((value) => {
    const item = value as { name?: unknown; perm?: unknown; vaddr?: unknown;
      size?: unknown; vsize?: unknown };
    if (typeof item.perm !== "string" || !item.perm.includes("x") ||
        !Number.isSafeInteger(item.vaddr) || !Number.isSafeInteger(item.size) ||
        (item.vaddr as number) < 0 || (item.size as number) <= 0) return [];
    const span = Number.isSafeInteger(item.vsize) && (item.vsize as number) > 0
      ? Math.min(item.size as number, item.vsize as number) : item.size as number;
    return [{ name: String(item.name ?? "exec").slice(0, 120),
      start: item.vaddr as number, end: (item.vaddr as number) + span }];
  }).filter((item) => Number.isSafeInteger(item.end) && item.end > item.start);
  if (sections.length === 0) return;
  const units = db.prepare("SELECT coordinate,byte_length FROM compiled_units WHERE analysis_key=?")
    .all(key) as Array<{ coordinate: string; byte_length: number | null }>;
  const ranges = units.flatMap((unit) => {
    const start = /^0x[0-9a-f]+$/i.test(unit.coordinate)
      ? Number.parseInt(unit.coordinate.slice(2), 16) : NaN;
    return Number.isSafeInteger(start) && Number.isSafeInteger(unit.byte_length) &&
      unit.byte_length! > 0 && Number.isSafeInteger(start + unit.byte_length!)
      ? [{ start, end: start + unit.byte_length! }] : [];
  });
  let executableBytes = 0;
  let unclassifiedBytes = 0;
  let gapCount = 0;
  const gaps: Array<{ section: string; start: string; end: string; bytes: number }> = [];
  for (const section of sections) {
    executableBytes += section.end - section.start;
    const overlapping = ranges.filter((range) => range.end > section.start && range.start < section.end)
      .map((range) => ({ start: Math.max(section.start, range.start),
        end: Math.min(section.end, range.end) }))
      .sort((a, b) => a.start - b.start || a.end - b.end);
    let cursor = section.start;
    for (const range of overlapping) {
      if (range.start > cursor) {
        const bytes = range.start - cursor;
        unclassifiedBytes += bytes;
        gapCount++;
        if (gaps.length < 100) gaps.push({ section: section.name,
          start: `0x${cursor.toString(16)}`, end: `0x${range.start.toString(16)}`, bytes });
      }
      cursor = Math.max(cursor, range.end);
    }
    if (cursor < section.end) {
      const bytes = section.end - cursor;
      unclassifiedBytes += bytes;
      gapCount++;
      if (gaps.length < 100) gaps.push({ section: section.name,
        start: `0x${cursor.toString(16)}`, end: `0x${section.end.toString(16)}`, bytes });
    }
  }
  db.prepare("INSERT OR REPLACE INTO compiled_native_coverage VALUES(?,?,?,?,?,?,?)")
    .run(key, sectionsFile, sectionsSha, executableBytes,
      executableBytes - unclassifiedBytes, gapCount, JSON.stringify(gaps));
}

export async function indexCompiledExecution(root: string, id: string,
  options: { signal?: AbortSignal; batchUnits?: number } = {}): Promise<
  { ok: true; value: CompiledIndexResult } | { ok: false; error: string }> {
  const started = performance.now();
  const prepared = prepare(root, id);
  if (!prepared.ok) return prepared;
  const { original, kind, output, outputSha, key, run, sections, sectionsSha } = prepared.value;
  let db: DatabaseSync;
  try { db = openDb(root); }
  catch (error) { return { ok: false, error: `compiled index unavailable: ${String(error)}` }; }
  let inTransaction = false;
  let committed = 0;
  let rebuilt = false;
  try {
    const existing = db.prepare("SELECT * FROM compiled_analyses WHERE key=?").get(key) as
      { status: string; indexed_units: number } | undefined;
    const job = db.prepare("SELECT processed_units,status FROM compiled_index_jobs WHERE analysis_key=?")
      .get(key) as { processed_units: number; status: string } | undefined;
    if (existing?.status === "complete") return { ok: true, value: { evidenceId: id,
      original: original.file, kind, indexedUnits: existing.indexed_units, complete: true, rebuilt: false } };
    if (existing && job && job.status !== "complete" && job.processed_units >= 0 &&
        (db.prepare("SELECT count(*) AS n FROM compiled_units WHERE analysis_key=?")
          .get(key) as { n: number }).n === job.processed_units) committed = job.processed_units;
    else {
      rebuilt = Boolean(existing);
      db.exec("BEGIN IMMEDIATE"); inTransaction = true;
      dropAnalysis(db, key);
      db.prepare("INSERT INTO compiled_analyses VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
        .run(key, runKey(root), id, original.file, original.sha256, kind,
          output, outputSha, run.resolvedProgram!, run.programSha256!, PARSER_VERSION,
          0, "building", new Date().toISOString());
      db.prepare("INSERT INTO compiled_index_jobs VALUES(?,0,'building',?)")
        .run(key, new Date().toISOString());
      db.exec("COMMIT"); inTransaction = false;
    }
    const putUnit = db.prepare("INSERT INTO compiled_units VALUES(?,?,?,?,?,?,?,?)");
    const putEdge = db.prepare("INSERT OR IGNORE INTO compiled_candidate_edges VALUES(?,?,?,?,?)");
    const putJob = db.prepare("UPDATE compiled_index_jobs SET processed_units=?,status=?,updated_at=? WHERE analysis_key=?");
    const putAnalysis = db.prepare("UPDATE compiled_analyses SET indexed_units=?,status=?,indexed_at=? WHERE key=?");
    let seen = 0;
    let added = 0;
    let batch = 0;
    const cap = Number.isSafeInteger(options.batchUnits) && options.batchUnits! > 0
      ? options.batchUnits! : undefined;
    const pause = (): { ok: true; value: CompiledIndexResult } => {
      putJob.run(seen, "paused", new Date().toISOString(), key);
      putAnalysis.run(seen, "building", new Date().toISOString(), key);
      db.exec("COMMIT"); inTransaction = false;
      return { ok: true, value: { evidenceId: id, original: original.file, kind,
        indexedUnits: seen, complete: false, rebuilt } };
    };
    db.exec("BEGIN IMMEDIATE"); inTransaction = true;
    for await (const unit of parseCompiledUnits(output, kind, options.signal)) {
      seen++;
      if (seen <= committed) continue;
      putUnit.run(key, unit.key, unit.kind, unit.label, unit.coordinate,
        unit.startLine, unit.endLine, unit.bytes ?? null);
      for (const edge of unit.candidateEdges) putEdge.run(key, unit.key, edge.at, edge.opcode, edge.target);
      added++; batch++;
      if (options.signal?.aborted || cap !== undefined && added >= cap) return pause();
      if (batch >= 200) {
        putJob.run(seen, "building", new Date().toISOString(), key);
        db.exec("COMMIT"); inTransaction = false;
        await new Promise<void>((resolve) => setImmediate(resolve));
        db.exec("BEGIN IMMEDIATE"); inTransaction = true;
        batch = 0;
      }
    }
    if (seen < 1 || sha256File(output) !== outputSha ||
        !artifactHashMatches(root, original.file, original.sha256)) {
      throw new Error("no parseable units or original/output changed during indexing");
    }
    if (sections && sectionsSha) {
      try { recordNativeCoverage(db, key, sections, sectionsSha); }
      catch { /* Unit index remains a lead; unknown native ranges stay a blind spot. */ }
    }
    putJob.run(seen, "complete", new Date().toISOString(), key);
    putAnalysis.run(seen, "complete", new Date().toISOString(), key);
    db.exec("COMMIT"); inTransaction = false;
    try { fs.appendFileSync(path.join(secStateDir(root), "compiled-index-events.jsonl"),
      JSON.stringify({ at: nowIso(), evidenceId: id, original: original.file,
        originalSha256: original.sha256, outputSha256: outputSha, indexedUnits: seen }) + "\n"); }
    catch { /* Index is a cache; report will also rebuild on the next audit round. */ }
    return { ok: true, value: { evidenceId: id, original: original.file,
      kind, indexedUnits: seen, complete: true, rebuilt } };
  } catch (error) {
    if (inTransaction) { try { db.exec("ROLLBACK"); } catch { /* Disposable cache. */ } }
    if (error instanceof CompiledParseInterrupted) {
      const job = db.prepare("SELECT processed_units FROM compiled_index_jobs WHERE analysis_key=?")
        .get(key) as { processed_units: number } | undefined;
      if (job) {
        db.prepare("UPDATE compiled_index_jobs SET status='paused',updated_at=? WHERE analysis_key=?")
          .run(new Date().toISOString(), key);
        return { ok: true, value: { evidenceId: id, original: original.file, kind,
          indexedUnits: job.processed_units, complete: false, rebuilt } };
      }
    }
    return { ok: false, error: `index ${id} failed: ${String(error)}` };
  } finally {
    db.close();
    const round = loadSec(root).snapshot.loop?.round;
    if (round) recordRoundMetric(secStateDir(root), round, "compiled_index_ms", performance.now() - started);
  }
}

function current(root: string, row: { original_file: string; original_sha: string;
  output_file: string; output_sha: string; backend_path: string; backend_sha: string }): boolean {
  return artifactHashMatches(root, row.original_file, row.original_sha) &&
    sha256File(row.output_file) === row.output_sha && sha256File(row.backend_path) === row.backend_sha;
}

export function compiledAnalysisFor(root: string, id: string, runDir?: string): { original: string;
  sha256: string; kind: CompiledUnitKind; output: string; outputSha256: string;
  status: string; units: number } | undefined {
  let db: DatabaseSync;
  try { db = openDb(root); } catch { return undefined; }
  try {
    const row = db.prepare("SELECT * FROM compiled_analyses WHERE run_key=? AND evidence_id=? ORDER BY indexed_at DESC LIMIT 1")
      .get(runKey(root, runDir), id) as { original_file: string; original_sha: string; original_kind: CompiledUnitKind;
        output_file: string; output_sha: string; backend_path: string; backend_sha: string;
        status: string; indexed_units: number } | undefined;
    return row && current(root, row) ? { original: row.original_file,
      sha256: row.original_sha, kind: row.original_kind, output: row.output_file,
      outputSha256: row.output_sha,
      status: row.status, units: row.indexed_units } : undefined;
  } catch { return undefined; } finally { db.close(); }
}

export function compiledAnalysisForArtifact(root: string, file: string, sha256: string,
  runDir?: string): { evidenceId: string; units: number } | undefined {
  let db: DatabaseSync;
  try { db = openDb(root); } catch { return undefined; }
  try {
    const rows = db.prepare(`SELECT * FROM compiled_analyses WHERE run_key=? AND original_file=?
      AND original_sha=? AND status='complete' ORDER BY indexed_at DESC LIMIT 8`)
      .all(runKey(root, runDir), file, sha256) as Array<{ evidence_id: string;
        original_file: string; original_sha: string; output_file: string; output_sha: string;
        backend_path: string; backend_sha: string; indexed_units: number }>;
    const row = rows.find((item) => current(root, item));
    return row ? { evidenceId: row.evidence_id, units: row.indexed_units } : undefined;
  } catch { return undefined; } finally { db.close(); }
}

export interface NativeCoverage {
  executableBytes: number; mappedBytes: number; unclassifiedBytes: number;
  gapCount: number; gaps: Array<{ section: string; start: string; end: string; bytes: number }>;
}

export function nativeCoverageFor(root: string, id: string, runDir?: string): NativeCoverage | undefined {
  const analysis = compiledAnalysisFor(root, id, runDir);
  if (!analysis || analysis.status !== "complete" || !["elf", "pe"].includes(analysis.kind)) return undefined;
  let db: DatabaseSync;
  try { db = openDb(root); } catch { return undefined; }
  try {
    const row = db.prepare(`SELECT c.sections_path,c.sections_sha,c.executable_bytes,
      c.mapped_bytes,c.gap_count,c.gaps_json FROM compiled_native_coverage c
      JOIN compiled_analyses a ON a.key=c.analysis_key
      WHERE a.run_key=? AND a.evidence_id=? AND a.status='complete'`)
      .get(runKey(root, runDir), id) as { sections_path: string; sections_sha: string;
        executable_bytes: number; mapped_bytes: number; gap_count: number;
        gaps_json: string } | undefined;
    if (!row || sha256File(row.sections_path) !== row.sections_sha) return undefined;
    return { executableBytes: row.executable_bytes, mappedBytes: row.mapped_bytes,
      unclassifiedBytes: row.executable_bytes - row.mapped_bytes,
      gapCount: row.gap_count, gaps: JSON.parse(row.gaps_json) as NativeCoverage["gaps"] };
  } catch { return undefined; } finally { db.close(); }
}

export function queryCompiledUnits(root: string, query: string, limit = 20): CompiledUnitHit[] {
  let db: DatabaseSync;
  try { db = openDb(root); } catch { return []; }
  try {
    const rows = db.prepare(`SELECT a.evidence_id,a.original_file,a.original_sha,a.original_kind,
      a.output_file,a.output_sha,a.backend_path,a.backend_sha,
      u.unit_id,u.unit_kind,u.label,u.coordinate,u.start_line,u.end_line,u.byte_length,
      (SELECT count(*) FROM compiled_candidate_edges e WHERE e.analysis_key=u.analysis_key AND e.unit_id=u.unit_id) AS edges
      FROM compiled_units u JOIN compiled_analyses a ON a.key=u.analysis_key
      WHERE a.run_key=? AND a.status='complete' AND
      (instr(lower(u.label),lower(?))>0 OR instr(lower(u.coordinate),lower(?))>0 OR u.unit_id=?)
      LIMIT ?`).all(runKey(root), query, query, query,
      Math.min(200, Math.max(1, Math.floor(limit))) * 5) as Array<{
      evidence_id: string; original_file: string; original_sha: string; original_kind: CompiledUnitKind;
      output_file: string; output_sha: string; backend_path: string; backend_sha: string;
      unit_id: string; unit_kind: string; label: string; coordinate: string;
      start_line: number; end_line: number; byte_length?: number; edges: number }>;
    const good = new Map<string, boolean>();
    const out: CompiledUnitHit[] = [];
    for (const row of rows) {
      if (out.length >= limit) break;
      const key = `${row.evidence_id}\0${row.original_sha}\0${row.output_sha}`;
      if (!good.has(key)) good.set(key, current(root, row));
      if (!good.get(key)) continue;
      out.push({ evidenceId: row.evidence_id, original: row.original_file,
        originalSha256: row.original_sha, kind: row.original_kind, unitId: row.unit_id,
        unitKind: row.unit_kind, label: row.label, coordinate: row.coordinate,
        startLine: row.start_line, endLine: row.end_line,
        ...(row.byte_length ? { bytes: row.byte_length } : {}), candidateEdges: row.edges });
    }
    return out;
  } catch { return []; } finally { db.close(); }
}

export function queryCompiledEdges(root: string, query: string, limit = 20): Array<{
  evidenceId: string; unitId: string; from: string; at: string; opcode: string; target: string }> {
  let db: DatabaseSync;
  try { db = openDb(root); } catch { return []; }
  try {
    const rows = db.prepare(`SELECT a.evidence_id,a.original_file,a.original_sha,a.output_file,a.output_sha,
      a.backend_path,a.backend_sha,u.unit_id,u.label,e.at,e.opcode,e.target
      FROM compiled_candidate_edges e JOIN compiled_units u
      ON u.analysis_key=e.analysis_key AND u.unit_id=e.unit_id
      JOIN compiled_analyses a ON a.key=e.analysis_key
      WHERE a.run_key=? AND a.status='complete' AND
      (instr(lower(u.label),lower(?))>0 OR instr(lower(e.target),lower(?))>0)
      LIMIT ?`).all(runKey(root), query, query,
      Math.min(200, Math.max(1, Math.floor(limit))) * 5) as Array<{
      evidence_id: string; original_file: string; original_sha: string; output_file: string;
      output_sha: string; backend_path: string; backend_sha: string;
      unit_id: string; label: string; at: string; opcode: string; target: string }>;
    const good = new Map<string, boolean>();
    return rows.filter((row) => {
      const key = `${row.evidence_id}\0${row.original_sha}\0${row.output_sha}`;
      if (!good.has(key)) good.set(key, current(root, row));
      return good.get(key);
    }).slice(0, Math.min(200, Math.max(1, Math.floor(limit))))
      .map((row) => ({ evidenceId: row.evidence_id, unitId: row.unit_id,
        from: row.label, at: row.at, opcode: row.opcode, target: row.target }));
  } catch { return []; } finally { db.close(); }
}

export function compiledUnitFor(root: string, id: string, unitId: string, runDir?: string):
  { label: string; coordinate: string; startLine: number; endLine: number } | undefined {
  const analysis = compiledAnalysisFor(root, id, runDir);
  if (!analysis || analysis.status !== "complete") return undefined;
  let db: DatabaseSync;
  try { db = openDb(root); } catch { return undefined; }
  try {
    const row = db.prepare(`SELECT u.label,u.coordinate,u.start_line,u.end_line FROM compiled_units u
      JOIN compiled_analyses a ON a.key=u.analysis_key WHERE a.run_key=?
      AND a.evidence_id=? AND a.status='complete' AND u.unit_id=?`)
      .get(runKey(root, runDir), id, unitId) as { label: string; coordinate: string;
        start_line: number; end_line: number } | undefined;
    return row ? { label: row.label, coordinate: row.coordinate,
      startLine: row.start_line, endLine: row.end_line } : undefined;
  } catch { return undefined; } finally { db.close(); }
}

/** A bounded excerpt from generated analysis, or a fresh native function disassembly E-id. */
export async function inspectCompiledUnit(root: string, id: string, unitId: string,
  signal?: AbortSignal): Promise<{ ok: true; text: string; executionId?: string } | { ok: false; error: string }> {
  const analysis = compiledAnalysisFor(root, id);
  if (!analysis || analysis.status !== "complete") return { ok: false, error: `${id} has no current complete unit index` };
  const hit = compiledUnitFor(root, id, unitId);
  if (!hit) return { ok: false, error: `${unitId} is not in this analysis` };
  const recordInspection = (shown: string, executionId?: string): void => {
    const refreshed = compiledAnalysisFor(root, id);
    if (!refreshed || refreshed.sha256 !== analysis.sha256 || refreshed.output !== analysis.output) return;
    const outputSha256 = sha256File(analysis.output);
    if (!outputSha256) return;
    const item: CompiledUnitInspection = { at: nowIso(), analysisId: id, unitId,
      originalSha256: analysis.sha256, outputSha256,
      textSha256: createHash("sha256").update(shown).digest("hex"),
      ...(executionId ? { executionId } : {}) };
    fs.appendFileSync(compiledInspectionLogPath(root), JSON.stringify(item) + "\n");
  };
  if (analysis.kind === "elf" || analysis.kind === "pe") {
    const backend = loadToolCatalog().tools.find((tool) => tool.id === "radare2" && tool.available);
    if (!backend?.resolvedPath) return { ok: false, error: "radare2 unavailable for bounded function inspection" };
    const result = await runExecution(root, { program: backend.resolvedPath,
      args: ["-2", "-q", "-e", "scr.color=0", "-c", `aaa;pdf @ ${hit.coordinate}`, analysis.original],
      purpose: "inspect", workspace: "artifact", inputFiles: [analysis.original], signal });
    if (!result.ok) return result;
    if (result.value.exitCode === 0 && !result.value.outputTruncated && result.value.outputFile) {
      recordInspection(fs.readFileSync(result.value.outputFile, "utf8"), result.value.id);
    }
    return result.value.exitCode === 0 ? { ok: true,
      text: result.value.output + (result.value.outputTruncated
        ? `\nOutput was truncated; inspect ${result.value.outputFile} and keep unresolved instructions as a gap.` : ""),
      executionId: result.value.id }
      : { ok: false, error: `${result.value.id} function inspection failed` };
  }
  const lines = readline.createInterface({ input: fs.createReadStream(analysis.output), crlfDelay: Infinity });
  let at = 0;
  let text = "";
  let truncated = false;
  for await (const line of lines) {
    at++;
    if (at < hit.startLine) continue;
    if (at > hit.endLine) break;
    if (text.length + line.length + 1 > 20_000) { truncated = true; break; }
    text += line + "\n";
  }
  if (!truncated) recordInspection(text);
  return { ok: true, text: text + (truncated ? "\nUnit excerpt truncated; review remains unresolved." : "") };
}
