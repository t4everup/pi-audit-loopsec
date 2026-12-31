/** Regenerable project-local search index for original-bound decompiler output. */
import * as fs from "node:fs";
import * as path from "node:path";
import { createHash } from "node:crypto";
import * as readline from "node:readline";
import { DatabaseSync } from "node:sqlite";

import { executionArtifactManifestCurrent, uniqueExecution, type ExecutionRecord } from "./execution.js";
import { sha256File } from "./fileHash.js";
import { secBaseDir, secStateDir } from "./store.js";
import { openProjectDb, projectDbPath } from "./projectDb.js";
import { recordRoundMetric } from "./runProjection.js";
import { artifactHashMatches, readTargetManifest, type TargetArtifact } from "./targetManifest.js";
import { loadToolCatalog } from "./toolCatalog.js";
import { readBinaryVerifications } from "./binaryPathVerifier.js";
import { linkVerificationCurrent, readLinkVerifications } from "./artifactLinks.js";
import { archiveCoverageCurrent } from "./archiveCoverage.js";
import { jvmVerificationCurrent, readJvmVerifications } from "./jvmVerifier.js";
import { currentCompiledHops } from "./compiledHopVerifier.js";

export interface ArtifactIndexHit {
  evidenceId: string;
  originalFile: string;
  originalSha256: string;
  derivedFile: string;
  derivedSha256: string;
  line: number;
  excerpt: string;
}

export interface ArtifactGraphHit {
  status: "symbol" | "candidate" | "verified";
  evidenceId: string;
  originalSha256: string;
  description: string;
  derivedFile?: string;
  line?: number;
  endLine?: number;
}

export function artifactIndexPath(projectRoot: string): string {
  return projectDbPath(projectRoot);
}

function openIndex(projectRoot: string): DatabaseSync {
  const db = openProjectDb(projectRoot);
  try {
  db.exec(`
    CREATE TABLE IF NOT EXISTS analyses (
      key TEXT PRIMARY KEY, evidence_id TEXT NOT NULL, original_file TEXT NOT NULL,
      original_sha TEXT NOT NULL, original_kind TEXT NOT NULL, tool_sha TEXT NOT NULL,
      manifest_path TEXT NOT NULL, manifest_sha TEXT NOT NULL, generated_root TEXT NOT NULL,
      derived_count INTEGER NOT NULL, source_count INTEGER NOT NULL, indexed_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS analyses_original ON analyses(original_sha);
    CREATE TABLE IF NOT EXISTS index_jobs (
      analysis_key TEXT PRIMARY KEY, evidence_id TEXT NOT NULL, manifest_sha TEXT NOT NULL,
      original_sha TEXT NOT NULL, processed_files INTEGER NOT NULL,
      processed_sources INTEGER NOT NULL, indexed_chunks INTEGER NOT NULL,
      status TEXT NOT NULL, updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS archive_coverage (
      analysis_key TEXT PRIMARY KEY, class_count INTEGER NOT NULL, mapped INTEGER NOT NULL,
      unmapped INTEGER NOT NULL, ledger_path TEXT NOT NULL, ledger_sha TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS derived_files (
      analysis_key TEXT NOT NULL, relative_file TEXT NOT NULL, sha256 TEXT NOT NULL,
      bytes INTEGER NOT NULL, source INTEGER NOT NULL,
      PRIMARY KEY (analysis_key, relative_file)
    );
    CREATE TABLE IF NOT EXISTS source_chunks (
      id INTEGER PRIMARY KEY, analysis_key TEXT NOT NULL, relative_file TEXT NOT NULL,
      start_line INTEGER NOT NULL, line_count INTEGER NOT NULL, body_sha TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS source_chunks_analysis ON source_chunks(analysis_key);
    CREATE TABLE IF NOT EXISTS symbols (
      analysis_key TEXT NOT NULL, relative_file TEXT NOT NULL, line INTEGER NOT NULL,
      end_line INTEGER, range_basis TEXT NOT NULL, kind TEXT NOT NULL,
      name TEXT NOT NULL, signature TEXT NOT NULL,
      original_sha TEXT NOT NULL, evidence_id TEXT NOT NULL,
      PRIMARY KEY(analysis_key,relative_file,line,kind,name)
    );
    CREATE INDEX IF NOT EXISTS symbols_name ON symbols(name,kind,original_sha);
    CREATE TABLE IF NOT EXISTS candidate_edges (
      analysis_key TEXT NOT NULL, relative_file TEXT NOT NULL, line INTEGER NOT NULL,
      from_symbol TEXT NOT NULL, callee_name TEXT NOT NULL,
      original_sha TEXT NOT NULL, evidence_id TEXT NOT NULL,
      PRIMARY KEY(analysis_key,relative_file,line,from_symbol,callee_name)
    );
    CREATE INDEX IF NOT EXISTS candidate_edges_callee ON candidate_edges(callee_name,original_sha);
    CREATE INDEX IF NOT EXISTS candidate_edges_from ON candidate_edges(from_symbol,original_sha);
    CREATE TABLE IF NOT EXISTS verified_edges (
      run_key TEXT NOT NULL, evidence_id TEXT NOT NULL, hop INTEGER NOT NULL, kind TEXT NOT NULL,
      from_file TEXT NOT NULL, from_sha TEXT NOT NULL, from_coordinate TEXT NOT NULL,
      to_file TEXT NOT NULL, to_sha TEXT NOT NULL, to_coordinate TEXT NOT NULL,
      checked_at TEXT NOT NULL, PRIMARY KEY(run_key,evidence_id,hop)
    );
    CREATE INDEX IF NOT EXISTS verified_edges_from ON verified_edges(from_file,from_coordinate);
    CREATE INDEX IF NOT EXISTS verified_edges_to ON verified_edges(to_file,to_coordinate);
  `);
  // SQLite is a disposable cache. Old FTS5 rows duplicated whole source chunks;
  // migrate to a contentless index and rebuild search rows from E-id manifests on demand.
  const version = Number((db.prepare("PRAGMA user_version").get() as { user_version?: number }).user_version ?? 0);
  if (version < 2) {
    db.exec("BEGIN IMMEDIATE");
    try {
      const lockedVersion = Number((db.prepare("PRAGMA user_version").get() as { user_version?: number }).user_version ?? 0);
      if (lockedVersion < 2) {
        const oldFts = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='source_fts'").get();
        if (oldFts) db.exec("DROP TABLE source_fts");
        db.exec(`DELETE FROM analyses; DELETE FROM derived_files; DELETE FROM symbols;
          DELETE FROM candidate_edges; DELETE FROM index_jobs; DELETE FROM archive_coverage;
          DELETE FROM source_chunks;`);
        db.exec("CREATE VIRTUAL TABLE source_fts USING fts5(body, content='', contentless_delete=1)");
        db.exec("PRAGMA user_version=2");
      }
      db.exec("COMMIT");
    } catch (error) { db.exec("ROLLBACK"); throw error; }
  }
  db.exec("CREATE VIRTUAL TABLE IF NOT EXISTS source_fts USING fts5(body, content='', contentless_delete=1)");
  return db;
  } catch (error) { db.close(); throw error; }
}

function originalForExecution(projectRoot: string, run: ExecutionRecord): TargetArtifact | undefined {
  const matches = readTargetManifest(projectRoot)?.artifacts.filter((artifact) =>
    ["jar", "war", "apk"].includes(artifact.kind) && artifact.sha256 &&
    run.inputHashes.some((input) => input.file === artifact.file && input.sha256 === artifact.sha256)) ?? [];
  return matches.length === 1 ? matches[0] : undefined;
}

function analysisKey(run: ExecutionRecord): string {
  return createHash("sha256").update(`${run.artifactManifestPath}\0${run.artifactManifestSha256}`).digest("hex");
}

function sourceLike(file: string): boolean { return /\.(?:java|kt|smali|json)$/i.test(file); }

class IndexInterrupted extends Error {}

function dropAnalysis(db: DatabaseSync, key: string): void {
  db.prepare("DELETE FROM source_fts WHERE rowid IN (SELECT id FROM source_chunks WHERE analysis_key=?)").run(key);
  for (const table of ["source_chunks", "derived_files", "symbols", "candidate_edges",
    "archive_coverage", "analyses", "index_jobs"] as const) {
    db.prepare(`DELETE FROM ${table} WHERE ${table === "index_jobs" ? "analysis_key" :
      table === "analyses" ? "key" : "analysis_key"}=?`).run(key);
  }
}

/** Index one E-id. The JSONL E record and generated-file manifest remain the evidence of record. */
export async function indexExecutionArtifacts(projectRoot: string, id: string, round = 0,
  options: { signal?: AbortSignal; maxFilesPerCall?: number } = {}): Promise<
  { ok: true; evidenceId: string; original: string; files: number; sourceFiles: number;
    chunks: number; rebuilt: boolean; complete: boolean; totalFiles: number } |
  { ok: false; error: string }> {
  const run = uniqueExecution(projectRoot, id);
  if (!run || run.source !== "sec_exec" || run.exitCode !== 0 || !run.programSha256 ||
      !executionArtifactManifestCurrent(projectRoot, run)) {
    return { ok: false, error: `${id} needs a successful, current E-id with a complete generated-file manifest` };
  }
  const original = originalForExecution(projectRoot, run);
  if (!original?.sha256 || !artifactHashMatches(projectRoot, original.file, original.sha256)) {
    return { ok: false, error: `${id} must bind exactly one current original JAR/WAR/APK from sec_target` };
  }
  if ((original.kind === "jar" || original.kind === "war") &&
      (!archiveCoverageCurrent(projectRoot, run.archiveCoverage) ||
        run.archiveCoverage?.originalSha256 !== original.sha256 ||
        run.archiveCoverage?.outputManifestSha256 !== run.artifactManifestSha256)) {
    return { ok: false, error: `${id} needs a current original-bound class coverage ledger` };
  }
  const originalPath = path.resolve(projectRoot, original.file);
  const analyzer = loadToolCatalog().tools.some((tool) => tool.available && tool.resolvedPath === run.resolvedProgram &&
    tool.mode === "static" && tool.analysisRole === "primary" &&
    tool.artifactKinds.includes(original.kind) && tool.capabilities.includes("bytecode.decompile") &&
    run.args.some((arg) => !arg.startsWith("-") && path.resolve(run.cwd, arg) === originalPath ||
      (tool.inputOptions ?? []).some((option) => arg.startsWith(`${option}=`) &&
        path.resolve(run.cwd, arg.slice(option.length + 1)) === originalPath)));
  if (!analyzer || run.purpose !== "decompile" || run.args.some((arg) =>
      arg === "--single-class" || arg.startsWith("--single-class=") ||
      arg === "--single-class-output" || arg.startsWith("--single-class-output="))) {
    return { ok: false, error: `${id} needs a registered full-archive decompiler that actually names the original input` };
  }
  const generatedRoot = fs.realpathSync(run.cwd);
  const base = fs.realpathSync(secBaseDir(projectRoot));
  const relativeRoot = path.relative(base, generatedRoot);
  if (relativeRoot === ".." || relativeRoot.startsWith(`..${path.sep}`) || path.isAbsolute(relativeRoot)) {
    return { ok: false, error: "generated files must remain under the project goalsec directory" };
  }
  const key = analysisKey(run);
  const started = performance.now();
  let db: DatabaseSync;
  try { db = openIndex(projectRoot); }
  catch (error) { return { ok: false, error: `SQLite index unavailable: ${String(error)}` }; }
  try {
    const existing = db.prepare("SELECT key FROM analyses WHERE key=?").get(key);
    const priorJob = db.prepare("SELECT * FROM index_jobs WHERE analysis_key=?").get(key) as {
      manifest_sha: string; original_sha: string; processed_files: number;
      processed_sources: number; indexed_chunks: number; status: string } | undefined;
    const resume = Boolean(!existing && priorJob && priorJob.status !== "complete" &&
      priorJob.manifest_sha === run.artifactManifestSha256 && priorJob.original_sha === original.sha256 &&
      priorJob.processed_files >= 0 && priorJob.processed_files <= (run.artifactFileCount ?? 0));
    if (!resume) {
      db.exec("BEGIN IMMEDIATE");
      dropAnalysis(db, key);
      db.prepare(`INSERT OR REPLACE INTO index_jobs VALUES(?,?,?,?,0,0,0,'building',?)`)
        .run(key, id, run.artifactManifestSha256!, original.sha256, new Date().toISOString());
      db.exec("COMMIT");
    } else {
      const staged = db.prepare("SELECT relative_file,sha256 FROM derived_files WHERE analysis_key=?")
        .all(key) as Array<{ relative_file: string; sha256: string }>;
      const stagedSources = db.prepare("SELECT count(*) AS n FROM derived_files WHERE analysis_key=? AND source=1")
        .get(key) as { n: number };
      const stagedChunks = db.prepare("SELECT count(*) AS n FROM source_chunks WHERE analysis_key=?")
        .get(key) as { n: number };
      if (staged.length !== priorJob!.processed_files || stagedSources.n !== priorJob!.processed_sources ||
          stagedChunks.n !== priorJob!.indexed_chunks || staged.some((item) => {
        try {
          const file = fs.realpathSync(path.resolve(generatedRoot, item.relative_file));
          return path.relative(generatedRoot, file).split(path.sep).join("/") !== item.relative_file ||
            sha256File(file) !== item.sha256;
        } catch { return true; }
      })) return { ok: false, error: `${id} staged output changed; rerun the decompiler before resuming the index` };
    }
    const insertFile = db.prepare("INSERT INTO derived_files VALUES(?,?,?,?,?)");
    const insertChunk = db.prepare("INSERT INTO source_chunks(analysis_key,relative_file,start_line,line_count,body_sha) VALUES(?,?,?,?,?)");
    const insertText = db.prepare("INSERT INTO source_fts(rowid,body) VALUES(?,?)");
    const putChunk = (relativeFile: string, startLine: number, body: string): void => {
      const lines = body.split("\n").length - 1;
      const row = insertChunk.run(key, relativeFile, startLine, lines,
        createHash("sha256").update(body).digest("hex"));
      insertText.run(Number(row.lastInsertRowid), body);
      chunks++;
    };
    const insertSymbol = db.prepare("INSERT OR IGNORE INTO symbols VALUES(?,?,?,?,?,?,?,?,?,?)");
    const updateSymbolRange = db.prepare(`UPDATE symbols SET end_line=?,range_basis='next-declaration-approx'
      WHERE analysis_key=? AND relative_file=? AND line=? AND kind=? AND name=?`);
    const insertEdge = db.prepare("INSERT OR IGNORE INTO candidate_edges VALUES(?,?,?,?,?,?,?)");
    const insertState = db.prepare(`INSERT INTO file_state
      (relative_path,sha256,bytes,mtime_ms,ctime_ms,device,inode,kind,original_sha,validated_at)
      VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(relative_path) DO UPDATE SET sha256=excluded.sha256,
      bytes=excluded.bytes,mtime_ms=excluded.mtime_ms,ctime_ms=excluded.ctime_ms,
      device=excluded.device,inode=excluded.inode,kind=excluded.kind,
      original_sha=excluded.original_sha,validated_at=excluded.validated_at`);
    let files = resume ? priorJob!.processed_files : 0;
    let sourceFiles = resume ? priorJob!.processed_sources : 0;
    let chunks = resume ? priorJob!.indexed_chunks : 0;
    let seen = 0;
    let thisCall = 0;
    let batch = 0;
    let batchStarted = performance.now();
    const updateJob = db.prepare(`UPDATE index_jobs SET processed_files=?,processed_sources=?,
      indexed_chunks=?,status=?,updated_at=? WHERE analysis_key=?`);
    const pause = (): { ok: true; evidenceId: string; original: string; files: number;
      sourceFiles: number; chunks: number; rebuilt: boolean; complete: boolean; totalFiles: number } => {
      updateJob.run(files, sourceFiles, chunks, "paused", new Date().toISOString(), key);
      db.exec("COMMIT");
      return { ok: true, evidenceId: id, original: original.file, files, sourceFiles, chunks,
        rebuilt: Boolean(existing), complete: false, totalFiles: run.artifactFileCount ?? 0 };
    };
    const maxPerCall = Number.isFinite(options.maxFilesPerCall) && (options.maxFilesPerCall ?? 0) > 0
      ? Math.max(1, Math.floor(options.maxFilesPerCall!)) : undefined;
    const checkpointFile = async (): Promise<ReturnType<typeof pause> | undefined> => {
      thisCall++; batch++;
      if (options.signal?.aborted || maxPerCall !== undefined && thisCall >= maxPerCall &&
          files < (run.artifactFileCount ?? 0)) return pause();
      if (batch >= 200 || performance.now() - batchStarted >= 1000) {
        updateJob.run(files, sourceFiles, chunks, "building", new Date().toISOString(), key);
        db.exec("COMMIT");
        await new Promise<void>((resolve) => setImmediate(resolve));
        db.exec("BEGIN IMMEDIATE");
        batch = 0;
        batchStarted = performance.now();
      }
      return undefined;
    };
    db.exec("BEGIN IMMEDIATE");
    const lines = readline.createInterface({ input: fs.createReadStream(run.artifactManifestPath!), crlfDelay: Infinity });
    for await (const line of lines) {
      if (!line.trim()) continue;
      seen++;
      if (seen <= files) continue;
      if (options.signal?.aborted) return pause();
      const item = JSON.parse(line) as { file?: string; sha256?: string; bytes?: number };
      if (!item.file || !item.sha256 || !/^[a-f0-9]{64}$/.test(item.sha256) ||
          !Number.isSafeInteger(item.bytes) || item.bytes! < 0) throw new Error("invalid generated-file manifest entry");
      const absolute = fs.realpathSync(path.resolve(generatedRoot, item.file));
      const relative = path.relative(generatedRoot, absolute);
      if (relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative) ||
          relative.split(path.sep).join("/") !== item.file || sha256File(absolute) !== item.sha256) {
        throw new Error(`generated file changed or escaped its workspace: ${item.file}`);
      }
      const source = sourceLike(item.file);
      insertFile.run(key, item.file, item.sha256, item.bytes!, source ? 1 : 0);
      const stat = fs.statSync(absolute);
      insertState.run(path.relative(projectRoot, absolute).split(path.sep).join("/"), item.sha256,
        stat.size, stat.mtimeMs, stat.ctimeMs, String(stat.dev), String(stat.ino),
        source ? "derived-source" : "derived-resource", original.sha256, new Date().toISOString());
      files++;
      if (!source) {
        const stopped = await checkpointFile();
        if (stopped) return stopped;
        continue;
      }
      sourceFiles++;
      const sourceLines = readline.createInterface({ input: fs.createReadStream(absolute), crlfDelay: Infinity });
      let start = 1;
      let current = 0;
      let body = "";
      let currentClass = path.basename(item.file).replace(/\.[^.]+$/, "");
      let currentMethod = "";
      const sourceSymbols: Array<{ line: number; kind: "class" | "method"; name: string }> = [];
      const classPattern = /\b(?:class|interface|enum|record)\s+([A-Za-z_$][\w$]*)\b/;
      const methodPattern = /^\s*(?:(?:public|private|protected|static|final|abstract|synchronized|native|default|strictfp)\s+)+(?:[\w.$<>?,\[\]]+\s+)+([A-Za-z_$][\w$]*)\s*\(/;
      const calls = /\b([A-Za-z_$][\w$]*)\s*\(/g;
      const control = new Set(["if", "for", "while", "switch", "catch", "return", "throw", "new", "super", "this", "synchronized"]);
      for await (const sourceLine of sourceLines) {
        if (options.signal?.aborted) throw new IndexInterrupted();
        current++;
        const classMatch = classPattern.exec(sourceLine);
        if (classMatch) {
          currentClass = classMatch[1]!;
          currentMethod = "";
          insertSymbol.run(key, item.file, current, null, "next-declaration-approx", "class", currentClass,
            sourceLine.trim().slice(0, 500), original.sha256, id);
          sourceSymbols.push({ line: current, kind: "class", name: currentClass });
        }
        const methodMatch = methodPattern.exec(sourceLine);
        if (methodMatch) {
          currentMethod = methodMatch[1]!;
          insertSymbol.run(key, item.file, current, null, "next-declaration-approx", "method", currentMethod,
            sourceLine.trim().slice(0, 500), original.sha256, id);
          sourceSymbols.push({ line: current, kind: "method", name: currentMethod });
        }
        if (currentMethod && /\.(?:java|kt|smali)$/i.test(item.file)) {
          for (const call of sourceLine.matchAll(calls)) {
            const callee = call[1]!;
            if (control.has(callee) || methodMatch?.[1] === callee) continue;
            insertEdge.run(key, item.file, current, `${currentClass}.${currentMethod}`,
              callee, original.sha256, id);
          }
        }
        if (!body) start = current;
        body += sourceLine + "\n";
        if (body.length >= 8_192) {
          putChunk(item.file, start, body);
          body = "";
        }
      }
      if (body) putChunk(item.file, start, body);
      for (const [index, symbol] of sourceSymbols.entries()) {
        const next = sourceSymbols.slice(index + 1).find((item) => symbol.kind === "method" || item.kind === "class");
        updateSymbolRange.run(Math.max(symbol.line, (next?.line ?? current + 1) - 1), key, item.file,
          symbol.line, symbol.kind, symbol.name);
      }
      const stopped = await checkpointFile();
      if (stopped) return stopped;
    }
    if (seen !== run.artifactFileCount || files !== run.artifactFileCount ||
        sourceFiles !== run.artifactSourceCount ||
        !executionArtifactManifestCurrent(projectRoot, run) ||
        !artifactHashMatches(projectRoot, original.file, original.sha256)) {
      throw new Error("original or generated manifest changed during indexing");
    }
    db.prepare("INSERT INTO analyses VALUES(?,?,?,?,?,?,?,?,?,?,?,?)").run(key, id, original.file,
      original.sha256, original.kind, run.programSha256, run.artifactManifestPath!,
      run.artifactManifestSha256!, generatedRoot, files, sourceFiles, new Date().toISOString());
    if (run.archiveCoverage) db.prepare("INSERT OR REPLACE INTO archive_coverage VALUES(?,?,?,?,?,?)")
      .run(key, run.archiveCoverage.classCount, run.archiveCoverage.mapped,
        run.archiveCoverage.unmapped, run.archiveCoverage.ledgerPath, run.archiveCoverage.ledgerSha256);
    updateJob.run(files, sourceFiles, chunks, "complete", new Date().toISOString(), key);
    db.exec("COMMIT");
    return { ok: true, evidenceId: id, original: original.file, files, sourceFiles, chunks,
      rebuilt: Boolean(existing), complete: true, totalFiles: files };
  } catch (error) {
    try { db.exec("ROLLBACK"); } catch { /* No transaction to roll back. */ }
    if (error instanceof IndexInterrupted) {
      const job = db.prepare("SELECT processed_files,processed_sources,indexed_chunks FROM index_jobs WHERE analysis_key=?")
        .get(key) as { processed_files: number; processed_sources: number; indexed_chunks: number } | undefined;
      if (job) {
        db.prepare("UPDATE index_jobs SET status='paused',updated_at=? WHERE analysis_key=?")
          .run(new Date().toISOString(), key);
        return { ok: true, evidenceId: id, original: original.file, files: job.processed_files,
          sourceFiles: job.processed_sources, chunks: job.indexed_chunks, rebuilt: false,
          complete: false, totalFiles: run.artifactFileCount ?? 0 };
      }
    }
    return { ok: false, error: `index ${id} failed: ${String(error)}` };
  } finally {
    db.close();
    if (round > 0) recordRoundMetric(secStateDir(projectRoot), round,
      "artifact_index_ms", performance.now() - started);
  }
}

/** Query current originals and current generated files only; stale rows remain a cache miss. */
function currentChunkExcerpt(file: string, startLine: number, lineCount: number, expectedSha: string): string | undefined {
  if (!expectedSha) return "";
  try {
    if (fs.statSync(file).size > 20_000_000) return "";
    const lines = fs.readFileSync(file, "utf8").split(/\r?\n/);
    const body = lines.slice(startLine - 1, startLine - 1 + lineCount).map((line) => line + "\n").join("");
    if (createHash("sha256").update(body).digest("hex") !== expectedSha) return undefined;
    return body.slice(0, 500).trim();
  } catch { return undefined; }
}

export function queryArtifactIndex(projectRoot: string, query: string, limit = 20): ArtifactIndexHit[] {
  if (!query.trim() || !fs.existsSync(artifactIndexPath(projectRoot))) return [];
  let db: DatabaseSync;
  try { db = openIndex(projectRoot); } catch { return []; }
  try {
    const terms = query.match(/[\p{L}\p{N}_]+/gu) ?? [];
    const match = terms.map((term) => `"${term.replaceAll('"', '""')}"`).join(" AND ");
    const bounded = Math.min(100, Math.max(1, Math.floor(limit)));
    type Row = { evidence_id: string; original_file: string; original_sha: string;
      generated_root: string; relative_file: string; sha256: string;
      start_line: number; line_count: number; body_sha: string };
    const rows = match ? db.prepare(`SELECT a.evidence_id,a.original_file,a.original_sha,a.generated_root,
      c.relative_file,d.sha256,c.start_line,c.line_count,c.body_sha FROM source_fts f
      JOIN source_chunks c ON c.id=f.rowid JOIN analyses a ON a.key=c.analysis_key JOIN derived_files d
      ON d.analysis_key=c.analysis_key AND d.relative_file=c.relative_file
      WHERE source_fts MATCH ? LIMIT ?`).all(match, bounded * 8) as Row[] : [];
    const pathRows = rows.length < bounded ? db.prepare(`SELECT a.evidence_id,a.original_file,a.original_sha,
      a.generated_root,d.relative_file,d.sha256,1 AS start_line,1 AS line_count,'' AS body_sha FROM derived_files d
      JOIN analyses a ON a.key=d.analysis_key WHERE instr(d.relative_file,?)>0 LIMIT ?`)
      .all(query, bounded * 4) as Row[] : [];
    const hits: ArtifactIndexHit[] = [];
    const seen = new Set<string>();
    const base = fs.realpathSync(secBaseDir(projectRoot));
    for (const row of [...rows, ...pathRows]) {
      if (hits.length >= bounded) break;
      let absolute: string;
      try {
        const generatedRoot = fs.realpathSync(row.generated_root);
        const rootRelative = path.relative(base, generatedRoot);
        if (rootRelative === ".." || rootRelative.startsWith(`..${path.sep}`) || path.isAbsolute(rootRelative)) continue;
        absolute = fs.realpathSync(path.resolve(generatedRoot, row.relative_file));
        const fileRelative = path.relative(generatedRoot, absolute);
        if (fileRelative === ".." || fileRelative.startsWith(`..${path.sep}`) || path.isAbsolute(fileRelative) ||
            fileRelative.split(path.sep).join("/") !== row.relative_file) continue;
      } catch { continue; }
      const id = `${row.evidence_id}\0${absolute}\0${row.start_line}`;
      if (seen.has(id) || !artifactHashMatches(projectRoot, row.original_file, row.original_sha) ||
          sha256File(absolute) !== row.sha256) continue;
      const excerpt = currentChunkExcerpt(absolute, row.start_line, row.line_count, row.body_sha);
      if (excerpt === undefined) continue;
      seen.add(id);
      hits.push({ evidenceId: row.evidence_id, originalFile: row.original_file,
        originalSha256: row.original_sha, derivedFile: absolute, derivedSha256: row.sha256,
        line: row.start_line, excerpt });
    }
    return hits;
  } catch { return []; }
  finally { db.close(); }
}

/** Copy current independently supported B/L edges into a separate graph lane. */
export function syncVerifiedArtifactEdges(projectRoot: string): number {
  const runKey = path.relative(secBaseDir(projectRoot), secStateDir(projectRoot)).split(path.sep).join("/") || ".";
  let db: DatabaseSync;
  try { db = openIndex(projectRoot); } catch { return 0; }
  let count = 0;
  try {
    db.exec("BEGIN IMMEDIATE");
    db.prepare("DELETE FROM verified_edges WHERE run_key=?").run(runKey);
    const put = db.prepare("INSERT OR REPLACE INTO verified_edges VALUES(?,?,?,?,?,?,?,?,?,?,?)");
    for (const proof of readBinaryVerifications(projectRoot)) {
      if (!proof.id || proof.status !== "supported" ||
          !artifactHashMatches(projectRoot, proof.claim.file, proof.claim.sha256)) continue;
      for (const [index, call] of proof.claim.calls.entries()) {
        put.run(runKey, proof.id, index + 1, "binary-direct-rdi", proof.claim.file,
          proof.claim.sha256, call.at, proof.claim.file, proof.claim.sha256, call.target, proof.at);
        count++;
      }
    }
    for (const proof of readLinkVerifications(projectRoot)) {
      if (proof.status !== "supported" || !linkVerificationCurrent(projectRoot, proof)) continue;
      const from = proof.claim.from;
      const to = proof.claim.to;
      put.run(runKey, proof.id, 1, proof.claim.kind, from.file, from.sha256,
        from.kind === "source" ? String(from.line) : from.address,
        to.file, to.sha256, to.address, proof.at);
      count++;
    }
    const jvmProofs = readJvmVerifications(projectRoot);
    const jvmIds = new Map<string, number>();
    for (const proof of jvmProofs) jvmIds.set(proof.id, (jvmIds.get(proof.id) ?? 0) + 1);
    for (const proof of jvmProofs) {
      if (jvmIds.get(proof.id) !== 1 || !jvmVerificationCurrent(projectRoot, proof)) continue;
      const from = `${proof.claim.from.className}.${proof.claim.from.method}${proof.claim.from.descriptor}@${proof.observed?.at ?? proof.claim.at ?? "?"}`;
      const to = `${proof.claim.to.className}.${proof.claim.to.method}${proof.claim.to.descriptor}`;
      put.run(runKey, proof.id, 1, "jvm-symbolic-invoke", proof.claim.file, proof.claim.sha256,
        from, proof.claim.file, proof.claim.sha256, to, proof.at);
      count++;
    }
    for (const proof of currentCompiledHops(projectRoot)) {
      put.run(runKey, proof.id, 1, proof.scope, proof.claim.file, proof.claim.sha256,
        `${proof.claim.from}@${proof.claim.at}`, proof.claim.file, proof.claim.sha256,
        proof.claim.to, proof.at);
      count++;
    }
    db.exec("COMMIT");
    return count;
  } catch {
    try { db.exec("ROLLBACK"); } catch { /* Search cache only. */ }
    return 0;
  } finally { db.close(); }
}

/** Candidate calls are lexical leads; verified B/L edges are returned separately. */
export function queryArtifactGraph(projectRoot: string, query: string,
  mode: "symbol" | "candidate" | "verified", limit = 20): ArtifactGraphHit[] {
  if (!fs.existsSync(artifactIndexPath(projectRoot))) return [];
  let db: DatabaseSync;
  try { db = openIndex(projectRoot); } catch { return []; }
  try {
    const bounded = Math.min(100, Math.max(1, Math.floor(limit)));
    if (mode === "verified") {
      type Row = { evidence_id: string; kind: string; from_file: string; from_sha: string;
        from_coordinate: string; to_file: string; to_sha: string; to_coordinate: string };
      const rows = db.prepare(`SELECT evidence_id,kind,from_file,from_sha,from_coordinate,
        to_file,to_sha,to_coordinate FROM verified_edges WHERE
        ?='' OR instr(lower(from_file||' '||from_coordinate||' '||to_file||' '||to_coordinate),lower(?))>0
        LIMIT ?`).all(query, query, bounded * 4) as Row[];
      return rows.filter((row) => artifactHashMatches(projectRoot, row.from_file, row.from_sha) &&
        artifactHashMatches(projectRoot, row.to_file, row.to_sha)).slice(0, bounded).map((row) => ({
        status: "verified" as const, evidenceId: row.evidence_id, originalSha256: row.from_sha,
        description: `${row.kind}: ${row.from_file}@${row.from_coordinate} → ${row.to_file}@${row.to_coordinate}`,
      }));
    }
    type Row = { evidence_id: string; original_sha: string; original_file: string; generated_root: string;
      relative_file: string; sha256: string; line: number; end_line?: number;
      kind?: string; name?: string; signature?: string; from_symbol?: string; callee_name?: string };
    const rows = mode === "symbol"
      ? db.prepare(`SELECT s.evidence_id,s.original_sha,a.original_file,a.generated_root,s.relative_file,d.sha256,
        s.line,s.end_line,s.kind,s.name,s.signature FROM symbols s JOIN analyses a ON a.key=s.analysis_key
        JOIN derived_files d ON d.analysis_key=s.analysis_key AND d.relative_file=s.relative_file
        WHERE instr(lower(s.name),lower(?))>0 LIMIT ?`).all(query, bounded * 4) as Row[]
      : db.prepare(`SELECT e.evidence_id,e.original_sha,a.original_file,a.generated_root,e.relative_file,d.sha256,
        e.line,e.from_symbol,e.callee_name FROM candidate_edges e JOIN analyses a ON a.key=e.analysis_key
        JOIN derived_files d ON d.analysis_key=e.analysis_key AND d.relative_file=e.relative_file
        WHERE instr(lower(e.from_symbol),lower(?))>0 OR instr(lower(e.callee_name),lower(?))>0
        LIMIT ?`).all(query, query, bounded * 4) as Row[];
    const hits: ArtifactGraphHit[] = [];
    const base = fs.realpathSync(secBaseDir(projectRoot));
    for (const row of rows) {
      if (hits.length >= bounded) break;
      let derived: string;
      try {
        const root = fs.realpathSync(row.generated_root);
        const relative = path.relative(base, root);
        if (relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) continue;
        derived = fs.realpathSync(path.resolve(root, row.relative_file));
        if (path.relative(root, derived).split(path.sep).join("/") !== row.relative_file) continue;
      } catch { continue; }
      if (sha256File(derived) !== row.sha256 ||
          !artifactHashMatches(projectRoot, row.original_file, row.original_sha)) continue;
      hits.push({ status: mode, evidenceId: row.evidence_id, originalSha256: row.original_sha,
        description: mode === "symbol" ? `${row.kind} ${row.name}: ${row.signature}`
          : `${row.from_symbol} → ${row.callee_name} (lexical candidate)`,
        derivedFile: derived, line: row.line,
        ...(mode === "symbol" && row.end_line ? { endLine: row.end_line } : {}) });
    }
    return hits;
  } catch { return []; }
  finally { db.close(); }
}

export interface ArtifactIndexStatus {
  bytes: number; analyses: number; generatedFiles: number; textChunks: number;
  symbols: number; candidateEdges: number; verifiedEdges: number; incompleteJobs: number;
  compiledAnalyses: number; compiledUnits: number; compiledCandidates: number; compiledJobs: number;
}

export function artifactIndexStatus(projectRoot: string): ArtifactIndexStatus {
  const file = artifactIndexPath(projectRoot);
  const empty: ArtifactIndexStatus = { bytes: 0, analyses: 0, generatedFiles: 0, textChunks: 0,
    symbols: 0, candidateEdges: 0, verifiedEdges: 0, incompleteJobs: 0,
    compiledAnalyses: 0, compiledUnits: 0, compiledCandidates: 0, compiledJobs: 0 };
  if (!fs.existsSync(file)) return empty;
  let db: DatabaseSync;
  try { db = openIndex(projectRoot); } catch { return empty; }
  try {
    const count = (table: string): number => (db.prepare(`SELECT count(*) AS n FROM ${table}`).get() as { n: number }).n;
    const hasCompiled = Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='compiled_analyses'").get());
    const bytes = [file, `${file}-wal`, `${file}-shm`].reduce((sum, name) => {
      try { return sum + fs.statSync(name).size; } catch { return sum; }
    }, 0);
    return { bytes, analyses: count("analyses"), generatedFiles: count("derived_files"),
      textChunks: count("source_chunks"), symbols: count("symbols"),
      candidateEdges: count("candidate_edges"), verifiedEdges: count("verified_edges"),
      incompleteJobs: (db.prepare("SELECT count(*) AS n FROM index_jobs WHERE status!='complete'")
        .get() as { n: number }).n,
      compiledAnalyses: hasCompiled ? count("compiled_analyses") : 0,
      compiledUnits: hasCompiled ? count("compiled_units") : 0,
      compiledCandidates: hasCompiled ? count("compiled_candidate_edges") : 0,
      compiledJobs: hasCompiled ? (db.prepare("SELECT count(*) AS n FROM compiled_index_jobs WHERE status!='complete'")
        .get() as { n: number }).n : 0 };
  } catch { return empty; }
  finally { db.close(); }
}

/** Explicit cache cleanup. Formal E-id, J-id, B-id, L-id and class ledgers are never deleted. */
export function maintainArtifactIndex(projectRoot: string, compact = false):
  { ok: true; removedAnalyses: number; removedCompiled: number; removedEdges: number; before: number; after: number } |
  { ok: false; error: string } {
  const before = artifactIndexStatus(projectRoot).bytes;
  if (!before) return { ok: true, removedAnalyses: 0, removedCompiled: 0,
    removedEdges: 0, before: 0, after: 0 };
  let db: DatabaseSync;
  try { db = openIndex(projectRoot); }
  catch (error) { return { ok: false, error: `index cache unavailable: ${String(error)}` }; }
  let removedAnalyses = 0;
  let removedCompiled = 0;
  let removedEdges = 0;
  try {
    const base = fs.realpathSync(secBaseDir(projectRoot));
    db.exec("BEGIN IMMEDIATE");
    const analyses = db.prepare("SELECT key,original_file,original_sha,manifest_path,manifest_sha,generated_root FROM analyses")
      .all() as Array<{ key: string; original_file: string; original_sha: string;
        manifest_path: string; manifest_sha: string; generated_root: string }>;
    for (const row of analyses) {
      let current = artifactHashMatches(projectRoot, row.original_file, row.original_sha) &&
        sha256File(row.manifest_path) === row.manifest_sha;
      try {
        const root = fs.realpathSync(row.generated_root);
        const relative = path.relative(base, root);
        current &&= relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
      } catch { current = false; }
      if (!current) { dropAnalysis(db, row.key); removedAnalyses++; }
    }
    if (db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='compiled_analyses'").get()) {
      const compiled = db.prepare(`SELECT key,original_file,original_sha,output_file,output_sha,
        backend_path,backend_sha FROM compiled_analyses`).all() as Array<{
        key: string; original_file: string; original_sha: string; output_file: string;
        output_sha: string; backend_path: string; backend_sha: string }>;
      for (const row of compiled) if (!artifactHashMatches(projectRoot, row.original_file, row.original_sha) ||
          sha256File(row.output_file) !== row.output_sha ||
          sha256File(row.backend_path) !== row.backend_sha) {
        for (const table of ["compiled_candidate_edges", "compiled_units", "compiled_index_jobs",
          "compiled_native_coverage"] as const) {
          if (table === "compiled_native_coverage" && !db.prepare("SELECT 1 FROM sqlite_master WHERE name=?")
              .get(table)) continue;
          db.prepare(`DELETE FROM ${table} WHERE analysis_key=?`).run(row.key);
        }
        db.prepare("DELETE FROM compiled_analyses WHERE key=?").run(row.key);
        removedCompiled++;
      }
    }
    const edges = db.prepare("SELECT run_key,evidence_id,hop,from_file,from_sha,to_file,to_sha FROM verified_edges")
      .all() as Array<{ run_key: string; evidence_id: string; hop: number;
        from_file: string; from_sha: string; to_file: string; to_sha: string }>;
    const drop = db.prepare("DELETE FROM verified_edges WHERE run_key=? AND evidence_id=? AND hop=?");
    for (const edge of edges) if (!artifactHashMatches(projectRoot, edge.from_file, edge.from_sha) ||
        !artifactHashMatches(projectRoot, edge.to_file, edge.to_sha)) {
      drop.run(edge.run_key, edge.evidence_id, edge.hop); removedEdges++;
    }
    db.exec("COMMIT");
    db.exec("PRAGMA optimize;");
    if (compact) {
      db.exec("PRAGMA wal_checkpoint(TRUNCATE);");
      db.exec("VACUUM;");
    }
  } catch (error) {
    try { db.exec("ROLLBACK"); } catch { /* No transaction to roll back. */ }
    db.close();
    return { ok: false, error: `index maintenance failed: ${String(error)}` };
  }
  db.close();
  return { ok: true, removedAnalyses, removedCompiled, removedEdges, before,
    after: artifactIndexStatus(projectRoot).bytes };
}
