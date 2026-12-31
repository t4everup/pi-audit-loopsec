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
  db.exec(`
    CREATE TABLE IF NOT EXISTS analyses (
      key TEXT PRIMARY KEY, evidence_id TEXT NOT NULL, original_file TEXT NOT NULL,
      original_sha TEXT NOT NULL, original_kind TEXT NOT NULL, tool_sha TEXT NOT NULL,
      manifest_path TEXT NOT NULL, manifest_sha TEXT NOT NULL, generated_root TEXT NOT NULL,
      derived_count INTEGER NOT NULL, source_count INTEGER NOT NULL, indexed_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS analyses_original ON analyses(original_sha);
    CREATE TABLE IF NOT EXISTS derived_files (
      analysis_key TEXT NOT NULL, relative_file TEXT NOT NULL, sha256 TEXT NOT NULL,
      bytes INTEGER NOT NULL, source INTEGER NOT NULL,
      PRIMARY KEY (analysis_key, relative_file)
    );
    CREATE VIRTUAL TABLE IF NOT EXISTS source_fts USING fts5(
      analysis_key UNINDEXED, relative_file UNINDEXED, start_line UNINDEXED, body
    );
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
  return db;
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

/** Index one E-id. The JSONL E record and generated-file manifest remain the evidence of record. */
export async function indexExecutionArtifacts(projectRoot: string, id: string, round = 0): Promise<
  { ok: true; evidenceId: string; original: string; files: number; sourceFiles: number; chunks: number; rebuilt: boolean } |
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
    db.exec("BEGIN IMMEDIATE");
    if (existing) {
      db.prepare("DELETE FROM source_fts WHERE analysis_key=?").run(key);
      db.prepare("DELETE FROM derived_files WHERE analysis_key=?").run(key);
      db.prepare("DELETE FROM symbols WHERE analysis_key=?").run(key);
      db.prepare("DELETE FROM candidate_edges WHERE analysis_key=?").run(key);
      db.prepare("DELETE FROM analyses WHERE key=?").run(key);
    }
    const insertFile = db.prepare("INSERT INTO derived_files VALUES(?,?,?,?,?)");
    const insertText = db.prepare("INSERT INTO source_fts(analysis_key,relative_file,start_line,body) VALUES(?,?,?,?)");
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
    let files = 0;
    let sourceFiles = 0;
    let chunks = 0;
    const lines = readline.createInterface({ input: fs.createReadStream(run.artifactManifestPath!), crlfDelay: Infinity });
    for await (const line of lines) {
      if (!line.trim()) continue;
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
      if (!source) continue;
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
          insertText.run(key, item.file, start, body);
          chunks++;
          body = "";
        }
      }
      if (body) { insertText.run(key, item.file, start, body); chunks++; }
      for (const [index, symbol] of sourceSymbols.entries()) {
        const next = sourceSymbols.slice(index + 1).find((item) => symbol.kind === "method" || item.kind === "class");
        updateSymbolRange.run(Math.max(symbol.line, (next?.line ?? current + 1) - 1), key, item.file,
          symbol.line, symbol.kind, symbol.name);
      }
    }
    if (files !== run.artifactFileCount || sourceFiles !== run.artifactSourceCount ||
        !executionArtifactManifestCurrent(projectRoot, run) ||
        !artifactHashMatches(projectRoot, original.file, original.sha256)) {
      throw new Error("original or generated manifest changed during indexing");
    }
    db.prepare("INSERT INTO analyses VALUES(?,?,?,?,?,?,?,?,?,?,?,?)").run(key, id, original.file,
      original.sha256, original.kind, run.programSha256, run.artifactManifestPath!,
      run.artifactManifestSha256!, generatedRoot, files, sourceFiles, new Date().toISOString());
    db.exec("COMMIT");
    return { ok: true, evidenceId: id, original: original.file, files, sourceFiles, chunks,
      rebuilt: Boolean(existing) };
  } catch (error) {
    try { db.exec("ROLLBACK"); } catch { /* No transaction to roll back. */ }
    return { ok: false, error: `index ${id} failed: ${String(error)}` };
  } finally {
    db.close();
    if (round > 0) recordRoundMetric(secStateDir(projectRoot), round,
      "artifact_index_ms", performance.now() - started);
  }
}

/** Query current originals and current generated files only; stale rows remain a cache miss. */
export function queryArtifactIndex(projectRoot: string, query: string, limit = 20): ArtifactIndexHit[] {
  if (!query.trim() || !fs.existsSync(artifactIndexPath(projectRoot))) return [];
  let db: DatabaseSync;
  try { db = openIndex(projectRoot); } catch { return []; }
  try {
    const terms = query.match(/[\p{L}\p{N}_]+/gu) ?? [];
    const match = terms.map((term) => `"${term.replaceAll('"', '""')}"`).join(" AND ");
    const bounded = Math.min(100, Math.max(1, Math.floor(limit)));
    type Row = { evidence_id: string; original_file: string; original_sha: string;
      generated_root: string; relative_file: string; sha256: string; start_line: number; body: string };
    const rows = match ? db.prepare(`SELECT a.evidence_id,a.original_file,a.original_sha,a.generated_root,
      f.relative_file,d.sha256,f.start_line,f.body FROM source_fts f
      JOIN analyses a ON a.key=f.analysis_key JOIN derived_files d
      ON d.analysis_key=f.analysis_key AND d.relative_file=f.relative_file
      WHERE source_fts MATCH ? LIMIT ?`).all(match, bounded * 8) as Row[] : [];
    const pathRows = rows.length < bounded ? db.prepare(`SELECT a.evidence_id,a.original_file,a.original_sha,
      a.generated_root,d.relative_file,d.sha256,1 AS start_line,'' AS body FROM derived_files d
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
      seen.add(id);
      hits.push({ evidenceId: row.evidence_id, originalFile: row.original_file,
        originalSha256: row.original_sha, derivedFile: absolute, derivedSha256: row.sha256,
        line: row.start_line, excerpt: row.body.slice(0, 500).trim() });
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
