/** Regenerable project-local search index for original-bound decompiler output. */
import * as fs from "node:fs";
import * as path from "node:path";
import { createHash } from "node:crypto";
import * as readline from "node:readline";
import { DatabaseSync } from "node:sqlite";

import { executionArtifactManifestCurrent, uniqueExecution, type ExecutionRecord } from "./execution.js";
import { sha256File } from "./fileHash.js";
import { secBaseDir } from "./store.js";
import { artifactHashMatches, readTargetManifest, type TargetArtifact } from "./targetManifest.js";
import { loadToolCatalog } from "./toolCatalog.js";

export interface ArtifactIndexHit {
  evidenceId: string;
  originalFile: string;
  originalSha256: string;
  derivedFile: string;
  derivedSha256: string;
  line: number;
  excerpt: string;
}

export function artifactIndexPath(projectRoot: string): string {
  return path.join(secBaseDir(projectRoot), "project", "artifact-index.sqlite");
}

function openIndex(projectRoot: string): DatabaseSync {
  const file = artifactIndexPath(projectRoot);
  const project = fs.realpathSync(projectRoot);
  const base = secBaseDir(projectRoot);
  fs.mkdirSync(base, { recursive: true });
  const realBase = fs.realpathSync(base);
  const baseRelative = path.relative(project, realBase);
  if (baseRelative === ".." || baseRelative.startsWith(`..${path.sep}`) || path.isAbsolute(baseRelative)) {
    throw new Error("goalsec state directory escapes the project");
  }
  const dir = path.dirname(file);
  if (fs.existsSync(dir) && fs.lstatSync(dir).isSymbolicLink()) throw new Error("index directory is a symlink");
  fs.mkdirSync(dir, { recursive: true });
  if (fs.realpathSync(dir) !== path.join(realBase, "project")) throw new Error("index directory escapes goalsec state");
  if (fs.existsSync(file) && fs.lstatSync(file).isSymbolicLink()) throw new Error("index file is a symlink");
  const db = new DatabaseSync(file);
  db.exec("PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL;");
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
export async function indexExecutionArtifacts(projectRoot: string, id: string): Promise<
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
  let db: DatabaseSync;
  try { db = openIndex(projectRoot); }
  catch (error) { return { ok: false, error: `SQLite index unavailable: ${String(error)}` }; }
  try {
    const existing = db.prepare("SELECT key FROM analyses WHERE key=?").get(key);
    db.exec("BEGIN IMMEDIATE");
    if (existing) {
      db.prepare("DELETE FROM source_fts WHERE analysis_key=?").run(key);
      db.prepare("DELETE FROM derived_files WHERE analysis_key=?").run(key);
      db.prepare("DELETE FROM analyses WHERE key=?").run(key);
    }
    const insertFile = db.prepare("INSERT INTO derived_files VALUES(?,?,?,?,?)");
    const insertText = db.prepare("INSERT INTO source_fts(analysis_key,relative_file,start_line,body) VALUES(?,?,?,?)");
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
      files++;
      if (!source) continue;
      sourceFiles++;
      const sourceLines = readline.createInterface({ input: fs.createReadStream(absolute), crlfDelay: Infinity });
      let start = 1;
      let current = 0;
      let body = "";
      for await (const sourceLine of sourceLines) {
        current++;
        if (!body) start = current;
        body += sourceLine + "\n";
        if (body.length >= 8_192) {
          insertText.run(key, item.file, start, body);
          chunks++;
          body = "";
        }
      }
      if (body) { insertText.run(key, item.file, start, body); chunks++; }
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
  } finally { db.close(); }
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
