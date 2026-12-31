/** Regenerable per-run SQLite projections of append-only audit journals. */
import * as fs from "node:fs";
import * as path from "node:path";
import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";

import type { SnapshotPayload, TreeEvent } from "./store.js";
import type { TreeSnapshot } from "./types.js";

export interface RunCheckpoint { offset: number; at: string; payload: SnapshotPayload;
  malformed: number; unknown: number }
export interface RunScopeProjection { status: string; pending: string[]; blindSpots: string[];
  deferred: string[]; sourceScannedFiles?: number }

export function runProjectionPath(logFile: string): string {
  return path.join(path.dirname(logFile), "state-index.sqlite");
}

/** Small journals fold faster in memory than opening SQLite on every append. */
export function runProjectionEnabled(logFile: string): boolean {
  if (process.env.GOALSEC_SQLITE_FORCE === "1" || fs.existsSync(runProjectionPath(logFile))) return true;
  try { return fs.statSync(logFile).size >= 128_000; }
  catch { return false; }
}

const schemaReady = new Set<string>();
const trustedCheckpoints = new Map<string, { offset: number; payloadSha: string }>();
const trustedExecutions = new Map<string, { offset: number; payloads: Map<number, string>;
  counts: Map<string, number> }>();
const trustedScans = new Map<string, { offset: number; inventories: Map<string, string> }>();
const trustedRootScans = new Map<string, string>();
const digest = (value: string): string => createHash("sha256").update(value).digest("hex");

function openRunDb(logFile: string): DatabaseSync {
  const file = runProjectionPath(logFile);
  if (fs.existsSync(file) && fs.lstatSync(file).isSymbolicLink()) throw new Error("run projection is a symlink");
  if (!fs.existsSync(file)) schemaReady.delete(file);
  const db = new DatabaseSync(file);
  try {
  db.exec("PRAGMA busy_timeout=5000;");
  if (schemaReady.has(file)) return db;
  db.exec("PRAGMA journal_mode=WAL;");
  db.exec(`CREATE TABLE IF NOT EXISTS checkpoint (
    id INTEGER PRIMARY KEY CHECK(id=1), log_size INTEGER NOT NULL, log_mtime REAL NOT NULL,
    device TEXT NOT NULL, inode TEXT NOT NULL, tail_sha TEXT NOT NULL,
    at TEXT NOT NULL, payload TEXT NOT NULL, malformed INTEGER NOT NULL, unknown_count INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS records (
    kind TEXT NOT NULL, id TEXT NOT NULL, round INTEGER, status TEXT,
    payload TEXT NOT NULL, PRIMARY KEY(kind,id)
  );
  CREATE INDEX IF NOT EXISTS records_status ON records(kind,status,round);
  CREATE TABLE IF NOT EXISTS scope_status (
    id INTEGER PRIMARY KEY CHECK(id=1), status TEXT NOT NULL, pending TEXT NOT NULL,
    blind_spots TEXT NOT NULL, deferred TEXT NOT NULL, source_files INTEGER,
    updated_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS scan_shards (
    signature TEXT NOT NULL, sub_path TEXT NOT NULL, status TEXT NOT NULL,
    files INTEGER NOT NULL, covered INTEGER NOT NULL, bytes INTEGER NOT NULL,
    inventory_json TEXT, updated_at TEXT NOT NULL, PRIMARY KEY(signature,sub_path)
  );
  CREATE INDEX IF NOT EXISTS scan_shards_pending ON scan_shards(signature,status,sub_path);
  CREATE TABLE IF NOT EXISTS candidates (
    signature TEXT NOT NULL, kind TEXT NOT NULL, file TEXT NOT NULL, line INTEGER NOT NULL,
    capability TEXT NOT NULL, signal TEXT NOT NULL, fingerprint TEXT NOT NULL,
    disposition TEXT, evidence_id TEXT, PRIMARY KEY(signature,kind,file,line,capability)
  );
  CREATE INDEX IF NOT EXISTS candidates_open ON candidates(signature,disposition,kind,file);
  CREATE TABLE IF NOT EXISTS candidate_reviews (
    kind TEXT NOT NULL, file TEXT NOT NULL, line INTEGER NOT NULL, capability TEXT NOT NULL,
    fingerprint TEXT NOT NULL, disposition TEXT NOT NULL, evidence_id TEXT NOT NULL,
    PRIMARY KEY(kind,file,line,capability)
  );
  CREATE TABLE IF NOT EXISTS scan_checkpoint (
    id INTEGER PRIMARY KEY CHECK(id=1), log_size INTEGER NOT NULL, log_mtime REAL NOT NULL,
    device TEXT NOT NULL, inode TEXT NOT NULL, tail_sha TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS root_scan_cache (
    signature TEXT PRIMARY KEY, inventory_json TEXT NOT NULL, validated_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS round_metrics (
    round INTEGER NOT NULL, metric TEXT NOT NULL, milliseconds REAL NOT NULL,
    samples INTEGER NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY(round,metric)
  );
  CREATE TABLE IF NOT EXISTS round_meta (
    round INTEGER PRIMARY KEY, kind TEXT NOT NULL, tool_calls INTEGER NOT NULL,
    round_ms REAL NOT NULL, recorded_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS execution_checkpoint (
    id INTEGER PRIMARY KEY CHECK(id=1), log_size INTEGER NOT NULL, log_mtime REAL NOT NULL,
    device TEXT NOT NULL, inode TEXT NOT NULL, tail_sha TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS execution_rows (
    seq INTEGER PRIMARY KEY, evidence_id TEXT NOT NULL, source TEXT, round INTEGER,
    purpose TEXT, program TEXT, payload TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS execution_rows_id ON execution_rows(evidence_id);`);
  schemaReady.add(file);
  if (schemaReady.size > 256) schemaReady.delete(schemaReady.values().next().value!);
  return db;
  } catch (error) { db.close(); throw error; }
}

function tailSha(logFile: string, offset: number): string | undefined {
  let fd: number | undefined;
  try {
    fd = fs.openSync(logFile, "r");
    const length = Math.min(128, offset);
    const bytes = Buffer.alloc(length);
    if (length && fs.readSync(fd, bytes, 0, length, offset - length) !== length) return undefined;
    return createHash("sha256").update(bytes).digest("hex");
  } catch { return undefined; }
  finally { if (fd !== undefined) fs.closeSync(fd); }
}

/** Read only newly appended bytes; descriptors are closed before returning. */
export function readLogTail(logFile: string, offset: number, length: number): string | undefined {
  if (length === 0) return "";
  let fd: number | undefined;
  try {
    fd = fs.openSync(logFile, "r");
    const bytes = Buffer.alloc(length);
    return fs.readSync(fd, bytes, 0, length, offset) === length ? bytes.toString("utf8") : undefined;
  } catch { return undefined; }
  finally { if (fd !== undefined) fs.closeSync(fd); }
}

export function readRunCheckpoint(logFile: string, stat: fs.Stats): RunCheckpoint | undefined {
  if (!runProjectionEnabled(logFile) || !fs.existsSync(runProjectionPath(logFile))) return undefined;
  const trusted = trustedCheckpoints.get(logFile);
  if (!trusted) return undefined;
  let db: DatabaseSync | undefined;
  try {
    db = openRunDb(logFile);
    const row = db.prepare("SELECT * FROM checkpoint WHERE id=1").get() as {
      log_size: number; log_mtime: number; device: string; inode: string;
      tail_sha: string; at: string; payload: string; malformed: number; unknown_count: number } | undefined;
    if (!row || row.log_size !== trusted.offset || digest(row.payload) !== trusted.payloadSha ||
        row.log_size > stat.size || row.device !== String(stat.dev) ||
        row.inode !== String(stat.ino) || row.tail_sha !== tailSha(logFile, row.log_size) ||
        row.log_size === stat.size && row.log_mtime !== stat.mtimeMs) {
      trustedCheckpoints.delete(logFile);
      return undefined;
    }
    const payload = JSON.parse(row.payload) as SnapshotPayload;
    if (!payload || !Array.isArray(payload.nodes) || !Array.isArray(payload.roundRecords) ||
        !Array.isArray(payload.observations)) return undefined;
    return { offset: row.log_size, at: row.at, payload, malformed: row.malformed, unknown: row.unknown_count };
  } catch { return undefined; }
  finally { db?.close(); }
}

function recordStatus(kind: string, value: unknown): string | null {
  if (!value || typeof value !== "object") return null;
  const item = value as Record<string, unknown>;
  return typeof item.status === "string" ? item.status :
    kind === "goal" && typeof item.state === "string" ? item.state : null;
}

/** Rows are query projections; the complete payload in the checkpoint remains rebuildable. */
export function writeRunProjection(logFile: string, stat: fs.Stats, at: string,
  payload: SnapshotPayload, snapshot: TreeSnapshot, malformed: number, unknown: number,
  recentEvents?: readonly TreeEvent[]): void {
  if (!runProjectionEnabled(logFile)) return;
  const checksum = tailSha(logFile, stat.size);
  if (!checksum) return;
  let db: DatabaseSync | undefined;
  try {
    db = openRunDb(logFile);
    db.exec("BEGIN IMMEDIATE");
    const put = db.prepare("INSERT OR REPLACE INTO records(kind,id,round,status,payload) VALUES(?,?,?,?,?)");
    let reviewsChanged = !recentEvents;
    const putReview = db.prepare(`INSERT OR REPLACE INTO candidate_reviews
      (kind,file,line,capability,fingerprint,disposition,evidence_id) VALUES(?,?,?,?,?,?,?)`);
    const review = (item: TreeSnapshot["observations"][number]): void => {
      if (!item.candidateDisposition || !item.candidateKind || !item.location || !item.candidateFingerprint) return;
      reviewsChanged = true;
      putReview.run(item.candidateKind, item.location.file, item.location.line,
        item.candidateCapability ?? "", item.candidateFingerprint, item.candidateDisposition, item.id);
    };
    const insert = (kind: string, id: string, item: unknown): void => {
      const value = item as { round?: number };
      put.run(kind, id, typeof value?.round === "number" ? value.round : null,
        recordStatus(kind, item), JSON.stringify(item));
    };
    if (!recentEvents) {
      db.exec("DELETE FROM records");
      for (const item of snapshot.loop?.goals ?? []) insert("goal", item.id, item);
      for (const item of snapshot.surfaces) insert("surface", item.id, item);
      for (const item of snapshot.observations) insert("observation", item.id, item);
      db.exec("DELETE FROM candidate_reviews");
      for (const item of snapshot.observations) review(item);
      for (const item of snapshot.findings) insert("finding", item.id, item);
    } else {
      for (const event of recentEvents) {
        if (event.type === "goal_recorded" || event.type === "goal_updated") {
          const item = snapshot.loop?.goals?.find((goal) => goal.id === (event.type === "goal_recorded" ? event.goal.id : event.id));
          if (item) insert("goal", item.id, item);
        } else if (event.type === "surface_recorded" || event.type === "surface_updated") {
          const item = snapshot.surfaces.find((surface) => surface.id === (event.type === "surface_recorded" ? event.surface.id : event.id));
          if (item) insert("surface", item.id, item);
        } else if (event.type === "observation_recorded") insert("observation", event.observation.id, event.observation);
        if (event.type === "observation_recorded") review(event.observation);
        if (event.type === "finding_recorded" || event.type === "finding_updated") {
          const item = snapshot.findings.find((finding) => finding.id === (event.type === "finding_recorded" ? event.finding.id : event.id));
          if (item) insert("finding", item.id, item);
        } else if (event.type === "loop_updated" && event.loop) {
          for (const item of event.loop.goals ?? []) insert("goal", item.id, item);
        } else if (event.type === "loop_updated" && !event.loop) {
          db.prepare("DELETE FROM records WHERE kind='goal'").run();
        } else if (event.type === "snapshot") {
          db.exec("DELETE FROM records");
          for (const item of snapshot.loop?.goals ?? []) insert("goal", item.id, item);
          for (const item of snapshot.surfaces) insert("surface", item.id, item);
          for (const item of snapshot.observations) insert("observation", item.id, item);
          db.exec("DELETE FROM candidate_reviews");
          for (const item of snapshot.observations) review(item);
          for (const item of snapshot.findings) insert("finding", item.id, item);
        }
      }
      if (snapshot.observations.length >= 2_000 && recentEvents.some((event) => event.type === "observation_recorded")) {
        const current = new Set(snapshot.observations.map((item) => item.id));
        const observed = db.prepare("SELECT id FROM records WHERE kind='observation'").all() as Array<{ id: string }>;
        const drop = db.prepare("DELETE FROM records WHERE kind='observation' AND id=?");
        for (const item of observed) if (!current.has(item.id)) drop.run(item.id);
      }
    }
    if (reviewsChanged) db.exec(`UPDATE candidates SET
      disposition=(SELECT r.disposition FROM candidate_reviews r WHERE r.kind=candidates.kind
        AND r.file=candidates.file AND r.line=candidates.line AND r.capability=candidates.capability
        AND r.fingerprint=candidates.fingerprint),
      evidence_id=(SELECT r.evidence_id FROM candidate_reviews r WHERE r.kind=candidates.kind
        AND r.file=candidates.file AND r.line=candidates.line AND r.capability=candidates.capability
        AND r.fingerprint=candidates.fingerprint)`);
    db.prepare(`INSERT OR REPLACE INTO checkpoint
      (id,log_size,log_mtime,device,inode,tail_sha,at,payload,malformed,unknown_count)
      VALUES(1,?,?,?,?,?,?,?,?,?)`).run(stat.size, stat.mtimeMs, String(stat.dev), String(stat.ino),
      checksum, at, JSON.stringify(payload), malformed, unknown);
    db.exec("COMMIT");
    trustedCheckpoints.set(logFile, { offset: stat.size, payloadSha: digest(JSON.stringify(payload)) });
  } catch { try { db?.exec("ROLLBACK"); } catch { /* Cache only. */ } }
  finally { db?.close(); }
}

export function writeScopeProjection(runDir: string, scope: RunScopeProjection): void {
  if (!runProjectionEnabled(path.join(runDir, "tree.jsonl"))) return;
  const signature = JSON.stringify(scope);
  if (scopeCache.get(runDir) === signature && fs.existsSync(runProjectionPath(path.join(runDir, "tree.jsonl")))) return;
  const logFile = path.join(runDir, "tree.jsonl");
  let db: DatabaseSync | undefined;
  try {
    db = openRunDb(logFile);
    db.prepare(`INSERT OR REPLACE INTO scope_status
      (id,status,pending,blind_spots,deferred,source_files,updated_at) VALUES(1,?,?,?,?,?,?)`)
      .run(scope.status, JSON.stringify(scope.pending), JSON.stringify(scope.blindSpots),
        JSON.stringify(scope.deferred), scope.sourceScannedFiles ?? null, new Date().toISOString());
    scopeCache.set(runDir, signature);
    if (scopeCache.size > 256) scopeCache.delete(scopeCache.keys().next().value!);
  } catch { /* The status is recomputed from the evidence log if the cache fails. */ }
  finally { db?.close(); }
}

const scopeCache = new Map<string, string>();

const pendingMetrics = new Map<string, Map<string, { round: number; metric: string; milliseconds: number; samples: number }>>();
const pendingRoundMeta = new Map<string, Map<number, { kind: string; toolCalls: number; roundMs: number }>>();
function trimPendingTelemetry(): void {
  if (pendingMetrics.size <= 64 && pendingRoundMeta.size <= 64) return;
  const oldest = pendingRoundMeta.keys().next().value ?? pendingMetrics.keys().next().value;
  if (oldest) { pendingRoundMeta.delete(oldest); pendingMetrics.delete(oldest); }
}

export function recordRoundMetric(runDir: string, round: number, metric: string, milliseconds: number): void {
  if (!Number.isSafeInteger(round) || round < 0 || !Number.isFinite(milliseconds) || milliseconds < 0 ||
      !/^[a-z][a-z0-9_]{0,39}$/.test(metric)) return;
  const byRun = pendingMetrics.get(runDir) ?? new Map();
  const key = `${round}:${metric}`;
  const prior = byRun.get(key);
  byRun.set(key, { round, metric, milliseconds: milliseconds + (prior?.milliseconds ?? 0),
    samples: 1 + (prior?.samples ?? 0) });
  pendingMetrics.set(runDir, byRun);
  trimPendingTelemetry();
}

function flushMetrics(db: DatabaseSync, runDir: string, round?: number): void {
  const pending = pendingMetrics.get(runDir);
  if (!pending?.size) return;
  db.exec("BEGIN IMMEDIATE");
  try {
    const put = db.prepare(`INSERT INTO round_metrics(round,metric,milliseconds,samples,updated_at)
      VALUES(?,?,?,?,?) ON CONFLICT(round,metric) DO UPDATE SET
      milliseconds=milliseconds+excluded.milliseconds,samples=samples+excluded.samples,
      updated_at=excluded.updated_at`);
    const at = new Date().toISOString();
    const done: string[] = [];
    for (const [key, item] of pending) {
      if (round !== undefined && item.round !== round) continue;
      put.run(item.round, item.metric, item.milliseconds, item.samples, at);
      done.push(key);
    }
    db.exec("COMMIT");
    for (const key of done) pending.delete(key);
  } catch { try { db.exec("ROLLBACK"); } catch { /* Telemetry only. */ } }
}

export function recordRoundMeta(runDir: string, round: number, kind: string,
  toolCalls: number, roundMs: number): void {
  if (!Number.isSafeInteger(round) || round < 0 || !Number.isFinite(roundMs) || roundMs < 0) return;
  const byRun = pendingRoundMeta.get(runDir) ?? new Map();
  byRun.set(round, { kind, toolCalls, roundMs });
  pendingRoundMeta.set(runDir, byRun);
  trimPendingTelemetry();
  if (!runProjectionEnabled(path.join(runDir, "tree.jsonl")) && round < 10) return;
  let db: DatabaseSync | undefined;
  try {
    db = openRunDb(path.join(runDir, "tree.jsonl"));
    flushRoundMeta(db, runDir);
    flushMetrics(db, runDir);
  } catch { /* Telemetry only. */ }
  finally { db?.close(); }
}

function flushRoundMeta(db: DatabaseSync, runDir: string): void {
  const pending = pendingRoundMeta.get(runDir);
  if (!pending?.size) return;
  const put = db.prepare(`INSERT OR REPLACE INTO round_meta(round,kind,tool_calls,round_ms,recorded_at)
    VALUES(?,?,?,?,?)`);
  const at = new Date().toISOString();
  for (const [round, item] of pending) put.run(round, item.kind,
    Math.max(0, Math.floor(item.toolCalls)), item.roundMs, at);
  pending.clear();
}

export function upsertScanProjection(runDir: string, signature: string, subPath: string,
  status: string, files: number, covered: number, bytes: number, inventory?: unknown): void {
  const logFile = path.join(runDir, "tree.jsonl");
  let db: DatabaseSync | undefined;
  try {
    db = openRunDb(logFile);
    db.exec("BEGIN IMMEDIATE");
    db.prepare(`INSERT INTO scan_shards(signature,sub_path,status,files,covered,bytes,inventory_json,updated_at)
      VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(signature,sub_path) DO UPDATE SET status=excluded.status,
      files=excluded.files,covered=excluded.covered,bytes=excluded.bytes,
      inventory_json=COALESCE(excluded.inventory_json,scan_shards.inventory_json),updated_at=excluded.updated_at`)
      .run(signature, subPath, status, files, covered, bytes, inventory ? JSON.stringify(inventory) : null,
        new Date().toISOString());
    if (inventory && typeof inventory === "object" && Array.isArray((inventory as { candidates?: unknown }).candidates)) {
      const candidates = (inventory as { candidates: Array<{ kind: string; file: string; line: number;
        capability?: string; signal: string; fingerprint: string }> }).candidates;
      db.prepare(`DELETE FROM candidates WHERE signature=? AND
        (file=? OR substr(file,1,length(?)+1)=?||'/')`).run(signature, subPath, subPath, subPath);
      const put = db.prepare(`INSERT INTO candidates(signature,kind,file,line,capability,signal,fingerprint)
        VALUES(?,?,?,?,?,?,?) ON CONFLICT(signature,kind,file,line,capability) DO UPDATE SET
        signal=excluded.signal,fingerprint=excluded.fingerprint`);
      for (const item of candidates) put.run(signature, item.kind, item.file, item.line,
        item.capability ?? "", item.signal, item.fingerprint);
      db.prepare(`UPDATE candidates SET
        disposition=(SELECT r.disposition FROM candidate_reviews r WHERE r.kind=candidates.kind
          AND r.file=candidates.file AND r.line=candidates.line AND r.capability=candidates.capability
          AND r.fingerprint=candidates.fingerprint),
        evidence_id=(SELECT r.evidence_id FROM candidate_reviews r WHERE r.kind=candidates.kind
          AND r.file=candidates.file AND r.line=candidates.line AND r.capability=candidates.capability
          AND r.fingerprint=candidates.fingerprint) WHERE signature=?`).run(signature);
    }
    db.exec("COMMIT");
  } catch { try { db?.exec("ROLLBACK"); } catch { /* Cache only. */ } }
  finally { db?.close(); }
}

export function readScanProjection(runDir: string, signature: string): Array<{ subPath: string; inventory: unknown }> | undefined {
  const logFile = path.join(runDir, "source-scans.jsonl");
  if (!fs.existsSync(logFile)) return [];
  const file = runProjectionPath(path.join(runDir, "tree.jsonl"));
  if (!fs.existsSync(file)) return undefined;
  let db: DatabaseSync | undefined;
  try {
    db = openRunDb(path.join(runDir, "tree.jsonl"));
    const stat = fs.statSync(logFile);
    const checkpoint = db.prepare("SELECT * FROM scan_checkpoint WHERE id=1").get() as {
      log_size: number; log_mtime: number; device: string; inode: string; tail_sha: string } | undefined;
    const trusted = trustedScans.get(logFile);
    const current = Boolean(trusted && checkpoint && checkpoint.log_size === trusted.offset &&
      checkpoint.log_size <= stat.size &&
      checkpoint.device === String(stat.dev) && checkpoint.inode === String(stat.ino) &&
      checkpoint.tail_sha === tailSha(logFile, checkpoint.log_size) &&
      (checkpoint.log_size !== stat.size || checkpoint.log_mtime === stat.mtimeMs));
    if (!current || checkpoint!.log_size !== stat.size) {
      const start = current ? checkpoint!.log_size : 0;
      const tail = readLogTail(logFile, start, stat.size - start);
      if (tail === undefined || tail && !tail.endsWith("\n")) return undefined;
      const records: Array<{ signature: string; subPath: string; inventory: {
        scannedFiles?: number; truncated?: boolean; fileFingerprints?: unknown[]; candidates?: Array<{ kind: string; file: string;
          line: number; capability?: string; signal: string; fingerprint: string }> }; at: string }> = [];
      for (const line of tail.split("\n")) {
        if (!line.trim()) continue;
        try {
          const record = JSON.parse(line) as typeof records[number];
          if (typeof record.signature === "string" && typeof record.subPath === "string" &&
              Array.isArray(record.inventory?.fileFingerprints) && Array.isArray(record.inventory?.candidates)) {
            records.push(record);
          }
        } catch { return undefined; }
      }
      db.exec("BEGIN IMMEDIATE");
      if (!current) db.exec("DELETE FROM scan_shards; DELETE FROM candidates;");
      const inventories = current ? new Map(trusted!.inventories) : new Map<string, string>();
      const put = db.prepare(`INSERT INTO scan_shards(signature,sub_path,status,files,covered,bytes,inventory_json,updated_at)
        VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(signature,sub_path) DO UPDATE SET status=excluded.status,
        files=excluded.files,covered=excluded.covered,bytes=excluded.bytes,
        inventory_json=excluded.inventory_json,updated_at=excluded.updated_at`);
      const putCandidate = db.prepare(`INSERT INTO candidates(signature,kind,file,line,capability,signal,fingerprint)
        VALUES(?,?,?,?,?,?,?) ON CONFLICT(signature,kind,file,line,capability) DO UPDATE SET
        signal=excluded.signal,fingerprint=excluded.fingerprint`);
      for (const record of records) {
        const inventory = record.inventory;
        const count = inventory.fileFingerprints?.length ?? 0;
        put.run(record.signature, record.subPath, inventory.truncated ? "pending" : "current", inventory.scannedFiles ?? count,
          count, 0, JSON.stringify(inventory), record.at ?? new Date().toISOString());
        inventories.set(`${record.signature}\0${record.subPath}`, digest(JSON.stringify(inventory)));
        db.prepare(`DELETE FROM candidates WHERE signature=? AND
          (file=? OR substr(file,1,length(?)+1)=?||'/')`)
          .run(record.signature, record.subPath, record.subPath, record.subPath);
        for (const candidate of inventory.candidates ?? []) putCandidate.run(record.signature,
          candidate.kind, candidate.file, candidate.line, candidate.capability ?? "",
          candidate.signal, candidate.fingerprint);
      }
      db.exec(`UPDATE candidates SET
        disposition=(SELECT r.disposition FROM candidate_reviews r WHERE r.kind=candidates.kind
          AND r.file=candidates.file AND r.line=candidates.line AND r.capability=candidates.capability
          AND r.fingerprint=candidates.fingerprint),
        evidence_id=(SELECT r.evidence_id FROM candidate_reviews r WHERE r.kind=candidates.kind
          AND r.file=candidates.file AND r.line=candidates.line AND r.capability=candidates.capability
          AND r.fingerprint=candidates.fingerprint)`);
      const checksum = tailSha(logFile, stat.size);
      if (!checksum) throw new Error("source scan log changed during projection");
      db.prepare(`INSERT OR REPLACE INTO scan_checkpoint(id,log_size,log_mtime,device,inode,tail_sha)
        VALUES(1,?,?,?,?,?)`).run(stat.size, stat.mtimeMs, String(stat.dev), String(stat.ino), checksum);
      db.exec("COMMIT");
      trustedScans.set(logFile, { offset: stat.size, inventories });
    }
    const rows = db.prepare("SELECT sub_path,inventory_json FROM scan_shards WHERE signature=? AND inventory_json IS NOT NULL")
      .all(signature) as Array<{ sub_path: string; inventory_json: string }>;
    const expected = trustedScans.get(logFile)?.inventories;
    if (!expected || rows.length !== [...expected.keys()].filter((key) => key.startsWith(`${signature}\0`)).length ||
        rows.some((row) => expected.get(`${signature}\0${row.sub_path}`) !== digest(row.inventory_json))) {
      trustedScans.delete(logFile);
      return undefined;
    }
    return rows.map((row) => ({ subPath: row.sub_path, inventory: JSON.parse(row.inventory_json) }));
  } catch { return undefined; }
  finally { db?.close(); }
}

export function writeScanPlanProjection(runDir: string, signature: string,
  shards: ReadonlyArray<{ subPath: string; status: string; files: number; covered: number; bytes: number }>): void {
  let db: DatabaseSync | undefined;
  try {
    db = openRunDb(path.join(runDir, "tree.jsonl"));
    db.exec("BEGIN IMMEDIATE");
    const put = db.prepare(`INSERT INTO scan_shards(signature,sub_path,status,files,covered,bytes,inventory_json,updated_at)
      VALUES(?,?,?,?,?,?,NULL,?) ON CONFLICT(signature,sub_path) DO UPDATE SET status=excluded.status,
      files=excluded.files,covered=excluded.covered,bytes=excluded.bytes,updated_at=excluded.updated_at`);
    const at = new Date().toISOString();
    for (const shard of shards) put.run(signature, shard.subPath, shard.status,
      shard.files, shard.covered, shard.bytes, at);
    db.exec("COMMIT");
  } catch { try { db?.exec("ROLLBACK"); } catch { /* Cache only. */ } }
  finally { db?.close(); }
}

export function readRootScanProjection(runDir: string, signature: string): unknown | undefined {
  const key = `${runDir}\0${signature}`;
  const expected = trustedRootScans.get(key);
  if (!expected) return undefined;
  const file = runProjectionPath(path.join(runDir, "tree.jsonl"));
  if (!fs.existsSync(file)) return undefined;
  let db: DatabaseSync | undefined;
  try {
    db = openRunDb(path.join(runDir, "tree.jsonl"));
    const row = db.prepare("SELECT inventory_json FROM root_scan_cache WHERE signature=?")
      .get(signature) as { inventory_json: string } | undefined;
    if (row && digest(row.inventory_json) === expected) return JSON.parse(row.inventory_json);
    trustedRootScans.delete(key);
    return undefined;
  } catch { return undefined; }
  finally { db?.close(); }
}

export function writeRootScanProjection(runDir: string, signature: string, inventory: unknown): void {
  let db: DatabaseSync | undefined;
  try {
    db = openRunDb(path.join(runDir, "tree.jsonl"));
    const body = JSON.stringify(inventory);
    db.prepare(`INSERT OR REPLACE INTO root_scan_cache(signature,inventory_json,validated_at)
      VALUES(?,?,?)`).run(signature, body, new Date().toISOString());
    trustedRootScans.set(`${runDir}\0${signature}`, digest(body));
  } catch { /* The scan can always be repeated from the source tree. */ }
  finally { db?.close(); }
}

/** Incrementally mirror E-id JSONL without collapsing historical duplicate IDs. */
export function readExecutionProjection(logFile: string, id?: string): unknown[] | undefined {
  if (!runProjectionEnabled(logFile)) return undefined;
  let stat: fs.Stats;
  try { stat = fs.statSync(logFile); } catch { return []; }
  let db: DatabaseSync | undefined;
  try {
    db = openRunDb(path.join(path.dirname(logFile), "tree.jsonl"));
    const checkpoint = db.prepare("SELECT * FROM execution_checkpoint WHERE id=1").get() as {
      log_size: number; log_mtime: number; device: string; inode: string; tail_sha: string } | undefined;
    const trusted = trustedExecutions.get(logFile);
    const current = Boolean(trusted && checkpoint && checkpoint.log_size === trusted.offset &&
      checkpoint.log_size <= stat.size &&
      checkpoint.device === String(stat.dev) && checkpoint.inode === String(stat.ino) &&
      checkpoint.tail_sha === tailSha(logFile, checkpoint.log_size) &&
      (checkpoint.log_size !== stat.size || checkpoint.log_mtime === stat.mtimeMs));
    if (!current || checkpoint!.log_size !== stat.size) {
      const start = current ? checkpoint!.log_size : 0;
      const tail = readLogTail(logFile, start, stat.size - start);
      if (tail === undefined || tail && !tail.endsWith("\n")) return undefined;
      const records: Array<{ evidence_id: string; source: string | null; round: number | null;
        purpose: string | null; program: string | null; payload: string }> = [];
      for (const line of tail.split("\n")) {
        if (!line.trim()) continue;
        try {
          const item = JSON.parse(line) as Record<string, unknown>;
          if (typeof item.id === "string" && /^E-\d+$/.test(item.id)) {
            records.push({ evidence_id: item.id, source: typeof item.source === "string" ? item.source : null,
              round: typeof item.round === "number" ? item.round : null,
              purpose: typeof item.purpose === "string" ? item.purpose : null,
              program: typeof item.program === "string" ? item.program : null, payload: line });
          }
        } catch { return undefined; }
      }
      db.exec("BEGIN IMMEDIATE");
      if (!current) db.exec("DELETE FROM execution_rows");
      let seq = current ? (db.prepare("SELECT coalesce(max(seq),0) AS n FROM execution_rows").get() as { n: number }).n : 0;
      const payloads = current ? new Map(trusted!.payloads) : new Map<number, string>();
      const counts = current ? new Map(trusted!.counts) : new Map<string, number>();
      const insert = db.prepare("INSERT INTO execution_rows(seq,evidence_id,source,round,purpose,program,payload) VALUES(?,?,?,?,?,?,?)");
      for (const row of records) {
        insert.run(++seq, row.evidence_id, row.source, row.round, row.purpose, row.program, row.payload);
        payloads.set(seq, digest(row.payload));
        counts.set(row.evidence_id, (counts.get(row.evidence_id) ?? 0) + 1);
      }
      const checksum = tailSha(logFile, stat.size);
      if (!checksum) throw new Error("execution log changed during projection");
      db.prepare(`INSERT OR REPLACE INTO execution_checkpoint
        (id,log_size,log_mtime,device,inode,tail_sha) VALUES(1,?,?,?,?,?)`)
        .run(stat.size, stat.mtimeMs, String(stat.dev), String(stat.ino), checksum);
      db.exec("COMMIT");
      trustedExecutions.set(logFile, { offset: stat.size, payloads, counts });
    }
    const rows = id
      ? db.prepare("SELECT seq,payload FROM execution_rows WHERE evidence_id=? ORDER BY seq").all(id)
      : db.prepare("SELECT seq,payload FROM execution_rows ORDER BY seq").all();
    const expected = trustedExecutions.get(logFile);
    const projected = rows as Array<{ seq: number; payload: string }>;
    if (!expected || projected.length !== (id ? expected.counts.get(id) ?? 0 : expected.payloads.size) ||
        projected.some((row) => expected.payloads.get(row.seq) !== digest(row.payload))) {
      trustedExecutions.delete(logFile);
      return undefined;
    }
    return projected.map((row) => JSON.parse(row.payload));
  } catch {
    try { db?.exec("ROLLBACK"); } catch { /* Cache only. */ }
    return undefined;
  } finally { db?.close(); }
}

export interface RunPerformance {
  sampledRounds: number;
  toolCalls: number;
  p95RoundMs: number;
  metrics: Array<{ name: string; milliseconds: number; samples: number }>;
  slowest: Array<{ round: number; kind: string; milliseconds: number; toolCalls: number }>;
}

export function readRunPerformance(runDir: string): RunPerformance | undefined {
  const file = runProjectionPath(path.join(runDir, "tree.jsonl"));
  if (!fs.existsSync(file) && !pendingRoundMeta.get(runDir)?.size && !pendingMetrics.get(runDir)?.size) return undefined;
  let db: DatabaseSync | undefined;
  try {
    db = openRunDb(path.join(runDir, "tree.jsonl"));
    flushRoundMeta(db, runDir);
    flushMetrics(db, runDir);
    const rounds = db.prepare("SELECT round,kind,tool_calls,round_ms FROM round_meta ORDER BY round DESC LIMIT 500")
      .all() as Array<{ round: number; kind: string; tool_calls: number; round_ms: number }>;
    const metrics = db.prepare(`SELECT metric AS name,sum(milliseconds) AS milliseconds,
      sum(samples) AS samples FROM round_metrics GROUP BY metric ORDER BY milliseconds DESC`)
      .all() as RunPerformance["metrics"];
    if (!rounds.length && !metrics.length) return undefined;
    const sorted = rounds.map((item) => item.round_ms).sort((a, b) => a - b);
    return { sampledRounds: rounds.length, toolCalls: rounds.reduce((sum, item) => sum + item.tool_calls, 0),
      p95RoundMs: sorted[Math.max(0, Math.ceil(sorted.length * .95) - 1)] ?? 0,
      metrics, slowest: [...rounds].sort((a, b) => b.round_ms - a.round_ms).slice(0, 5).map((item) => ({
        round: item.round, kind: item.kind, milliseconds: item.round_ms, toolCalls: item.tool_calls,
      })) };
  } catch { return undefined; }
  finally { db?.close(); }
}
