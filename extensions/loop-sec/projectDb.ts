/** Project-level, regenerable SQLite cache. Formal audit records stay in JSONL. */
import * as fs from "node:fs";
import * as path from "node:path";
import { DatabaseSync } from "node:sqlite";

export function projectDbPath(projectRoot: string): string {
  return path.join(projectRoot, ".pi-loopsec", "project", "artifact-index.sqlite");
}

export function openProjectDb(projectRoot: string): DatabaseSync {
  const project = fs.realpathSync(projectRoot);
  const base = path.join(projectRoot, ".pi-loopsec");
  fs.mkdirSync(base, { recursive: true });
  const realBase = fs.realpathSync(base);
  const relative = path.relative(project, realBase);
  if (relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
    throw new Error("goalsec state directory escapes the project");
  }
  const dir = path.join(base, "project");
  if (fs.existsSync(dir) && fs.lstatSync(dir).isSymbolicLink()) throw new Error("index directory is a symlink");
  fs.mkdirSync(dir, { recursive: true });
  if (fs.realpathSync(dir) !== path.join(realBase, "project")) throw new Error("index directory escapes goalsec state");
  const file = projectDbPath(projectRoot);
  if (fs.existsSync(file) && fs.lstatSync(file).isSymbolicLink()) throw new Error("index file is a symlink");
  const db = new DatabaseSync(file);
  try {
  db.exec("PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL;");
  db.exec(`CREATE TABLE IF NOT EXISTS file_state (
    relative_path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, bytes INTEGER NOT NULL,
    mtime_ms REAL NOT NULL, ctime_ms REAL NOT NULL, device TEXT NOT NULL, inode TEXT NOT NULL,
    kind TEXT NOT NULL, original_sha TEXT, validated_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS file_state_original ON file_state(original_sha, kind);`);
  return db;
  } catch (error) { db.close(); throw error; }
}
