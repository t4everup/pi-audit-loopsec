/** Durable file fingerprints for scan scheduling; final evidence still checks current bytes. */
import * as fs from "node:fs";
import * as path from "node:path";

import { sha256File } from "./fileHash.js";
import { openProjectDb } from "./projectDb.js";

type FileRow = { sha256: string; bytes: number; mtime_ms: number; ctime_ms: number;
  device: string; inode: string };
type Update = { file: string; sha256: string; stat: fs.Stats };

function same(row: FileRow, stat: fs.Stats): boolean {
  return row.bytes === stat.size && row.mtime_ms === stat.mtimeMs && row.ctime_ms === stat.ctimeMs &&
    row.device === String(stat.dev) && row.inode === String(stat.ino);
}

/** One DB connection and batched writes for a whole scan shard or source inventory. */
export function currentProjectHashes(projectRoot: string, files: readonly string[]):
  { hashes: Map<string, string>; cacheHits: number; hashed: number } {
  const hashes = new Map<string, string>();
  const updates: Update[] = [];
  let cacheHits = 0;
  let db: ReturnType<typeof openProjectDb> | undefined;
  try { db = openProjectDb(projectRoot); } catch { /* The cache is optional. */ }
  const get = db?.prepare("SELECT sha256,bytes,mtime_ms,ctime_ms,device,inode FROM file_state WHERE relative_path=?");
  let root: string;
  try { root = fs.realpathSync(projectRoot); }
  catch { db?.close(); return { hashes, cacheHits, hashed: 0 }; }
  for (const file of new Set(files)) {
    try {
      const absolute = fs.realpathSync(path.resolve(root, file));
      const relative = path.relative(root, absolute).split(path.sep).join("/");
      if (relative === ".." || relative.startsWith("../") || path.isAbsolute(relative) || relative !== file) continue;
      const stat = fs.statSync(absolute);
      if (!stat.isFile()) continue;
      const row = get?.get(file) as FileRow | undefined;
      if (row && same(row, stat)) { hashes.set(file, row.sha256); cacheHits++; continue; }
      const sha256 = sha256File(absolute);
      if (!sha256 || !same({ sha256, bytes: stat.size, mtime_ms: stat.mtimeMs,
        ctime_ms: stat.ctimeMs, device: String(stat.dev), inode: String(stat.ino) }, fs.statSync(absolute))) continue;
      hashes.set(file, sha256);
      updates.push({ file, sha256, stat });
    } catch { /* A missing or replaced file is not current. */ }
  }
  if (db && updates.length) {
    try {
      db.exec("BEGIN IMMEDIATE");
      const put = db.prepare(`INSERT INTO file_state
        (relative_path,sha256,bytes,mtime_ms,ctime_ms,device,inode,kind,original_sha,validated_at)
        VALUES(?,?,?,?,?,?,?,'source',NULL,?)
        ON CONFLICT(relative_path) DO UPDATE SET sha256=excluded.sha256,bytes=excluded.bytes,
        mtime_ms=excluded.mtime_ms,ctime_ms=excluded.ctime_ms,device=excluded.device,
        inode=excluded.inode,validated_at=excluded.validated_at`);
      const at = new Date().toISOString();
      for (const item of updates) put.run(item.file, item.sha256, item.stat.size, item.stat.mtimeMs,
        item.stat.ctimeMs, String(item.stat.dev), String(item.stat.ino), at);
      db.exec("COMMIT");
    } catch { try { db.exec("ROLLBACK"); } catch { /* Cache only. */ } }
  }
  db?.close();
  return { hashes, cacheHits, hashed: updates.length };
}

/** Materialize original delivery identities without making this cache authoritative. */
export function recordOriginalArtifactStates(projectRoot: string,
  artifacts: readonly { file: string; sha256?: string; kind: string }[]): void {
  if (!artifacts.some((item) => item.sha256)) return;
  let db: ReturnType<typeof openProjectDb> | undefined;
  try {
    db = openProjectDb(projectRoot);
    const root = fs.realpathSync(projectRoot);
    db.exec("BEGIN IMMEDIATE");
    const put = db.prepare(`INSERT INTO file_state
      (relative_path,sha256,bytes,mtime_ms,ctime_ms,device,inode,kind,original_sha,validated_at)
      VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(relative_path) DO UPDATE SET sha256=excluded.sha256,
      bytes=excluded.bytes,mtime_ms=excluded.mtime_ms,ctime_ms=excluded.ctime_ms,
      device=excluded.device,inode=excluded.inode,kind=excluded.kind,
      original_sha=excluded.original_sha,validated_at=excluded.validated_at`);
    const at = new Date().toISOString();
    for (const artifact of artifacts) {
      if (!artifact.sha256) continue;
      const absolute = fs.realpathSync(path.resolve(root, artifact.file));
      if (path.relative(root, absolute).split(path.sep).join("/") !== artifact.file ||
          sha256File(absolute) !== artifact.sha256) continue;
      const stat = fs.statSync(absolute);
      put.run(artifact.file, artifact.sha256, stat.size, stat.mtimeMs, stat.ctimeMs,
        String(stat.dev), String(stat.ino), `original-${artifact.kind}`, artifact.sha256, at);
    }
    db.exec("COMMIT");
  } catch { try { db?.exec("ROLLBACK"); } catch { /* Cache only. */ } }
  finally { db?.close(); }
}
