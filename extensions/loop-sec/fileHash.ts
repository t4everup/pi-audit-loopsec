/** Streaming SHA-256 for original files, tool binaries and generated evidence. */
import * as fs from "node:fs";
import { createHash } from "node:crypto";

interface CachedHash { identity: string; sha256: string }
const cache = new Map<string, CachedHash>();
// Large decompiled trees contain tens of thousands of small source files. Rechecking their
// stat identities is cheap; rereading every byte on every audit tick is not.
const CACHE_LIMIT = 100_000;

function identity(stat: fs.Stats): string {
  return `${stat.dev}:${stat.ino}:${stat.size}:${stat.mtimeMs}:${stat.ctimeMs}`;
}

/** No file-size cap. A changed file is never cached as a stable original. */
export function sha256File(file: string): string | undefined {
  let fd: number | undefined;
  try {
    fd = fs.openSync(file, "r");
    const before = fs.fstatSync(fd);
    if (!before.isFile()) return undefined;
    const stamp = identity(before);
    const prior = cache.get(file);
    if (prior?.identity === stamp) return prior.sha256;
    const hash = createHash("sha256");
    const chunk = Buffer.allocUnsafe(65_536);
    for (;;) {
      const length = fs.readSync(fd, chunk, 0, chunk.length, null);
      if (length === 0) break;
      hash.update(chunk.subarray(0, length));
    }
    if (identity(fs.fstatSync(fd)) !== stamp) return undefined;
    const sha256 = hash.digest("hex");
    cache.delete(file);
    cache.set(file, { identity: stamp, sha256 });
    if (cache.size > CACHE_LIMIT) cache.delete(cache.keys().next().value!);
    return sha256;
  } catch { return undefined; }
  finally { if (fd !== undefined) fs.closeSync(fd); }
}
