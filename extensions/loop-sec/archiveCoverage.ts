/** Exact JAR/WAR class-entry ledger tied to one original and one generated-file manifest. */
import * as fs from "node:fs";
import * as path from "node:path";
import * as readline from "node:readline";
import { inflateRawSync } from "node:zlib";

import { sha256File } from "./fileHash.js";

export interface ArchiveCoverage {
  originalFile: string;
  originalSha256: string;
  outputManifestSha256: string;
  classCount: number;
  mapped: number;
  unmapped: number;
  nestedArchives: number;
  ledgerPath: string;
  ledgerSha256: string;
}

function readAt(fd: number, position: number, length: number): Buffer {
  const bytes = Buffer.alloc(length);
  if (fs.readSync(fd, bytes, 0, length, position) !== length) throw new Error("truncated ZIP central directory");
  return bytes;
}

function safeNumber(value: bigint): number {
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("ZIP64 size exceeds safe range");
  return Number(value);
}

interface ZipEntry { name: string; flags: number; method: number; packed: number;
  unpacked: number; localOffset: number }

/** ZIP central-directory names are read without decompressing the full archive. */
function zipEntries(file: string): ZipEntry[] {
  const fd = fs.openSync(file, "r");
  try {
    const size = fs.fstatSync(fd).size;
    const tailLength = Math.min(size, 65_557);
    const tail = readAt(fd, size - tailLength, tailLength);
    let eocd = -1;
    for (let index = tail.length - 22; index >= 0; index--) {
      if (tail.readUInt32LE(index) === 0x06054b50) { eocd = index; break; }
    }
    if (eocd < 0) throw new Error("ZIP end-of-central-directory is missing");
    const absoluteEocd = size - tailLength + eocd;
    let count = tail.readUInt16LE(eocd + 10);
    let directorySize = tail.readUInt32LE(eocd + 12);
    let directoryOffset = tail.readUInt32LE(eocd + 16);
    if (count === 0xffff || directorySize === 0xffffffff || directoryOffset === 0xffffffff) {
      const locator = readAt(fd, absoluteEocd - 20, 20);
      if (locator.readUInt32LE(0) !== 0x07064b50) throw new Error("ZIP64 locator is missing");
      const zip64 = readAt(fd, safeNumber(locator.readBigUInt64LE(8)), 56);
      if (zip64.readUInt32LE(0) !== 0x06064b50) throw new Error("ZIP64 directory is missing");
      count = safeNumber(zip64.readBigUInt64LE(32));
      directorySize = safeNumber(zip64.readBigUInt64LE(40));
      directoryOffset = safeNumber(zip64.readBigUInt64LE(48));
    }
    if (count > 1_000_000 || directoryOffset + directorySize > size) throw new Error("ZIP directory exceeds bounds");
    const entries: ZipEntry[] = [];
    let offset = directoryOffset;
    for (let index = 0; index < count; index++) {
      const header = readAt(fd, offset, 46);
      if (header.readUInt32LE(0) !== 0x02014b50) throw new Error("invalid ZIP central-directory entry");
      const nameLength = header.readUInt16LE(28);
      const extraLength = header.readUInt16LE(30);
      const commentLength = header.readUInt16LE(32);
      const name = readAt(fd, offset + 46, nameLength).toString("utf8");
      entries.push({ name, flags: header.readUInt16LE(8), method: header.readUInt16LE(10),
        packed: header.readUInt32LE(20), unpacked: header.readUInt32LE(24),
        localOffset: header.readUInt32LE(42) });
      offset += 46 + nameLength + extraLength + commentLength;
      if (offset > directoryOffset + directorySize) throw new Error("ZIP entry extends past central directory");
    }
    return entries;
  } finally { fs.closeSync(fd); }
}

export function archiveEntries(file: string): { classes: string[]; nested: string[] } {
  const entries = zipEntries(file);
  return { classes: entries.filter((item) => item.name.endsWith(".class") &&
    !/(?:^|\/)(?:module-info|package-info)\.class$/.test(item.name)).map((item) => item.name),
  nested: entries.filter((item) => /\.(?:jar|war|ear)$/i.test(item.name)).map((item) => item.name) };
}

/** Extract exactly one class from current original bytes for an independent javap check. */
export function archiveClassBytes(file: string, name: string, maxBytes = 8_000_000): Buffer | undefined {
  const matches = zipEntries(file).filter((item) => item.name === name);
  if (matches.length !== 1) return undefined;
  const item = matches[0]!;
  if (item.flags & 1 || item.packed === 0xffffffff || item.unpacked === 0xffffffff ||
      item.localOffset === 0xffffffff || item.unpacked > maxBytes || item.packed > maxBytes * 4 ||
      ![0, 8].includes(item.method)) return undefined;
  const fd = fs.openSync(file, "r");
  try {
    const local = readAt(fd, item.localOffset, 30);
    if (local.readUInt32LE(0) !== 0x04034b50 || local.readUInt16LE(8) !== item.method) return undefined;
    const dataOffset = item.localOffset + 30 + local.readUInt16LE(26) + local.readUInt16LE(28);
    if (dataOffset + item.packed > fs.fstatSync(fd).size) return undefined;
    const packed = readAt(fd, dataOffset, item.packed);
    const unpacked = item.method === 0 ? packed : inflateRawSync(packed, { maxOutputLength: maxBytes });
    return unpacked.length === item.unpacked && unpacked.readUInt32BE(0) === 0xcafebabe ? unpacked : undefined;
  } catch { return undefined; }
  finally { fs.closeSync(fd); }
}

export function archiveClassEntries(file: string): string[] { return archiveEntries(file).classes; }

function sourceName(file: string): string | undefined {
  if (!/\.(?:java|kt|smali)$/i.test(file)) return undefined;
  const slash = file.indexOf("/sources/");
  return slash >= 0 ? file.slice(slash + "/sources/".length) :
    file.startsWith("sources/") ? file.slice("sources/".length) : file;
}

/** Unmapped means unknown: renamed, skipped and failed classes are not guessed apart. */
export async function recordArchiveCoverage(input: { runRoot: string; id: string; originalFile: string;
  originalSha256: string; outputManifestPath: string; outputManifestSha256: string }):
  Promise<{ ok: true; value: ArchiveCoverage } | { ok: false; error: string }> {
  if (sha256File(input.originalFile) !== input.originalSha256 ||
      sha256File(input.outputManifestPath) !== input.outputManifestSha256) {
    return { ok: false, error: "original archive or generated-file manifest changed" };
  }
  let entries: ReturnType<typeof archiveEntries>;
  try { entries = archiveEntries(input.originalFile); }
  catch (error) { return { ok: false, error: `class inventory failed: ${String(error)}` }; }
  const sources = new Map<string, { file: string; sha256: string }>();
  try {
    const lines = readline.createInterface({ input: fs.createReadStream(input.outputManifestPath), crlfDelay: Infinity });
    for await (const line of lines) {
      if (!line.trim()) continue;
      const item = JSON.parse(line) as { file?: string; sha256?: string };
      const name = item.file && sourceName(item.file);
      if (name && item.file && item.sha256) sources.set(name, { file: item.file, sha256: item.sha256 });
    }
  } catch (error) { return { ok: false, error: `generated-file inventory is unreadable: ${String(error)}` }; }
  const ledgerDir = path.join(input.runRoot, "archive-coverage");
  const ledgerPath = path.join(ledgerDir, `${input.id}.jsonl`);
  let mapped = 0;
  try {
    fs.mkdirSync(ledgerDir, { recursive: true });
    const fd = fs.openSync(ledgerPath, "w");
    try {
      for (const classEntry of entries.classes) {
        const outer = classEntry.replace(/^(?:WEB-INF|BOOT-INF)\/classes\//, "")
          .replace(/\$[^/]*\.class$/, ".class").replace(/\.class$/, ".java");
        const source = sources.get(outer) ?? sources.get(outer.replace(/\.java$/, ".kt")) ??
          (!outer.includes("/") ? sources.get(`defpackage/${outer}`) : undefined);
        if (source) mapped++;
        fs.writeSync(fd, JSON.stringify({ classEntry, status: source ? "mapped" : "unmapped",
          ...(source ? { derivedFile: source.file, derivedSha256: source.sha256 } : {}) }) + "\n");
      }
      for (const nestedArchive of entries.nested) {
        fs.writeSync(fd, JSON.stringify({ classEntry: nestedArchive, status: "nested" }) + "\n");
      }
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    const ledgerSha256 = sha256File(ledgerPath);
    if (!ledgerSha256 || sha256File(input.originalFile) !== input.originalSha256 ||
        sha256File(input.outputManifestPath) !== input.outputManifestSha256) {
      return { ok: false, error: "archive changed while building the class ledger" };
    }
    return { ok: true, value: { originalFile: input.originalFile, originalSha256: input.originalSha256,
      outputManifestSha256: input.outputManifestSha256, classCount: entries.classes.length,
      mapped, unmapped: entries.classes.length - mapped, nestedArchives: entries.nested.length,
      ledgerPath, ledgerSha256 } };
  } catch (error) { return { ok: false, error: `class ledger could not be written: ${String(error)}` }; }
}

export function archiveCoverageCurrent(projectRoot: string, coverage: ArchiveCoverage | undefined): boolean {
  if (!coverage || !coverage.ledgerPath || !coverage.ledgerSha256) return false;
  try {
    const base = fs.realpathSync(path.join(projectRoot, ".pi-loopsec"));
    const ledger = fs.realpathSync(coverage.ledgerPath);
    const relative = path.relative(base, ledger);
    const root = fs.realpathSync(projectRoot);
    const original = fs.realpathSync(coverage.originalFile);
    const originalRelative = path.relative(root, original);
    return relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative) &&
      originalRelative !== ".." && !originalRelative.startsWith(`..${path.sep}`) &&
      !path.isAbsolute(originalRelative) &&
      sha256File(ledger) === coverage.ledgerSha256 && sha256File(original) === coverage.originalSha256;
  } catch { return false; }
}

/** Formal acceptance rehashes mapped decompiler files; SQLite file metadata cannot settle scope. */
export function mappedArchiveSourcesCurrent(projectRoot: string, coverage: ArchiveCoverage,
  generatedRoot: string): boolean {
  if (!archiveCoverageCurrent(projectRoot, coverage)) return false;
  try {
    const base = fs.realpathSync(path.join(projectRoot, ".pi-loopsec"));
    const root = fs.realpathSync(generatedRoot);
    const relativeRoot = path.relative(base, root);
    if (relativeRoot === ".." || relativeRoot.startsWith(`..${path.sep}`) || path.isAbsolute(relativeRoot)) return false;
    const checked = new Map<string, string>();
    let mapped = 0;
    let unmapped = 0;
    let nested = 0;
    for (const line of fs.readFileSync(coverage.ledgerPath, "utf8").split("\n")) {
      if (!line.trim()) continue;
      const row = JSON.parse(line) as { classEntry?: string; status?: string;
        derivedFile?: string; derivedSha256?: string };
      if (!row.classEntry) return false;
      if (row.status === "nested") { nested++; continue; }
      if (row.status === "unmapped") { unmapped++; continue; }
      if (row.status !== "mapped" || !row.derivedFile || !row.derivedSha256) return false;
      mapped++;
      if (checked.has(row.derivedFile)) {
        if (checked.get(row.derivedFile) !== row.derivedSha256) return false;
        continue;
      }
      const file = fs.realpathSync(path.resolve(root, row.derivedFile));
      if (path.relative(root, file).split(path.sep).join("/") !== row.derivedFile ||
          sha256File(file) !== row.derivedSha256) return false;
      checked.set(row.derivedFile, row.derivedSha256);
    }
    return mapped === coverage.mapped && unmapped === coverage.unmapped &&
      mapped + unmapped === coverage.classCount && nested === coverage.nestedArchives;
  } catch { return false; }
}

export async function listArchiveCoverage(projectRoot: string, coverage: ArchiveCoverage,
  status: "mapped" | "unmapped" | "nested" | "all" = "unmapped", limit = 30): Promise<Array<{
  classEntry: string; status: "mapped" | "unmapped" | "nested"; derivedFile?: string; derivedSha256?: string }>> {
  if (!archiveCoverageCurrent(projectRoot, coverage)) return [];
  const out: Array<{ classEntry: string; status: "mapped" | "unmapped" | "nested";
    derivedFile?: string; derivedSha256?: string }> = [];
  const lines = readline.createInterface({ input: fs.createReadStream(coverage.ledgerPath), crlfDelay: Infinity });
  for await (const line of lines) {
    if (!line.trim()) continue;
    try {
      const item = JSON.parse(line) as typeof out[number];
      if (item.classEntry && (item.status === "mapped" || item.status === "unmapped" ||
          item.status === "nested") &&
          (status === "all" || item.status === status)) out.push(item);
    } catch { /* Invalid rows remain visible through a failed ledger hash check next time. */ }
    if (out.length >= Math.min(200, Math.max(1, Math.floor(limit)))) break;
  }
  return out;
}
