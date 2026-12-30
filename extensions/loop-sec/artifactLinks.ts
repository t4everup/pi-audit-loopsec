/** Bounded, reproducible checks for specific links between different original files or artifacts. */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";

import { binaryProofContainsAddress, readBinaryVerifications } from "./binaryPathVerifier.js";
import { sourceFileFingerprint, sourceLineFingerprint } from "./sourceInventory.js";
import { artifactHashMatches, readTargetManifest } from "./targetManifest.js";
import { listRuns, loadSec, loadSecIn, nowIso, resolveRunDir, secStateDir } from "./store.js";
import type { TreeSnapshot } from "./types.js";

type SourceAnchor = { kind: "source"; file: string; sha256: string; line: number };
type BinaryAnchor = { kind: "binary"; file: string; sha256: string; address: string };
export type ArtifactLinkClaim =
  | { kind: "pyc-config-read"; from: SourceAnchor; to: BinaryAnchor; literal: string }
  | { kind: "pyc-import-call"; from: BinaryAnchor; to: BinaryAnchor; module: string; member: string }
  | { kind: "elf-symbol-bind"; from: BinaryAnchor; to: BinaryAnchor; symbol: string };

export interface ArtifactLinkVerification {
  id: string;
  at: string;
  round?: number;
  claim: ArtifactLinkClaim;
  status: "supported" | "unknown" | "refuted";
  reason: string;
  backend: "pycdas" | "readelf";
  backendPath?: string;
  backendSha256?: string;
  checks: string[];
}

const SHA = /^[a-f0-9]{64}$/;
const ADDRESS = /^0x[0-9a-f]+$/i;
const IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;
const MODULE = /^[A-Za-z_][A-Za-z0-9_.]*$/;
const SYMBOL = /^[A-Za-z_][A-Za-z0-9_.$@+-]*$/;
const MAX_OUTPUT = 4_000_000;

function hash(file: string): string | undefined {
  try {
    const fd = fs.openSync(file, "r");
    const digest = createHash("sha256");
    const chunk = Buffer.allocUnsafe(65_536);
    try {
      for (;;) { const n = fs.readSync(fd, chunk, 0, chunk.length, null); if (!n) break; digest.update(chunk.subarray(0, n)); }
    } finally { fs.closeSync(fd); }
    return digest.digest("hex");
  } catch { return undefined; }
}
function executable(name: string): string | undefined {
  for (const dir of (process.env.PATH ?? "").split(path.delimiter).filter(Boolean)) {
    try {
      const real = fs.realpathSync(path.join(dir, name));
      if (!fs.statSync(real).isFile()) continue;
      fs.accessSync(real, fs.constants.X_OK);
      return real;
    } catch { /* Try the next PATH entry. */ }
  }
  return undefined;
}
function runTool(program: string, args: string[], cwd: string): string | undefined {
  try { return execFileSync(program, args, { cwd, encoding: "utf8", timeout: 30_000,
    maxBuffer: MAX_OUTPUT, stdio: ["ignore", "pipe", "pipe"] }); }
  catch { return undefined; }
}
function coordinate(value: string): number | undefined {
  if (!ADDRESS.test(value)) return undefined;
  const number = Number.parseInt(value.slice(2), 16);
  return Number.isSafeInteger(number) && number >= 0 ? number : undefined;
}
function manifestKind(root: string, file: string, sha256: string): string | undefined {
  const item = readTargetManifest(root)?.artifacts.find((entry) => entry.file === file && entry.sha256 === sha256);
  return item && artifactHashMatches(root, file, sha256) ? item.kind : undefined;
}
function validClaim(claim: ArtifactLinkClaim): string | undefined {
  if (!claim || !["pyc-config-read", "pyc-import-call", "elf-symbol-bind"].includes(claim.kind)) return "unknown link kind";
  const from = claim.from;
  const to = claim.to;
  if (!from || !to || typeof from.file !== "string" || typeof to.file !== "string" ||
      !from.file || !to.file || from.file === to.file || !SHA.test(from.sha256) || !SHA.test(to.sha256) ||
      to.kind !== "binary" || !ADDRESS.test(to.address)) return "two distinct original files and current SHA-256 coordinates are required";
  if (claim.kind === "pyc-config-read") {
    if (from.kind !== "source" || !Number.isSafeInteger(from.line) || from.line < 1 ||
        typeof claim.literal !== "string" || !claim.literal || claim.literal.length > 240) return "source line and literal config path are required";
  } else if (from.kind !== "binary" || !ADDRESS.test(from.address)) return "binary source address is required";
  if (claim.kind === "pyc-import-call" && (!MODULE.test(claim.module) || !IDENT.test(claim.member))) {
    return "Python module and member names must be exact identifiers";
  }
  if (claim.kind === "elf-symbol-bind" && !SYMBOL.test(claim.symbol)) return "ELF symbol must be an exact name";
  return undefined;
}

type Operation = { at: number; opcode: string; operand: string };
type CodeBlock = { object: string; ops: Operation[] };
function pycBlocks(output: string): CodeBlock[] {
  const names = new Map<number, string>();
  const blocks: CodeBlock[] = [];
  let active: { indent: number; block: CodeBlock } | undefined;
  for (const line of output.split(/\r?\n/)) {
    const name = /^(\s*)Object Name:\s*(\S+)\s*$/.exec(line);
    if (name) { names.set(name[1]!.length, name[2]!); continue; }
    const disassembly = /^(\s*)\[Disassembly\]\s*$/.exec(line);
    if (disassembly) {
      const indent = disassembly[1]!.length;
      const block: CodeBlock = { object: names.get(indent) ?? "unknown", ops: [] };
      blocks.push(block);
      active = { indent, block };
      continue;
    }
    const op = /^(\s*)(\d+)\s+([A-Z_]+)\s*(.*)$/.exec(line);
    if (active && op && op[1]!.length > active.indent) {
      active.block.ops.push({ at: Number(op[2]), opcode: op[3]!, operand: op[4]!.trim() });
    } else if (active && line.trim() && line.length - line.trimStart().length <= active.indent) active = undefined;
  }
  return blocks;
}
function operandIs(value: string, name: string): boolean {
  return value === name || value.endsWith(`: ${name}`) || value.endsWith(`: '${name}'`);
}
function result(status: ArtifactLinkVerification["status"], reason: string, checks: string[]):
  Pick<ArtifactLinkVerification, "status" | "reason" | "checks"> { return { status, reason, checks }; }

function verifyPycConfig(root: string, claim: Extract<ArtifactLinkClaim, { kind: "pyc-config-read" }>,
  backend: string): Pick<ArtifactLinkVerification, "status" | "reason" | "checks"> {
  if (sourceFileFingerprint(root, claim.from.file) !== claim.from.sha256 ||
      !sourceLineFingerprint(root, claim.from.file, claim.from.line) ||
      manifestKind(root, claim.to.file, claim.to.sha256) !== "pyc") return result("unknown", "source line or compiled artifact is absent or changed", []);
  const expected = path.posix.normalize(path.posix.join(path.posix.dirname(claim.to.file), claim.literal));
  if (expected !== claim.from.file) return result("unknown", "the literal does not resolve to this original config file beside the bytecode", []);
  const address = coordinate(claim.to.address);
  const output = runTool(backend, [path.resolve(root, claim.to.file)], root);
  if (address === undefined || !output) return result("unknown", "pycdas could not inspect the current bytecode", []);
  const blocks = pycBlocks(output);
  const matches = blocks.flatMap((block) => block.ops.flatMap((op, index) =>
    op.at === address && /^(?:LOAD_NAME|LOAD_GLOBAL)$/.test(op.opcode) && operandIs(op.operand, "open") &&
    block.ops.slice(index + 1, index + 4).some((next) => next.opcode === "LOAD_CONST" &&
      operandIs(next.operand, claim.literal)) &&
    block.ops.slice(index + 1, index + 6).some((next) => /^CALL/.test(next.opcode))
      ? [block.object] : []));
  return matches.length === 1
    ? result("supported", `bytecode at ${claim.to.address} reads the named local config file; deployment and auth ordering remain separate`,
      [`pycdas found open + ${claim.literal} + call in ${matches[0]}`])
    : result("unknown", "no unique config-read call at the claimed bytecode address", []);
}

function verifyPycCall(root: string, claim: Extract<ArtifactLinkClaim, { kind: "pyc-import-call" }>,
  backend: string): Pick<ArtifactLinkVerification, "status" | "reason" | "checks"> {
  if (manifestKind(root, claim.from.file, claim.from.sha256) !== "pyc" ||
      manifestKind(root, claim.to.file, claim.to.sha256) !== "pyc") return result("unknown", "compiled artifacts are absent or changed", []);
  const expected = path.posix.normalize(path.posix.join(path.posix.dirname(claim.from.file),
    ...claim.module.split("."))) + ".pyc";
  if (expected !== claim.to.file) return result("unknown", "module name does not resolve to the claimed adjacent bytecode file", []);
  const fromText = runTool(backend, [path.resolve(root, claim.from.file)], root);
  const toText = runTool(backend, [path.resolve(root, claim.to.file)], root);
  const address = coordinate(claim.from.address);
  const targetAddress = coordinate(claim.to.address);
  if (!fromText || !toText || address === undefined || targetAddress === undefined) {
    return result("unknown", "pycdas could not inspect both current bytecode files", []);
  }
  const source = pycBlocks(fromText);
  const target = pycBlocks(toText);
  const imported = source.some((block) => block.ops.some((op) =>
    op.opcode === "IMPORT_NAME" && operandIs(op.operand, claim.module)));
  const calls = source.flatMap((block) => block.ops.flatMap((op, index) =>
    op.at === address && /^(?:LOAD_METHOD|LOAD_ATTR)$/.test(op.opcode) &&
    operandIs(op.operand, claim.member) &&
    block.ops.slice(Math.max(0, index - 3), index).some((prior) =>
      /^(?:LOAD_NAME|LOAD_GLOBAL|LOAD_FAST)$/.test(prior.opcode) && operandIs(prior.operand, claim.module)) &&
    block.ops.slice(index + 1, index + 12).some((next) => /^CALL/.test(next.opcode))
      ? [block.object] : []));
  const definitions = target.filter((block) => block.object === claim.member &&
    block.ops.some((op) => op.at === targetAddress));
  return imported && calls.length === 1 && definitions.length === 1
    ? result("supported", `bytecode imports ${claim.module}, calls ${claim.member} at ${claim.from.address}, and the adjacent module defines it; runtime import resolution remains separate`,
      [`source call in ${calls[0]}`, `target function ${claim.member}@${claim.to.address}`])
    : result("unknown", "module import, direct member call or target definition is not uniquely established", []);
}

function symbolRows(output: string, symbol: string): { address: string; ndx: string }[] {
  return output.split(/\r?\n/).flatMap((line) => {
    const row = /^\s*\d+:\s+([0-9a-fA-F]+)\s+\d+\s+\S+\s+\S+\s+\S+\s+(\S+)\s+(\S+)/.exec(line);
    return row && row[3]!.split("@")[0] === symbol ? [{ address: row[1]!, ndx: row[2]! }] : [];
  });
}
function verifyElfSymbol(root: string, claim: Extract<ArtifactLinkClaim, { kind: "elf-symbol-bind" }>,
  backend: string): Pick<ArtifactLinkVerification, "status" | "reason" | "checks"> {
  if (manifestKind(root, claim.from.file, claim.from.sha256) !== "elf" ||
      manifestKind(root, claim.to.file, claim.to.sha256) !== "elf") return result("unknown", "ELF artifacts are absent or changed", []);
  const source = path.resolve(root, claim.from.file);
  const target = path.resolve(root, claim.to.file);
  const [sourceSymbols, targetSymbols, relocations, dynamics] = [
    runTool(backend, ["-W", "--dyn-syms", source], root),
    runTool(backend, ["-W", "--dyn-syms", target], root),
    runTool(backend, ["-Wr", source], root),
    runTool(backend, ["-d", source], root),
  ];
  if (!sourceSymbols || !targetSymbols || !relocations || !dynamics) return result("unknown", "readelf could not inspect both originals", []);
  const sourceUndefined = symbolRows(sourceSymbols, claim.symbol).some((row) => row.ndx === "UND");
  const defined = symbolRows(targetSymbols, claim.symbol).filter((row) => row.ndx !== "UND");
  const targetAddress = coordinate(claim.to.address);
  const addressMatches = targetAddress !== undefined && defined.some((row) => Number.parseInt(row.address, 16) === targetAddress);
  const relocated = relocations.split(/\r?\n/).some((line) =>
    new RegExp(`(?:^|\\s)${claim.symbol.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:@[^\\s]+)?(?:\\s|$)`).test(line));
  const needed = dynamics.includes(`Shared library: [${path.basename(claim.to.file)}]`);
  return sourceUndefined && defined.length === 1 && addressMatches && relocated && needed
    ? result("supported", `ELF import/relocation of ${claim.symbol} matches the original shared library export at ${claim.to.address}; an actual call and loaded library identity require separate proof`,
      [`source UND ${claim.symbol}`, `relocation ${claim.symbol}`, `DT_NEEDED ${path.basename(claim.to.file)}`, `target ${claim.symbol}@${claim.to.address}`])
    : result("unknown", "ELF import, relocation, dependency or exact export address is not uniquely established", []);
}

export function linkLogPath(projectRoot: string, runDir?: string): string {
  const dir = runDir === undefined ? secStateDir(projectRoot) : resolveRunDir(projectRoot, runDir);
  if (!dir) throw new Error("invalid artifact-link run directory");
  return path.join(dir, "artifact-links.jsonl");
}
export function readLinkVerifications(projectRoot: string, runDir?: string): ArtifactLinkVerification[] {
  try { return fs.readFileSync(linkLogPath(projectRoot, runDir), "utf8").split("\n").flatMap((line) => {
    if (!line.trim()) return [];
    try { const value = JSON.parse(line) as ArtifactLinkVerification;
      return /^L-\d+$/.test(value.id) && !validClaim(value.claim) &&
        ["supported", "unknown", "refuted"].includes(value.status) &&
        (value.backend === "pycdas" || value.backend === "readelf") ? [value] : []; } catch { return []; }
  }); } catch { return []; }
}

export function linksForSnapshot(projectRoot: string, snapshot: TreeSnapshot): ArtifactLinkVerification[] {
  if (!snapshot.loop) return readLinkVerifications(projectRoot);
  const matching = listRuns(projectRoot).filter((run) => {
    const loop = loadSecIn(projectRoot, run.dir)?.snapshot.loop;
    return loop?.startedAt === snapshot.loop!.startedAt && loop?.objective === snapshot.loop!.objective;
  });
  return matching.length === 1 ? readLinkVerifications(projectRoot, matching[0]!.dir) : [];
}

export function linkMatchesAnchors(proof: ArtifactLinkVerification, from: SourceAnchor | BinaryAnchor,
  to: BinaryAnchor): boolean {
  const left = proof.claim.from;
  const right = proof.claim.to;
  return left.kind === from.kind && left.file === from.file && left.sha256 === from.sha256 &&
    (left.kind === "source" && from.kind === "source" ? left.line === from.line :
      left.kind === "binary" && from.kind === "binary" && coordinate(left.address) === coordinate(from.address)) &&
    right.file === to.file && right.sha256 === to.sha256 && coordinate(right.address) === coordinate(to.address);
}

export function linkVerificationCurrent(projectRoot: string, proof: ArtifactLinkVerification): boolean {
  if (proof.status !== "supported" || !proof.backendPath || !proof.backendSha256 ||
      hash(proof.backendPath) !== proof.backendSha256) return false;
  const from = proof.claim.from;
  const sourceCurrent = from.kind === "source"
    ? sourceFileFingerprint(projectRoot, from.file) === from.sha256 &&
      Boolean(sourceLineFingerprint(projectRoot, from.file, from.line))
    : artifactHashMatches(projectRoot, from.file, from.sha256);
  return sourceCurrent && artifactHashMatches(projectRoot, proof.claim.to.file, proof.claim.to.sha256);
}

export function recordLinkVerification(projectRoot: string, claim: ArtifactLinkClaim):
  { ok: true; value: ArtifactLinkVerification } | { ok: false; error: string } {
  const invalid = validClaim(claim);
  if (invalid) return { ok: false, error: invalid };
  const backendName = claim.kind === "elf-symbol-bind" ? "readelf" : "pycdas";
  const backend = executable(backendName);
  const check = !backend ? result("unknown", `${backendName} is unavailable`, [])
    : claim.kind === "pyc-config-read" ? verifyPycConfig(projectRoot, claim, backend)
      : claim.kind === "pyc-import-call" ? verifyPycCall(projectRoot, claim, backend)
        : verifyElfSymbol(projectRoot, claim, backend);
  const existing = readLinkVerifications(projectRoot);
  const id = `L-${String(existing.reduce((max, item) => Math.max(max, Number(item.id.slice(2)) || 0), 0) + 1).padStart(4, "0")}`;
  const round = loadSec(projectRoot).snapshot.loop?.round;
  const record: ArtifactLinkVerification = { id, at: nowIso(), ...(round ? { round } : {}), claim,
    backend: backendName, ...(backend ? { backendPath: backend, backendSha256: hash(backend) } : {}), ...check };
  try {
    const file = linkLogPath(projectRoot);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.appendFileSync(file, JSON.stringify(record) + "\n", "utf8");
    return { ok: true, value: record };
  } catch (error) { return { ok: false, error: `artifact link could not be recorded: ${String(error)}` }; }
}
