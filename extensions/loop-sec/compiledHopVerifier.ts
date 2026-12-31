/** Exact original-byte checks for one compiled call site. No whole-path claims. */
import * as fs from "node:fs";
import * as path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

import { parseCompiledUnits, type CompiledUnitKind } from "./compiledUnits.js";
import { reserveCompiledHopId } from "./executionIds.js";
import { sha256File } from "./fileHash.js";
import { loadSec, nowIso, resolveRunDir, secStateDir } from "./store.js";
import { artifactHashMatches, readTargetManifest } from "./targetManifest.js";
import { loadToolCatalog } from "./toolCatalog.js";

const runFile = promisify(execFile);
export interface CompiledHopClaim {
  file: string; sha256: string;
  /** PYC code object, .NET Type::Method, or native function start address. */
  from: string;
  /** PYC loaded name, .NET Type::Method, or native direct target address. */
  to: string;
  /** PYC decimal bytecode offset, IL_ hex offset, or native virtual address. */
  at: string;
  opcode?: string;
}
export interface CompiledHopVerification {
  id: string; at: string; round?: number; claim: CompiledHopClaim; kind: CompiledUnitKind;
  status: "supported" | "refuted" | "unknown";
  scope: "symbolic-call-site" | "direct-native-call";
  reason: string; backendPath: string; backendSha256: string;
  observed?: { at: string; opcode: string; target: string };
}

function validClaim(value: CompiledHopClaim): boolean {
  return Boolean(value && typeof value.file === "string" && value.file.trim() &&
    /^[a-f0-9]{64}$/.test(value.sha256) &&
    typeof value.from === "string" && value.from.length > 0 && value.from.length < 300 &&
    typeof value.to === "string" && value.to.length > 0 && value.to.length < 300 &&
    typeof value.at === "string" && value.at.length > 0 && value.at.length < 50 &&
    (value.opcode === undefined || typeof value.opcode === "string" && value.opcode.length < 60));
}

export function compiledHopLogPath(root: string, runDir?: string): string {
  const dir = runDir === undefined ? secStateDir(root) : resolveRunDir(root, runDir);
  if (!dir) throw new Error("invalid compiled-hop run directory");
  return path.join(dir, "compiled-hops.jsonl");
}

export function readCompiledHops(root: string, runDir?: string): CompiledHopVerification[] {
  try {
    return fs.readFileSync(compiledHopLogPath(root, runDir), "utf8").split("\n").flatMap((line) => {
      if (!line.trim()) return [];
      try {
        const item = JSON.parse(line) as CompiledHopVerification;
        return /^H-\d+$/.test(item.id ?? "") && validClaim(item.claim) &&
          ["supported", "refuted", "unknown"].includes(item.status) &&
          ["pyc", "dotnet", "elf", "pe"].includes(item.kind) ? [item] : [];
      } catch { return []; }
    });
  } catch { return []; }
}

export interface HopCurrentCache { originals: Map<string, boolean>; backends: Map<string, boolean> }
export function compiledHopBytesCurrent(root: string, proof: CompiledHopVerification,
  cache?: HopCurrentCache): boolean {
  const originalKey = `${proof.claim.file}\0${proof.claim.sha256}`;
  if (!cache?.originals.has(originalKey)) cache?.originals.set(originalKey,
    artifactHashMatches(root, proof.claim.file, proof.claim.sha256));
  if (!(cache?.originals.get(originalKey) ?? artifactHashMatches(root, proof.claim.file, proof.claim.sha256))) return false;
  try {
    const project = fs.realpathSync(root);
    const backend = fs.realpathSync(proof.backendPath);
    const relative = path.relative(project, backend);
    if (relative === "" || relative !== ".." && !relative.startsWith(`..${path.sep}`) &&
        !path.isAbsolute(relative)) return false;
    const key = `${backend}\0${proof.backendSha256}`;
    if (!cache?.backends.has(key)) cache?.backends.set(key, sha256File(backend) === proof.backendSha256);
    return cache?.backends.get(key) ?? sha256File(backend) === proof.backendSha256;
  } catch { return false; }
}

export function compiledHopCurrent(root: string, proof: CompiledHopVerification,
  cache?: HopCurrentCache): boolean {
  return proof.status === "supported" && compiledHopBytesCurrent(root, proof, cache);
}

export function currentCompiledHops(root: string, runDir?: string): CompiledHopVerification[] {
  const proofs = readCompiledHops(root, runDir);
  const counts = new Map<string, number>();
  for (const proof of proofs) counts.set(proof.id, (counts.get(proof.id) ?? 0) + 1);
  const cache: HopCurrentCache = { originals: new Map(), backends: new Map() };
  return proofs.filter((proof) => counts.get(proof.id) === 1 && compiledHopCurrent(root, proof, cache));
}

function hex(value: string): number | undefined {
  if (!/^0x[0-9a-f]+$/i.test(value)) return undefined;
  const parsed = Number.parseInt(value.slice(2), 16);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : undefined;
}

async function symbolicCheck(file: string, kind: "pyc" | "dotnet", claim: CompiledHopClaim): Promise<
  Pick<CompiledHopVerification, "status" | "reason" | "observed">> {
  const units = [];
  for await (const unit of parseCompiledUnits(file, kind)) if (unit.label === claim.from) units.push(unit);
  if (units.length !== 1) return { status: "unknown",
    reason: `source ${claim.from} is ${units.length ? "ambiguous" : "absent"} in current original-byte analysis` };
  const found = units[0]!.candidateEdges.find((edge) => edge.at.toLowerCase() === claim.at.toLowerCase());
  if (!found) return { status: "unknown", reason: `no supported invoke pattern at ${claim.at} in ${claim.from}` };
  if (kind === "pyc" && !found.directSymbol) return { status: "unknown",
    reason: "the Python callable came through attribute or method lookup; its runtime binding is not fixed" };
  const observed = { at: found.at, opcode: found.opcode, target: found.target };
  return found.target === claim.to && (!claim.opcode || found.opcode === claim.opcode)
    ? { status: "supported", observed,
      reason: "exact original-bytecode symbolic call site matched; runtime binding and argument flow remain unproved" }
    : { status: "refuted", observed,
      reason: found.target !== claim.to
        ? `current original-bytecode call site names ${found.target}, not ${claim.to}`
        : `current original-bytecode opcode is ${found.opcode}, not ${claim.opcode}` };
}

function nativeCheck(output: string, claim: CompiledHopClaim):
  Pick<CompiledHopVerification, "status" | "reason" | "observed"> {
  const from = hex(claim.from);
  const at = hex(claim.at);
  const to = hex(claim.to);
  if (from === undefined || at === undefined || to === undefined) {
    return { status: "unknown", reason: "native checks require exact hexadecimal function, call and target addresses" };
  }
  let parsed: { addr?: number; ops?: Array<{ addr?: number; type?: string;
    opcode?: string; jump?: number }> };
  try { parsed = JSON.parse(output) as typeof parsed; }
  catch { return { status: "unknown", reason: "native analyzer returned invalid JSON" }; }
  if (parsed.addr !== from || !Array.isArray(parsed.ops)) {
    return { status: "unknown", reason: "the named source is not one uniquely analyzed function" };
  }
  const ops = parsed.ops.filter((item) => item.addr === at);
  if (ops.length !== 1 || ops[0]!.type !== "call" ||
      !Number.isSafeInteger(ops[0]!.jump)) {
    return { status: "unknown", reason: "call site is absent, indirect or not a uniquely decoded direct call" };
  }
  const op = ops[0]!;
  const observed = { at: claim.at.toLowerCase(), opcode: op.opcode ?? "call",
    target: `0x${op.jump!.toString(16)}` };
  return op.jump === to && (!claim.opcode || observed.opcode === claim.opcode || claim.opcode === "call")
    ? { status: "supported", observed,
      reason: "exact original direct-call target matched; argument flow, reachability and runtime identity remain unproved" }
    : { status: "refuted", observed,
      reason: op.jump !== to ? `current direct call targets ${observed.target}, not ${claim.to}`
        : `current direct-call instruction is ${observed.opcode}, not ${claim.opcode}` };
}

export async function recordCompiledHop(root: string, claim: CompiledHopClaim,
  signal?: AbortSignal): Promise<{ ok: true; value: CompiledHopVerification } | { ok: false; error: string }> {
  if (!validClaim(claim)) return { ok: false, error: "provide original file/SHA and one exact source, call site and target" };
  const artifact = readTargetManifest(root)?.artifacts.find((item) =>
    item.file === claim.file && item.sha256 === claim.sha256 &&
    ["pyc", "dotnet", "elf", "pe"].includes(item.kind));
  if (!artifact || !artifactHashMatches(root, claim.file, claim.sha256)) {
    return { ok: false, error: "claim must match a current PYC/.NET/ELF/PE original from sec_target" };
  }
  const kind = artifact.kind as CompiledUnitKind;
  if ((kind === "elf" || kind === "pe") &&
      (hex(claim.from) === undefined || hex(claim.to) === undefined || hex(claim.at) === undefined)) {
    return { ok: false, error: "native coordinates must be exact hexadecimal analysis addresses" };
  }
  if (kind === "pyc" && !/^\d+$/.test(claim.at) || kind === "dotnet" && !/^IL_[0-9a-f]+$/i.test(claim.at)) {
    return { ok: false, error: "PYC offsets are decimal; .NET offsets use IL_ hexadecimal notation" };
  }
  const backendId = kind === "pyc" ? "pycdas" : kind === "dotnet" ? "ilspycmd" : "radare2";
  const backend = loadToolCatalog().tools.find((item) => item.id === backendId && item.available && item.resolvedPath);
  if (!backend?.resolvedPath) return { ok: false, error: `${backendId} is unavailable` };
  const backendPath = fs.realpathSync(backend.resolvedPath);
  const project = fs.realpathSync(root);
  const backendRelative = path.relative(project, backendPath);
  if (backendRelative === "" || backendRelative !== ".." &&
      !backendRelative.startsWith(`..${path.sep}`) && !path.isAbsolute(backendRelative)) {
    return { ok: false, error: "an independent verifier backend cannot be loaded from the audited project" };
  }
  const backendSha256 = sha256File(backendPath);
  if (!backendSha256) return { ok: false, error: "verifier backend could not be fingerprinted" };
  let id: string;
  try { id = reserveCompiledHopId(secStateDir(root)); }
  catch (error) { return { ok: false, error: `H-id reservation failed: ${String(error)}` }; }
  const tempRoot = path.join(secStateDir(root), "runtime", "compiled-hop");
  let temp: string;
  try {
    fs.mkdirSync(tempRoot, { recursive: true });
    temp = fs.mkdtempSync(path.join(tempRoot, "check-"));
  } catch (error) { return { ok: false, error: `H-id workspace unavailable: ${String(error)}` }; }
  const original = path.resolve(root, claim.file);
  let checked: Pick<CompiledHopVerification, "status" | "reason" | "observed"> =
    { status: "unknown", reason: "backend did not produce a complete result" };
  const monitor = new AbortController();
  const onAbort = (): void => monitor.abort();
  signal?.addEventListener("abort", onAbort, { once: true });
  if (signal?.aborted) monitor.abort();
  const timer = setInterval(() => {
    try {
      const files = kind === "pyc" ? ["source.pycdas"] : kind === "dotnet"
        ? fs.readdirSync(temp).filter((file) => file.endsWith(".il")) : [];
      if (files.some((file) => fs.statSync(path.join(temp, file)).size > 128_000_000)) monitor.abort();
    } catch { /* No output file yet. */ }
  }, 200);
  try {
    if (kind === "pyc") {
      const output = path.join(temp, "source.pycdas");
      await runFile(backendPath, ["-o", output, original],
        { cwd: temp, timeout: 120_000, maxBuffer: 4_000_000, signal: monitor.signal });
      if (fs.statSync(output).size > 128_000_000) throw new Error("PYC output exceeds the verifier limit");
      checked = await symbolicCheck(output, kind, claim);
    } else if (kind === "dotnet") {
      const type = claim.from.split("::")[0];
      if (!type || !claim.from.includes("::")) throw new Error(".NET source must be Type::Method");
      await runFile(backendPath, ["--disable-updatecheck", "-il", "-t", type, "-o", temp, original],
        { cwd: temp, timeout: 120_000, maxBuffer: 4_000_000, signal: monitor.signal });
      const outputs = fs.readdirSync(temp).filter((file) => file.endsWith(".il"));
      if (outputs.length !== 1) throw new Error("IL output is missing or ambiguous");
      if (fs.statSync(path.join(temp, outputs[0]!)).size > 128_000_000) {
        throw new Error("IL output exceeds the verifier limit");
      }
      checked = await symbolicCheck(path.join(temp, outputs[0]!), kind, claim);
    } else {
      const { stdout } = await runFile(backendPath,
        ["-2", "-q", "-e", "scr.color=0", "-c", `aaa;pdfj @ ${claim.from}`, original],
        { cwd: temp, timeout: 120_000, maxBuffer: 8_000_000, signal: monitor.signal });
      checked = nativeCheck(stdout, claim);
    }
  } catch (error) { checked = { status: "unknown", reason: `original-byte check unavailable: ${String(error).slice(0, 250)}` }; }
  finally {
    clearInterval(timer);
    signal?.removeEventListener("abort", onAbort);
    try { fs.rmSync(temp, { recursive: true, force: true }); } catch { /* Temporary output only. */ }
  }
  if (!artifactHashMatches(root, claim.file, claim.sha256) || sha256File(backendPath) !== backendSha256) {
    checked = { status: "unknown", reason: "original or verifier implementation changed during analysis" };
  }
  const round = loadSec(root).snapshot.loop?.round;
  const value: CompiledHopVerification = { id, at: nowIso(), ...(round ? { round } : {}), claim, kind,
    scope: kind === "elf" || kind === "pe" ? "direct-native-call" : "symbolic-call-site",
    ...checked, backendPath, backendSha256 };
  try { fs.appendFileSync(compiledHopLogPath(root), JSON.stringify(value) + "\n"); }
  catch (error) { return { ok: false, error: `H-id could not be recorded: ${String(error)}` }; }
  return { ok: true, value };
}
