/** Conservative x86-64 ELF call/argument verifier backed by fresh radare2 analysis. */
import * as fs from "node:fs";
import * as path from "node:path";
import { createHash } from "node:crypto";
import { spawn } from "node:child_process";

import { artifactHashMatches, readTargetManifest } from "./targetManifest.js";
import { loadSec, nowIso, resolveRunDir, secStateDir } from "./store.js";

export interface BinaryPathClaim {
  file: string;
  sha256: string;
  source: { kind: "parameter" | "argv"; at: string; carrier: "rdi" };
  calls: { at: string; target: string; carrier: "rdi" }[];
  terminal: { importedFunction: string } | { functionAddress: string };
}
export interface BinaryHopCheck {
  from: string;
  to: string;
  status: "supported" | "unknown" | "refuted";
  reason: string;
  functionName?: string;
  instruction?: string;
}
export interface BinaryPathVerification {
  id?: string;
  at: string;
  round?: number;
  claim: BinaryPathClaim;
  status: "supported" | "unknown" | "refuted";
  /** Parameter forwarding and argv are not proof of a remotely reachable unauthenticated entry. */
  entryScope: "parameter-only" | "local-argv";
  hops: BinaryHopCheck[];
  backend: "radare2";
  backendPath?: string;
  backendSha256?: string;
  note: string;
}

interface R2Op { addr: number; size?: number; type?: string; opcode?: string; jump?: number }
interface R2Function { name?: string; addr: number; ops: R2Op[] }

const hexAddress = (value: string): number | undefined => {
  if (!/^0x[0-9a-f]+$/i.test(value)) return undefined;
  const parsed = Number.parseInt(value.slice(2), 16);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : undefined;
};
const hex = (value: number): string => `0x${value.toString(16)}`;

function validClaim(value: unknown): value is BinaryPathClaim {
  if (!value || typeof value !== "object") return false;
  const claim = value as Partial<BinaryPathClaim>;
  const terminal = claim.terminal as { importedFunction?: unknown; functionAddress?: unknown } | undefined;
  const imported = terminal?.importedFunction;
  const functionAddress = terminal?.functionAddress;
  return typeof claim.file === "string" && claim.file.trim().length > 0 &&
    typeof claim.sha256 === "string" && /^[a-f0-9]{64}$/.test(claim.sha256) &&
    (claim.source?.kind === "parameter" || claim.source?.kind === "argv") &&
    claim.source.carrier === "rdi" && typeof claim.source.at === "string" && Boolean(hexAddress(claim.source.at)) &&
    Array.isArray(claim.calls) && claim.calls.length >= 1 && claim.calls.length <= 8 &&
    claim.calls.every((hop) => hop && hop.carrier === "rdi" && typeof hop.at === "string" &&
      typeof hop.target === "string" && Boolean(hexAddress(hop.at)) && Boolean(hexAddress(hop.target))) &&
    (typeof imported === "string" && /^[\w.@+\-]{1,120}$/.test(imported) && functionAddress === undefined ||
      typeof functionAddress === "string" && Boolean(hexAddress(functionAddress)) && imported === undefined);
}

export function binaryProofContainsAddress(proof: BinaryPathVerification, address: string): boolean {
  const sought = hexAddress(address);
  return sought !== undefined && [proof.claim.source.at,
    ...proof.claim.calls.flatMap((step) => [step.at, step.target])]
    .some((candidate) => hexAddress(candidate) === sought);
}

function r2Path(): string | undefined {
  for (const dir of (process.env.PATH ?? "").split(path.delimiter)) {
    try {
      const file = fs.realpathSync(path.join(dir, "r2"));
      fs.accessSync(file, fs.constants.X_OK);
      return file;
    } catch { /* Continue. */ }
  }
  try { return fs.realpathSync("/home/ubuntu/a_tools/radare2/bin/r2"); }
  catch { return undefined; }
}

function fileSha256(file: string): string | undefined {
  try {
    const stat = fs.statSync(file);
    if (!stat.isFile() || stat.size > 50_000_000) return undefined;
    return createHash("sha256").update(fs.readFileSync(file)).digest("hex");
  } catch { return undefined; }
}

async function r2Json(program: string, binary: string, command: string, workingDir: string,
  signal?: AbortSignal): Promise<{ ok: true; value: unknown } | { ok: false; reason: string }> {
  return await new Promise((resolve) => {
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(program, ["-2", "-q", "-e", "scr.color=0", "-c", command, binary],
        { cwd: workingDir, stdio: ["ignore", "pipe", "pipe"], ...(signal ? { signal } : {}) });
    } catch (error) { resolve({ ok: false, reason: `radare2 did not start: ${String(error)}` }); return; }
    let output = "";
    let error = "";
    let oversized = false;
    let timedOut = false;
    let stopped = false;
    let forceTimer: ReturnType<typeof setTimeout> | undefined;
    const stop = (): void => {
      if (stopped) return;
      stopped = true;
      child.kill("SIGTERM");
      forceTimer = setTimeout(() => child.kill("SIGKILL"), 5_000);
    };
    const onOutput = (chunk: Buffer): void => {
      if (output.length + chunk.length > 4_000_000) { oversized = true; stop(); return; }
      output += chunk.toString("utf8");
    };
    child.stdout?.on("data", onOutput);
    child.stderr?.on("data", (chunk: Buffer) => { error = (error + chunk.toString("utf8")).slice(-1_000); });
    child.on("error", (cause) => { error = String(cause); });
    const onAbort = (): void => stop();
    signal?.addEventListener("abort", onAbort, { once: true });
    const timer = setTimeout(() => { timedOut = true; stop(); }, 30_000);
    child.on("close", (code) => {
      clearTimeout(timer);
      if (forceTimer) clearTimeout(forceTimer);
      signal?.removeEventListener("abort", onAbort);
      if (oversized) { resolve({ ok: false, reason: "radare2 JSON exceeded the 4 MB bound" }); return; }
      if (timedOut) { resolve({ ok: false, reason: "radare2 analysis timed out" }); return; }
      if (code !== 0 || !output.trim()) { resolve({ ok: false, reason: `radare2 returned ${code ?? "no exit"}: ${error.slice(0, 240)}` }); return; }
      try { resolve({ ok: true, value: JSON.parse(output.trim()) }); }
      catch { resolve({ ok: false, reason: "radare2 did not return one parseable JSON document" }); }
    });
  });
}

function writesCarrier(opcode: string, carrier: "rdi" | "rsi"): boolean {
  const normalized = opcode.toLowerCase().trim();
  if (/^(?:cmp|test|push)\b/.test(normalized)) return false;
  // xchg changes both operands; string operations advance rdi implicitly. Treat any
  // instruction outside the simple, explicit-destination subset as unproved.
  if (/^(?:(?:rep(?:e|ne|z|nz)?\s+)?(?:movs|stos|scas|cmps|lods)[a-z]*|xchg|xadd|cmpxchg|syscall|sysenter|int)\b/.test(normalized)) return true;
  if (!/^(?:mov|movzx|movsx|movsxd|movabs|lea|add|sub|and|or|xor|adc|sbb|inc|dec|neg|not|shl|shr|sar|sal|rol|ror|imul|pop|set[a-z]+|cmov[a-z]+|nop|endbr64|pause|cld|std)\b/.test(normalized)) return true;
  const destination = /^\S+\s+([^,]+)(?:,|$)/.exec(normalized)?.[1]?.trim() ?? "";
  return (carrier === "rdi" ? /^(?:rdi|edi|di|dil)$/.test(destination) || /\[(?:rdi|edi)(?:\s*[+\-\]])/.test(destination)
    : /^(?:rsi|esi|si|sil)$/.test(destination) || /\[(?:rsi|esi)(?:\s*[+\-\]])/.test(destination));
}

function checkMainArgv(func: R2Function, bindingAt: number): string | undefined {
  const byAddress = new Map(func.ops.map((op) => [op.addr, op]));
  const queue: { at: number; unsafe?: string }[] = [{ at: func.addr }];
  const seen = new Set<string>();
  let reached = false;
  while (queue.length > 0) {
    const state = queue.shift()!;
    if (state.at === bindingAt) {
      if (state.unsafe) return state.unsafe;
      reached = true;
      continue;
    }
    if (state.at < func.addr || state.at > bindingAt) continue;
    const key = `${state.at}:${state.unsafe ?? "safe"}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const op = byAddress.get(state.at);
    if (!op || !Number.isSafeInteger(op.size) || op.size! < 1) {
      return `radare2 instruction coverage is incomplete before argv binding at ${hex(state.at)}`;
    }
    if (op.type === "ret") continue;
    if (op.type === "switch" || op.type === "ujmp") return `unresolved control flow before argv binding at ${hex(op.addr)}`;
    const unsafe = state.unsafe ?? (["call", "ucall", "icall"].includes(op.type ?? "")
      ? `a call before argv binding at ${hex(op.addr)} may change rsi`
      : writesCarrier(op.opcode ?? "", "rsi") && op.type !== "cjmp" && op.type !== "jmp"
        ? `rsi is overwritten before argv binding at ${hex(op.addr)}` : undefined);
    const next = op.addr + op.size!;
    if (op.type === "cjmp" || op.type === "jmp") {
      if (!Number.isSafeInteger(op.jump)) return `unresolved branch before argv binding at ${hex(op.addr)}`;
      queue.push({ at: op.jump!, unsafe });
      if (op.type === "cjmp") queue.push({ at: next, unsafe });
    } else {
      queue.push({ at: next, unsafe });
    }
  }
  return reached ? undefined : "no path from main entry reaches the claimed argv binding";
}

function checkForwarding(func: R2Function, start: number, callAt: number, carrier: "rdi"): string | undefined {
  if (callAt < start) return "call precedes the claimed input binding";
  const operations = func.ops.filter((op) => op.addr >= start && op.addr < callAt);
  let cursor = start;
  for (const op of operations) {
    if (op.addr !== cursor || !Number.isSafeInteger(op.size) || op.size! < 1) {
      return `radare2 instruction coverage is incomplete at ${hex(cursor)}`;
    }
    cursor = op.addr + op.size!;
    if (["call", "ucall", "icall", "jmp", "ujmp", "cjmp", "ret", "switch"].includes(op.type ?? "")) {
      return `control-flow or another call at ${hex(op.addr)} interrupts straight-line forwarding`;
    }
    if (writesCarrier(op.opcode ?? "", carrier)) return `${carrier} is overwritten at ${hex(op.addr)}: ${op.opcode ?? "?"}`;
  }
  if (cursor !== callAt) return `radare2 instruction coverage ends at ${hex(cursor)}, before the call`;
  return undefined;
}

export async function verifyBinaryPath(projectRoot: string, claim: BinaryPathClaim,
  signal?: AbortSignal): Promise<BinaryPathVerification> {
  const at = nowIso();
  const entryScope = claim?.source?.kind === "argv" ? "local-argv" as const : "parameter-only" as const;
  const base = { at, claim, entryScope, backend: "radare2" as const };
  const unknown = (note: string, hops: BinaryHopCheck[] = []): BinaryPathVerification =>
    ({ ...base, status: "unknown", hops, note });
  if (!validClaim(claim)) return unknown("invalid binary path coordinates, terminal or carrier");
  const importedFunction = "importedFunction" in claim.terminal ? claim.terminal.importedFunction : undefined;
  const functionAddress = "functionAddress" in claim.terminal ? claim.terminal.functionAddress : undefined;
  const manifest = readTargetManifest(projectRoot);
  if (!manifest?.artifacts.some((item) => item.file === claim.file && item.sha256 === claim.sha256 && item.kind === "elf") ||
      !artifactHashMatches(projectRoot, claim.file, claim.sha256)) return unknown("original ELF is missing or its SHA-256 changed");
  const program = r2Path();
  if (!program) return unknown("radare2 is unavailable");
  const binary = path.resolve(projectRoot, claim.file);
  const work = path.join(secStateDir(projectRoot), "binary-verifier");
  fs.mkdirSync(work, { recursive: true });
  const backendSha256 = fileSha256(program);
  const identity = { backendPath: program, ...(backendSha256 ? { backendSha256 } : {}) };
  const info = await r2Json(program, binary, "ij", work, signal);
  if (!info.ok) return { ...unknown(info.reason), ...identity };
  const bin = (info.value as { bin?: { arch?: string; bits?: number; bintype?: string } })?.bin;
  if (bin?.arch !== "x86" || bin.bits !== 64 || bin.bintype?.toLowerCase() !== "elf") {
    return { ...unknown("only x86-64 ELF is independently checked by this backend"), ...identity };
  }
  let imports: { name?: string; plt?: number }[] = [];
  if (importedFunction) {
    const importsResult = await r2Json(program, binary, "iij", work, signal);
    if (!importsResult.ok || !Array.isArray(importsResult.value)) return { ...unknown("ELF imports could not be checked"), ...identity };
    imports = importsResult.value as { name?: string; plt?: number }[];
  }
  const hops: BinaryHopCheck[] = [];
  let deepAnalysis = false;
  const functionAt = async (address: string): Promise<{ ok: true; func: R2Function } | { ok: false; reason: string }> => {
    const inspect = async (mode: "aa" | "aaa") => {
      const result = await r2Json(program, binary, `${mode}; pdfj @ ${address}`, work, signal);
      const func = result.ok ? result.value as R2Function : undefined;
      return { result, func: func && Number.isSafeInteger(func.addr) && Array.isArray(func.ops) ? func : undefined };
    };
    const first = await inspect(deepAnalysis ? "aaa" : "aa");
    if (first.func) return { ok: true, func: first.func };
    if (deepAnalysis || !first.result.ok && !/^radare2 returned 0:/.test(first.result.reason)) {
      return { ok: false, reason: first.result.ok ? `radare2 returned no function at ${address}` : first.result.reason };
    }
    // Fast analysis may omit a function even when the original ELF contains it. Retry once with
    // deeper bounded analysis, then reuse that mode for later call and terminal checks.
    deepAnalysis = true;
    const second = await inspect("aaa");
    return second.func ? { ok: true, func: second.func } :
      { ok: false, reason: second.result.ok ? `radare2 returned no function at ${address} after aaa` :
        `radare2 could not resolve ${address} after aaa: ${second.result.reason}` };
  };
  let expectedFunction: number | undefined;
  for (let index = 0; index < claim.calls.length; index++) {
    const step = claim.calls[index]!;
    const callAt = hexAddress(step.at)!;
    const target = hexAddress(step.target)!;
    const result = await functionAt(step.at);
    if (!result.ok) return { ...unknown(result.reason, hops), ...identity };
    const func = result.func;
    const op = func.ops.find((item) => item.addr === callAt);
    const check: BinaryHopCheck = { from: step.at, to: step.target, status: "unknown", reason: "unverified",
      ...(func.name ? { functionName: func.name } : {}), ...(op?.opcode ? { instruction: op.opcode } : {}) };
    if (expectedFunction !== undefined && func.addr !== expectedFunction) {
      check.status = "refuted"; check.reason = `next call is in ${hex(func.addr)}, not the previous direct target ${hex(expectedFunction)}`;
      hops.push(check);
      if (!artifactHashMatches(projectRoot, claim.file, claim.sha256)) return { ...unknown("original ELF changed during verification", hops), ...identity };
      return { ...base, ...identity, status: "refuted", hops, note: check.reason };
    }
    if (!op || op.type !== "call" || !Number.isSafeInteger(op.jump)) {
      check.reason = "call address is not a recognized direct call";
      hops.push(check); return { ...unknown(check.reason, hops), ...identity };
    }
    if (op.jump !== target) {
      check.status = "refuted"; check.reason = `instruction calls ${hex(op.jump!)}, not ${step.target}`;
      hops.push(check);
      if (!artifactHashMatches(projectRoot, claim.file, claim.sha256)) return { ...unknown("original ELF changed during verification", hops), ...identity };
      return { ...base, ...identity, status: "refuted", hops, note: check.reason };
    }
    let start = func.addr;
    if (index === 0) {
      const sourceAt = hexAddress(claim.source.at)!;
      if (claim.source.kind === "parameter") {
        if (sourceAt !== func.addr) { check.reason = "parameter source must be the function entry"; hops.push(check); return { ...unknown(check.reason, hops), ...identity }; }
      } else {
        if (!/^(?:main|sym\.main)$/.test(func.name ?? "")) { check.reason = "argv binding must be in the identified main function"; hops.push(check); return { ...unknown(check.reason, hops), ...identity }; }
        const binding = func.ops.find((item) => item.addr === sourceAt);
        if (!binding || !/^mov rdi, (?:qword )?\[rsi \+ 8\]$/i.test(binding.opcode ?? "")) {
          check.reason = "the claimed address does not load argv[1] into rdi";
          hops.push(check); return { ...unknown(check.reason, hops), ...identity };
        }
        const argvSourceGap = checkMainArgv(func, sourceAt);
        if (argvSourceGap) { check.reason = argvSourceGap; hops.push(check); return { ...unknown(argvSourceGap, hops), ...identity }; }
        start = sourceAt + (binding.size ?? 0);
      }
    }
    const lost = checkForwarding(func, start, callAt, "rdi");
    if (lost) { check.reason = lost; hops.push(check); return { ...unknown(lost, hops), ...identity }; }
    check.status = "supported";
    check.reason = `direct call and straight-line rdi forwarding verified in ${func.name ?? hex(func.addr)}`;
    hops.push(check);
    expectedFunction = target;
  }
  const last = claim.calls.at(-1)!;
  const target = hexAddress(last.target)!;
  if (importedFunction) {
    const imported = imports.some((item) => item.plt === target &&
      item.name?.replace(/@.*/, "") === importedFunction);
    if (!imported) return { ...unknown(`${last.target} is not the claimed ${importedFunction} import`, hops), ...identity };
  } else {
    if (target !== hexAddress(functionAddress!)) return { ...unknown("the final direct target differs from the claimed function address", hops), ...identity };
    const endpoint = await functionAt(functionAddress!);
    if (!endpoint.ok || endpoint.func.addr !== target) {
      return { ...unknown(`the final target is not a recognized function entry: ${endpoint.ok ? "address mismatch" : endpoint.reason}`, hops), ...identity };
    }
  }
  if (!artifactHashMatches(projectRoot, claim.file, claim.sha256)) {
    return { ...unknown("original ELF changed during verification", hops), ...identity };
  }
  return { ...base, ...identity, status: "supported", hops,
    note: `Direct x86-64 rdi forwarding reaches ${importedFunction ? `imported ${importedFunction}` : `function ${functionAddress}`}; external entry, authentication and exploit effect remain separate questions.` };
}

export function binaryVerificationLogPath(projectRoot: string, runDir?: string): string {
  const dir = runDir === undefined ? secStateDir(projectRoot) : resolveRunDir(projectRoot, runDir);
  if (!dir) throw new Error("invalid binary verification run directory");
  return path.join(dir, "binary-verifications.jsonl");
}

export function readBinaryVerifications(projectRoot: string, runDir?: string): BinaryPathVerification[] {
  try {
    return fs.readFileSync(binaryVerificationLogPath(projectRoot, runDir), "utf8").split("\n").flatMap((line) => {
      if (!line.trim()) return [];
      try {
        const value = JSON.parse(line) as BinaryPathVerification;
        return value.id && /^B-\d+$/.test(value.id) && ["supported", "unknown", "refuted"].includes(value.status) &&
          validClaim(value.claim) && Array.isArray(value.hops) && value.backend === "radare2" ? [value] : [];
      } catch { return []; }
    });
  } catch { return []; }
}

export async function recordBinaryVerification(projectRoot: string, claim: BinaryPathClaim, signal?: AbortSignal):
  Promise<{ ok: true; value: BinaryPathVerification } | { ok: false; error: string }> {
  if (!validClaim(claim)) return { ok: false, error: "invalid binary path coordinates, terminal or carrier" };
  const result = await verifyBinaryPath(projectRoot, claim, signal);
  const existing = readBinaryVerifications(projectRoot);
  const seq = existing.reduce((max, item) => Math.max(max, Number(item.id?.slice(2)) || 0), 0) + 1;
  const round = loadSec(projectRoot).snapshot.loop?.round;
  const record = { ...result, id: `B-${String(seq).padStart(4, "0")}`, ...(round ? { round } : {}) };
  try {
    const file = binaryVerificationLogPath(projectRoot);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.appendFileSync(file, JSON.stringify(record) + "\n", "utf8");
    return { ok: true, value: record };
  } catch (error) { return { ok: false, error: `binary result could not be recorded: ${String(error)}` }; }
}
