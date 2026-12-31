/** Independent direct JVM invoke check against a current original JAR/WAR. */
import * as fs from "node:fs";
import * as path from "node:path";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";

import { sha256File } from "./fileHash.js";
import { archiveClassBytes, archiveClassEntries } from "./archiveCoverage.js";
import { readTargetManifest, artifactHashMatches } from "./targetManifest.js";
import { reserveJvmVerificationId } from "./executionIds.js";
import { loadSec, nowIso, resolveRunDir, secStateDir } from "./store.js";

export interface JvmCallClaim {
  file: string;
  sha256: string;
  from: { className: string; method: string; descriptor: string };
  to: { className: string; method: string; descriptor: string };
  at?: number;
  opcode?: "invokevirtual" | "invokespecial" | "invokestatic" | "invokeinterface";
}
export interface JvmCallVerification {
  id: string; at: string; round?: number; claim: JvmCallClaim;
  status: "supported" | "refuted" | "unknown";
  reason: string; backend: "javap"; backendPath?: string; backendSha256?: string;
  classEntry?: string; classSha256?: string;
  observed?: { at: number; opcode: string; owner: string; method: string; descriptor: string };
}

const IDENT = /^[A-Za-z_$][\w$]*(?:[./][A-Za-z_$][\w$]*)*$/;
const METHOD = /^(?:[A-Za-z_$][\w$]*|<init>|<clinit>)$/;
const DESCRIPTOR = /^\([^)]*\).+$/;
const normalizeClass = (value: string): string => value.replaceAll(".", "/");

function validClaim(claim: JvmCallClaim): boolean {
  return Boolean(claim && claim.file && /^[a-f0-9]{64}$/.test(claim.sha256) &&
    IDENT.test(claim.from?.className) && METHOD.test(claim.from?.method) && DESCRIPTOR.test(claim.from?.descriptor) &&
    IDENT.test(claim.to?.className) && METHOD.test(claim.to?.method) && DESCRIPTOR.test(claim.to?.descriptor) &&
    (claim.at === undefined || Number.isSafeInteger(claim.at) && claim.at >= 0));
}

function javapPath(projectRoot: string): string | undefined {
  const root = fs.realpathSync(projectRoot);
  for (const dir of (process.env.PATH ?? "").split(path.delimiter)) {
    try {
      const file = fs.realpathSync(path.join(dir, "javap"));
      const relative = path.relative(root, file);
      if (relative === "" || relative !== ".." && !relative.startsWith(`..${path.sep}`) &&
          !path.isAbsolute(relative)) continue;
      fs.accessSync(file, fs.constants.X_OK);
      return file;
    } catch { /* Try the next executable. */ }
  }
  return undefined;
}

interface Invoke { at: number; opcode: string; owner: string; method: string; descriptor: string }

function methodInvokes(output: string, className: string, method: string, descriptor: string): Invoke[] | undefined {
  const lines = output.split(/\r?\n/);
  const wanted = method === "<init>" ? className.split(/[./]/).at(-1)! : method;
  let selected = false;
  let matched = false;
  const invokes: Invoke[] = [];
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index]!;
    const header = /^\s{2}(?!descriptor:|Code:)([^;]+\([^)]*\));\s*$/.exec(line);
    if (header) {
      const name = /([^\s(]+)\(/.exec(header[1]!)?.[1]?.split(".").at(-1);
      const nextDescriptor = /^\s+descriptor:\s*(\S+)/.exec(lines[index + 1] ?? "")?.[1];
      selected = name === wanted && nextDescriptor === descriptor;
      if (selected) matched = true;
      continue;
    }
    if (!selected) continue;
    const instruction = /^\s*(\d+):\s*(invokevirtual|invokespecial|invokestatic|invokeinterface|invokedynamic)\b.*?\/\/\s*(?:InterfaceMethod|Method)\s+([^\s:]+):(\S+)/.exec(line);
    if (!instruction) continue;
    const operand = instruction[3]!.replaceAll('"', "");
    const dot = operand.lastIndexOf(".");
    invokes.push({ at: Number(instruction[1]), opcode: instruction[2]!,
      owner: dot >= 0 ? operand.slice(0, dot) : normalizeClass(className),
      method: dot >= 0 ? operand.slice(dot + 1) : operand,
      descriptor: instruction[4]! });
  }
  return matched ? invokes : undefined;
}

export function jvmVerificationLogPath(projectRoot: string, runDir?: string): string {
  const dir = runDir === undefined ? secStateDir(projectRoot) : resolveRunDir(projectRoot, runDir);
  if (!dir) throw new Error("invalid JVM verification run directory");
  return path.join(dir, "jvm-verifications.jsonl");
}

export function readJvmVerifications(projectRoot: string, runDir?: string): JvmCallVerification[] {
  try { return fs.readFileSync(jvmVerificationLogPath(projectRoot, runDir), "utf8").split("\n").flatMap((line) => {
    if (!line.trim()) return [];
    try {
      const item = JSON.parse(line) as JvmCallVerification;
      return /^J-\d+$/.test(item.id) && validClaim(item.claim) ? [item] : [];
    } catch { return []; }
  }); } catch { return []; }
}

export function jvmVerificationBytesCurrent(projectRoot: string, proof: JvmCallVerification): boolean {
  if (!proof.backendPath || !proof.backendSha256 ||
      !proof.classEntry || !proof.classSha256 ||
      !artifactHashMatches(projectRoot, proof.claim.file, proof.claim.sha256)) return false;
  try {
    const root = fs.realpathSync(projectRoot);
    const backend = fs.realpathSync(proof.backendPath);
    const relative = path.relative(root, backend);
    const bytes = archiveClassBytes(path.resolve(root, proof.claim.file), proof.classEntry);
    return relative !== "" && (relative === ".." || relative.startsWith(`..${path.sep}`) ||
      path.isAbsolute(relative)) && sha256File(backend) === proof.backendSha256 &&
      Boolean(bytes && createHash("sha256").update(bytes).digest("hex") === proof.classSha256);
  } catch { return false; }
}

export function jvmVerificationCurrent(projectRoot: string, proof: JvmCallVerification): boolean {
  return proof.status === "supported" && jvmVerificationBytesCurrent(projectRoot, proof);
}

export function recordJvmVerification(projectRoot: string, claim: JvmCallClaim):
  { ok: true; value: JvmCallVerification } | { ok: false; error: string } {
  if (!validClaim(claim)) return { ok: false, error: "JVM claim needs original SHA-256, exact class/method descriptors and optional bytecode offset" };
  if (!readTargetManifest(projectRoot)?.artifacts.some((item) =>
      item.file === claim.file && item.sha256 === claim.sha256 && ["jar", "war"].includes(item.kind)) ||
      !artifactHashMatches(projectRoot, claim.file, claim.sha256)) {
    return { ok: false, error: "claim must match a current original JAR/WAR in sec_target" };
  }
  const backendPath = javapPath(projectRoot);
  if (!backendPath) return { ok: false, error: "javap is unavailable outside the audited project" };
  const backendSha256 = sha256File(backendPath);
  if (!backendSha256) return { ok: false, error: "javap implementation could not be fingerprinted" };
  const originalPath = path.resolve(projectRoot, claim.file);
  let classEntry: string;
  let classBytes: Buffer;
  try {
    const wanted = `${normalizeClass(claim.from.className)}.class`;
    const entries = archiveClassEntries(originalPath);
    const matching = [wanted, `WEB-INF/classes/${wanted}`, `BOOT-INF/classes/${wanted}`]
      .filter((name) => entries.includes(name));
    if (matching.length !== 1) return { ok: false,
      error: "the source class must have one unambiguous class entry in the current original archive" };
    classEntry = matching[0]!;
    const bytes = archiveClassBytes(originalPath, classEntry);
    if (!bytes) return { ok: false, error: "the exact original class entry could not be safely extracted" };
    classBytes = bytes;
  } catch (error) { return { ok: false, error: `original class inventory failed: ${String(error)}` }; }
  const classSha256 = createHash("sha256").update(classBytes).digest("hex");
  let id: string;
  try { id = reserveJvmVerificationId(secStateDir(projectRoot)); }
  catch (error) { return { ok: false, error: `J-id reservation failed: ${String(error)}` }; }
  const round = loadSec(projectRoot).snapshot.loop?.round;
  const base = { id, at: nowIso(), ...(round ? { round } : {}), claim,
    backend: "javap" as const, backendPath, backendSha256,
    classEntry, classSha256 };
  let status: JvmCallVerification["status"] = "unknown";
  let reason = "method bytecode unavailable";
  let observed: Invoke | undefined;
  const tempRoot = path.join(secStateDir(projectRoot), "runtime", "jvm-verifier");
  let tempDir: string;
  try {
    fs.mkdirSync(tempRoot, { recursive: true });
    tempDir = fs.mkdtempSync(path.join(tempRoot, "class-"));
  } catch (error) { return { ok: false, error: `JVM analysis workspace unavailable: ${String(error)}` }; }
  try {
    const classFile = path.join(tempDir, "Original.class");
    fs.writeFileSync(classFile, classBytes);
    const output = execFileSync(backendPath, ["-c", "-s", "-p", classFile],
    { cwd: tempDir, encoding: "utf8", timeout: 30_000, maxBuffer: 8_000_000,
      stdio: ["ignore", "pipe", "pipe"] });
    const invokes = methodInvokes(output, claim.from.className, claim.from.method, claim.from.descriptor);
    if (!invokes) {
      const parent = /^\s*(?:public |protected |private |final |abstract )*class\s+\S+\s+extends\s+([\w.$]+)/m
        .exec(output)?.[1];
      reason = "source method and descriptor were not declared in this original class" +
        (parent ? `; superclass ${parent} may declare it, so verify that class separately` : "");
    }
    else {
      const narrowed = claim.at !== undefined ? invokes.filter((item) => item.at === claim.at) : invokes;
      observed = narrowed.find((item) => item.owner === normalizeClass(claim.to.className) &&
        item.method === claim.to.method && item.descriptor === claim.to.descriptor &&
        (!claim.opcode || item.opcode === claim.opcode));
      if (observed) { status = "supported";
        reason = "exact original-bytecode symbolic invoke owner, method and descriptor matched; virtual dispatch may select an override"; }
      else if (narrowed.length) {
        observed = narrowed[0]!; status = "refuted";
        reason = `current bytecode invokes ${observed.owner}.${observed.method}:${observed.descriptor}, not the claimed direct target`;
      } else reason = claim.at === undefined ? "no direct invoke in the named source method" :
        `no direct invoke at bytecode offset ${claim.at}`;
    }
  } catch (error) { reason = `javap could not inspect the original class: ${String(error).slice(0, 250)}`; }
  finally { try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { /* Temporary bytes only. */ } }
  if (!artifactHashMatches(projectRoot, claim.file, claim.sha256)) { status = "unknown"; reason = "original archive changed during verification"; }
  const value: JvmCallVerification = { ...base, status, reason, ...(observed ? { observed } : {}) };
  try { fs.appendFileSync(jvmVerificationLogPath(projectRoot), JSON.stringify(value) + "\n"); }
  catch (error) { return { ok: false, error: `J-id could not be recorded: ${String(error)}` }; }
  return { ok: true, value };
}
