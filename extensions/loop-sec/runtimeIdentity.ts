/** Linux-only observation that one listener process mapped the declared original ELF artifacts. */
import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as net from "node:net";
import * as path from "node:path";

import { artifactHashMatches, readTargetManifest } from "./targetManifest.js";
import { listRuns, loadSec, loadSecIn, nowIso, resolveRunDir, secStateDir } from "./store.js";
import type { TreeSnapshot } from "./types.js";

export interface RuntimeIdentityClaim {
  pid: number;
  host: string;
  port: number;
  artifacts: { file: string; sha256: string; deployedPath: string }[];
}
export interface RuntimeIdentityObservation {
  status: "supported" | "unknown";
  reason: string;
  processStartTicks?: string;
  socketInode?: string;
  executable?: string;
  mapsSha256?: string;
  bindings: { file: string; sha256: string; deployedPath: string; mappedPath: string;
    kind: "executable" | "mapped-library" }[];
}
export interface RuntimeIdentityRecord extends RuntimeIdentityObservation {
  id: string;
  at: string;
  round?: number;
  claim: RuntimeIdentityClaim;
}

const SHA = /^[a-f0-9]{64}$/;
function validClaim(value: unknown): value is RuntimeIdentityClaim {
  if (!value || typeof value !== "object") return false;
  const claim = value as Partial<RuntimeIdentityClaim>;
  return Number.isSafeInteger(claim.pid) && (claim.pid ?? 0) > 0 &&
    typeof claim.host === "string" && net.isIP(claim.host) === 4 &&
    Number.isInteger(claim.port) && (claim.port ?? 0) >= 1 && (claim.port ?? 0) <= 65535 &&
    Array.isArray(claim.artifacts) && claim.artifacts.length >= 1 && claim.artifacts.length <= 12 &&
    claim.artifacts.every((item) => item && typeof item.file === "string" && item.file.length > 0 &&
      SHA.test(item.sha256) && typeof item.deployedPath === "string" && path.isAbsolute(item.deployedPath));
}
function hash(file: string): string | undefined {
  try {
    const fd = fs.openSync(file, "r");
    const digest = createHash("sha256");
    const chunk = Buffer.allocUnsafe(65_536);
    try { for (;;) { const n = fs.readSync(fd, chunk, 0, chunk.length, null);
      if (!n) break; digest.update(chunk.subarray(0, n)); } }
    finally { fs.closeSync(fd); }
    return digest.digest("hex");
  } catch { return undefined; }
}
function processStart(pid: number): string | undefined {
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
    const fields = stat.slice(stat.lastIndexOf(") ") + 2).trim().split(/\s+/);
    return /^\d+$/.test(fields[19] ?? "") ? fields[19] : undefined;
  } catch { return undefined; }
}
function hostHex(host: string): string | undefined {
  if (net.isIP(host) !== 4) return undefined;
  return host.split(".").reverse().map((part) => Number(part).toString(16).padStart(2, "0")).join("").toUpperCase();
}
function listenerInode(pid: number, host: string, port: number): string | undefined {
  const address = hostHex(host);
  if (!address) return undefined;
  const wantedPort = port.toString(16).padStart(4, "0").toUpperCase();
  try {
    const rows = fs.readFileSync(`/proc/${pid}/net/tcp`, "utf8").split("\n").slice(1);
    const sockets = new Set(fs.readdirSync(`/proc/${pid}/fd`).flatMap((fd) => {
      try { const link = fs.readlinkSync(`/proc/${pid}/fd/${fd}`);
        const match = /^socket:\[(\d+)\]$/.exec(link); return match ? [match[1]!] : []; }
      catch { return []; }
    }));
    const matching: string[] = [];
    for (const row of rows) {
      const columns = row.trim().split(/\s+/);
      const [ip, localPort] = (columns[1] ?? "").split(":");
      if (columns[3] === "0A" && localPort === wantedPort &&
          (ip === address || ip === "00000000") && columns[9]) matching.push(columns[9]!);
    }
    // SO_REUSEPORT can route the witnessed request to another process with the
    // same address/port. Without a unique listener inode, identity is unknown.
    if (new Set(matching).size === 1 && sockets.has(matching[0]!)) return matching[0];
  } catch { /* No procfs access or no matching listener. */ }
  return undefined;
}
function mappedFiles(pid: number): { paths: Set<string>; digest: string } | undefined {
  try {
    const body = fs.readFileSync(`/proc/${pid}/maps`, "utf8");
    const paths = new Set<string>();
    for (const line of body.split("\n")) {
      const match = /^\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(.+)$/.exec(line);
      const name = match?.[1];
      if (!name?.startsWith("/") || name.endsWith(" (deleted)")) continue;
      try { paths.add(fs.realpathSync(name)); } catch { /* The mapping may have been removed. */ }
    }
    return { paths, digest: createHash("sha256").update(body).digest("hex") };
  } catch { return undefined; }
}

export function inspectRuntimeIdentity(projectRoot: string, claim: RuntimeIdentityClaim): RuntimeIdentityObservation {
  const unknown = (reason: string): RuntimeIdentityObservation => ({ status: "unknown", reason, bindings: [] });
  if (process.platform !== "linux") return unknown("runtime process mapping currently requires Linux procfs");
  if (!validClaim(claim)) {
    return unknown("pid, IPv4 listener host/port and one to twelve original ELF artifacts are required");
  }
  const manifest = readTargetManifest(projectRoot);
  for (const item of claim.artifacts) {
    if (!item || typeof item.file !== "string" || !SHA.test(item.sha256) ||
        typeof item.deployedPath !== "string" || !path.isAbsolute(item.deployedPath) ||
        !manifest?.artifacts.some((artifact) => artifact.kind === "elf" && artifact.file === item.file &&
          artifact.sha256 === item.sha256) || !artifactHashMatches(projectRoot, item.file, item.sha256)) {
      return unknown("an original ELF is absent, changed or has no absolute deployed path");
    }
  }
  const start = processStart(claim.pid);
  const inode = listenerInode(claim.pid, claim.host, claim.port);
  const maps = mappedFiles(claim.pid);
  if (!start || !inode || !maps) return unknown("the PID could not be tied to the target listener and process maps");
  let executable: string;
  try { executable = fs.realpathSync(`/proc/${claim.pid}/exe`); }
  catch { return unknown("the listener executable could not be resolved"); }
  const bindings: RuntimeIdentityObservation["bindings"] = [];
  for (const item of claim.artifacts) {
    let deployed: string;
    try { deployed = fs.realpathSync(item.deployedPath); }
    catch { return unknown(`deployed artifact is unavailable: ${item.deployedPath}`); }
    if (hash(deployed) !== item.sha256) return unknown(`deployed artifact bytes differ from the original: ${item.file}`);
    if (deployed !== executable && !maps.paths.has(deployed)) {
      return unknown(`the listener process has not mapped the declared ELF: ${item.file}`);
    }
    bindings.push({ file: item.file, sha256: item.sha256, deployedPath: item.deployedPath,
      mappedPath: deployed, kind: deployed === executable ? "executable" : "mapped-library" });
  }
  return { status: "supported", reason: "the same Linux process owns the listener and maps every declared ELF with matching bytes",
    processStartTicks: start, socketInode: inode, executable, mapsSha256: maps.digest, bindings };
}

export function runtimeIdentityLogPath(projectRoot: string, runDir?: string): string {
  const dir = runDir === undefined ? secStateDir(projectRoot) : resolveRunDir(projectRoot, runDir);
  if (!dir) throw new Error("invalid runtime-identity run directory");
  return path.join(dir, "runtime-identities.jsonl");
}
export function readRuntimeIdentities(projectRoot: string, runDir?: string): RuntimeIdentityRecord[] {
  try { return fs.readFileSync(runtimeIdentityLogPath(projectRoot, runDir), "utf8").split("\n").flatMap((line) => {
    if (!line.trim()) return [];
    try { const item = JSON.parse(line) as RuntimeIdentityRecord;
      return /^R-\d+$/.test(item.id) && typeof item.reason === "string" && validClaim(item.claim) &&
        (item.status === "supported" || item.status === "unknown") && Array.isArray(item.bindings) &&
        item.bindings.length <= 12 && item.bindings.every((binding) => binding &&
          typeof binding.file === "string" && SHA.test(binding.sha256) &&
          typeof binding.deployedPath === "string" && typeof binding.mappedPath === "string" &&
          (binding.kind === "executable" || binding.kind === "mapped-library")) &&
        (item.status !== "supported" || /^\d+$/.test(item.processStartTicks ?? "") &&
          /^\d+$/.test(item.socketInode ?? "")) ? [item] : []; }
    catch { return []; }
  }); } catch { return []; }
}
export function runtimeIdentitiesForSnapshot(projectRoot: string, snapshot: TreeSnapshot): RuntimeIdentityRecord[] {
  if (!snapshot.loop) return readRuntimeIdentities(projectRoot);
  const matching = listRuns(projectRoot).filter((run) => {
    const loop = loadSecIn(projectRoot, run.dir)?.snapshot.loop;
    return loop?.startedAt === snapshot.loop!.startedAt && loop?.objective === snapshot.loop!.objective;
  });
  return matching.length === 1 ? readRuntimeIdentities(projectRoot, matching[0]!.dir) : [];
}
/** Historical observation stays usable after exit, but not after original or deployed bytes change. */
export function runtimeIdentityBytesCurrent(projectRoot: string, record: RuntimeIdentityRecord): boolean {
  return record.status === "supported" && validClaim(record.claim) && record.claim.artifacts.every((item) =>
    artifactHashMatches(projectRoot, item.file, item.sha256) && hash(item.deployedPath) === item.sha256);
}
export function recordRuntimeIdentity(projectRoot: string, claim: RuntimeIdentityClaim):
  { ok: true; value: RuntimeIdentityRecord } | { ok: false; error: string } {
  const check = inspectRuntimeIdentity(projectRoot, claim);
  const existing = readRuntimeIdentities(projectRoot);
  const id = `R-${String(existing.reduce((max, item) => Math.max(max, Number(item.id.slice(2)) || 0), 0) + 1).padStart(4, "0")}`;
  const round = loadSec(projectRoot).snapshot.loop?.round;
  const record: RuntimeIdentityRecord = { id, at: nowIso(), ...(round ? { round } : {}), claim, ...check };
  try { const file = runtimeIdentityLogPath(projectRoot);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.appendFileSync(file, JSON.stringify(record) + "\n");
    return { ok: true, value: record }; }
  catch (error) { return { ok: false, error: `runtime identity could not be recorded: ${String(error)}` }; }
}
