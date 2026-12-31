/** An end-to-end runtime witness tied to the current original artifacts. */
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { lookup } from "node:dns/promises";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";

import { redactSecrets } from "./redaction.js";
import { loadSettings } from "./settings.js";
import { listRuns, loadSec, loadSecIn, nowIso, resolveRunDir, secStateDir } from "./store.js";
import { artifactHashMatches, readTargetManifest } from "./targetManifest.js";
import { inspectRuntimeIdentity, readRuntimeIdentities, runtimeIdentityBytesCurrent, type RuntimeIdentityRecord } from "./runtimeIdentity.js";
import type { TreeSnapshot } from "./types.js";

export type GoalProofAnchor =
  | { kind: "binary"; file: string; sha256: string; address: string; symbol?: string }
  | { kind: "source"; file: string; sha256: string; line: number }
  | { kind: "runtime"; executionId: string };

export interface GoalProofHop {
  from: GoalProofAnchor;
  to: GoalProofAnchor;
  relation: string;
  evidenceIds: string[];
  capability?: string;
  /** New proofs cite an independently checked L-id for every cross-file/artifact jump. */
  linkVerificationId?: string;
  /** Source-to-source hops use the same bounded call/flow rules as findings. */
  sourceEdge?: { kind: "call" | "flow" | "storage" | "trigger"; carrier: string;
    transfer?: { product: string; object: string; consumption: string;
      trigger?: { file: string; line: number } } };
}

export interface GoalProofArtifact { file: string; sha256: string; deployedPath?: string }

export interface WitnessedGoalProof {
  version: 1 | 2 | 3;
  id: string;
  at: string;
  goalId: string;
  findingId: string;
  kind: "runtime-callback" | "runtime-response";
  impact: string;
  authMode: "direct" | "bypass";
  artifacts: GoalProofArtifact[];
  authEvidenceIds: string[];
  hops: GoalProofHop[];
  /** Independently observed local ELF listener/module identity at the effect witness. */
  runtimeIdentity?: { id: string; pid: number; processStartTicks: string; socketInode: string;
    verifiedAtWitness: boolean; reason: string; bindings: RuntimeIdentityRecord["bindings"] };
  target: { host: string; port: number; connectedIp: string; resolvedIps: string[] };
  challengeKind: "posix-shell" | "powershell" | "custom-command" | "callback";
  trigger: { program: string; args: string[]; programSha256?: string; exitCode: number | null;
    inputHashes: { file: string; sha256: string }[];
    timedOut: boolean; output: string; outputTruncated: boolean };
  witness: { nonce: string; callbackPeer?: string; callbackBody?: string; responseBody?: string;
    channel?: "callback" | "response"; expectedOutput: string;
    proofCommand?: string;
    effectMatched: boolean; identityMatched: boolean;
    callbackHost: string; callbackPort: number; proxyPort: number;
    proxyConnections: number; requestBytes: number; requestSha256: string };
  status: "supported" | "unknown";
  reason: string;
}

export interface WitnessedGoalProofInput {
  goalId: string;
  findingId: string;
  authMode: "direct" | "bypass";
  artifacts: GoalProofArtifact[];
  authEvidenceIds: string[];
  hops: GoalProofHop[];
  targetHost: string;
  targetPort: number;
  callbackHost?: string;
  challengeKind: "posix-shell" | "powershell" | "custom-command" | "callback";
  program: string;
  args: string[];
  clientFiles?: string[];
  expectedOutput?: string;
  timeoutMs?: number;
  callbackWaitMs?: number;
  runtimeIdentityId?: string;
  signal?: AbortSignal;
}

const SHA256 = /^[a-f0-9]{64}$/;
const ADDRESS = /^0x[0-9a-f]+$/i;
const MAX_WITNESS_BYTES = 8_192;
const MAX_TRIGGER_OUTPUT = 32_768;
const MAX_PROOF_LOG_BYTES = 20_000_000;
const MAX_PROOF_RECORD_BYTES = 200_000;
const posixQuote = (value: string): string => `'${value.replace(/'/g, `'\\''`)}'`;
const powershellQuote = (value: string): string => `'${value.replace(/'/g, "''")}'`;

function hashFile(file: string): string {
  const hash = createHash("sha256");
  const fd = fs.openSync(file, "r");
  const chunk = Buffer.allocUnsafe(65_536);
  try {
    for (;;) {
      const length = fs.readSync(fd, chunk, 0, chunk.length, null);
      if (length === 0) break;
      hash.update(chunk.subarray(0, length));
    }
  } finally { fs.closeSync(fd); }
  return hash.digest("hex");
}

function ip(value: string): string { return value.replace(/^::ffff:/i, "").split("%", 1)[0] ?? value; }

function localAddress(value: string): boolean {
  const sought = ip(value);
  return Object.values(os.networkInterfaces()).flat().some((item) => item && ip(item.address) === sought);
}

function programHash(program: string, cwd: string): string | undefined {
  const candidates = path.isAbsolute(program) || program.includes(path.sep)
    ? [path.resolve(cwd, program)]
    : (process.env.PATH ?? "").split(path.delimiter).map((dir) => path.join(dir, program));
  for (const file of candidates) {
    try {
      const absolute = fs.realpathSync(file);
      const stat = fs.statSync(absolute);
      if (!stat.isFile()) continue;
      fs.accessSync(absolute, fs.constants.X_OK);
      return hashFile(absolute);
    } catch { /* Try the next PATH entry. */ }
  }
  return undefined;
}

function triggerInputHashes(projectRoot: string, args: string[]): { file: string; sha256: string }[] {
  const root = fs.realpathSync(projectRoot);
  const found = new Map<string, string>();
  for (const arg of args) {
    try {
      const absolute = fs.realpathSync(path.resolve(root, arg));
      const relative = path.relative(root, absolute);
      if (!relative || relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) continue;
      const stat = fs.statSync(absolute);
      if (!stat.isFile()) continue;
      found.set(relative.split(path.sep).join("/"), hashFile(absolute));
    } catch { /* This argument is data, not a project file. */ }
  }
  return [...found].map(([file, sha256]) => ({ file, sha256 }));
}

function validAnchor(anchor: GoalProofAnchor): boolean {
  if (!anchor || typeof anchor !== "object") return false;
  if (anchor.kind === "runtime") return /^E-\d+$/.test(anchor.executionId);
  if (typeof anchor.file !== "string" || !anchor.file || !SHA256.test(anchor.sha256)) return false;
  return anchor.kind === "binary" ? typeof anchor.address === "string" && ADDRESS.test(anchor.address) &&
    (anchor.symbol === undefined || typeof anchor.symbol === "string" &&
      anchor.symbol.length > 0 && anchor.symbol.length <= 200 && !/[\r\n\0]/.test(anchor.symbol))
    : anchor.kind === "source" && Number.isInteger(anchor.line) && anchor.line > 0;
}

function validSourceEdge(value: GoalProofHop["sourceEdge"]): boolean {
  if (value === undefined) return true;
  if (!value || !["call", "flow", "storage", "trigger"].includes(value.kind) ||
      typeof value.carrier !== "string" || !value.carrier.trim() || value.carrier.length > 256) return false;
  const transfer = value.transfer;
  return !transfer || typeof transfer.product === "string" && typeof transfer.object === "string" &&
    typeof transfer.consumption === "string" &&
    (!transfer.trigger || typeof transfer.trigger.file === "string" &&
      Number.isSafeInteger(transfer.trigger.line) && transfer.trigger.line > 0);
}

function validateInput(projectRoot: string, input: WitnessedGoalProofInput): string | undefined {
  const snapshot = loadSec(projectRoot).snapshot;
  const goal = snapshot.loop?.goals?.find((item) => item.id === input.goalId);
  const finding = snapshot.findings.find((item) => item.id === input.findingId);
  if (snapshot.loop?.status !== "running" || !goal || !finding) return "select a running goal and an existing finding";
  if (!finding.impact || finding.impact !== goal.impact) return "the finding impact does not match this goal";
  if (!finding.artifactLocation) return "the finding needs artifactLocation tied to the original compiled target";
  if (input.authMode !== "direct" && input.authMode !== "bypass") return "authMode must be direct or bypass";
  if (!Array.isArray(input.artifacts) || input.artifacts.length < 1 || input.artifacts.length > 12 ||
      !input.artifacts.every((item) => typeof item?.file === "string" && SHA256.test(item.sha256) &&
        (input.challengeKind === "callback" || typeof item.deployedPath === "string" &&
          (input.challengeKind === "powershell" ? path.win32.isAbsolute(item.deployedPath)
            : input.challengeKind === "custom-command" ? path.win32.isAbsolute(item.deployedPath) || path.posix.isAbsolute(item.deployedPath)
              : path.posix.isAbsolute(item.deployedPath)) && item.deployedPath.length <= 512 &&
          !/[\r\n\0]/.test(item.deployedPath)))) {
    return "artifacts need one to twelve original file/SHA-256 pairs";
  }
  const manifest = readTargetManifest(projectRoot);
  if (!manifest || !input.artifacts.every((item) => manifest.artifacts.some((original) =>
    original.file === item.file && original.sha256 === item.sha256) &&
    artifactHashMatches(projectRoot, item.file, item.sha256))) return "an original artifact is absent or changed; refresh sec_target";
  if (!input.artifacts.some((item) => item.file === finding.artifactLocation!.file &&
      item.sha256 === finding.artifactLocation!.sha256)) return "proof artifacts do not include the finding's original artifact";
  if (!Array.isArray(input.authEvidenceIds) || input.authEvidenceIds.length < 1 ||
      input.authEvidenceIds.length > 12 || input.authEvidenceIds.some((id) => !/^(?:O|B|E)-\d+$/.test(id)) ||
      !input.authEvidenceIds.some((id) => /^O-\d+$/.test(id))) {
    return "authEvidenceIds need one to twelve located O/B/E records, including an original-artifact O-id";
  }
  if (!Array.isArray(input.hops) || input.hops.length < 1 || input.hops.length > 24 ||
      input.hops.some((hop) => !hop || !validAnchor(hop.from) || !validAnchor(hop.to) ||
        typeof hop.relation !== "string" || !hop.relation.trim() || hop.relation.length > 500 ||
        !Array.isArray(hop.evidenceIds) || hop.evidenceIds.length < 1 || hop.evidenceIds.length > 12 ||
        hop.evidenceIds.some((id) => !/^(?:B|E|O|H)-\d+$/.test(id)) ||
        hop.linkVerificationId !== undefined && !/^L-\d+$/.test(hop.linkVerificationId) ||
        !validSourceEdge(hop.sourceEdge))) {
    return "hops need current typed endpoints, a relation and located B/E/O/H evidence IDs";
  }
  if (input.runtimeIdentityId !== undefined && !/^R-\d+$/.test(input.runtimeIdentityId)) return "runtimeIdentityId must be an R-id";
  if (!input.hops.some((hop) => [hop.from, hop.to].some((anchor) => anchor.kind === "binary" &&
      anchor.file === finding.artifactLocation!.file && anchor.sha256 === finding.artifactLocation!.sha256 &&
      anchor.address.toLowerCase() === finding.artifactLocation!.address.toLowerCase() &&
      (anchor.symbol === undefined || anchor.symbol === finding.artifactLocation!.symbol)))) {
    return "typed hops do not cover the finding's original artifact address";
  }
  const callbackHost = input.callbackHost ?? "127.0.0.1";
  if (typeof input.targetHost !== "string" || !input.targetHost.trim() || !Number.isInteger(input.targetPort) ||
      input.targetPort < 1 || input.targetPort > 65535 || typeof callbackHost !== "string" ||
      !net.isIP(callbackHost) || !localAddress(callbackHost)) return "target host/port and a local callback IP are required";
  if (!["posix-shell", "powershell", "custom-command", "callback"].includes(input.challengeKind) ||
      typeof input.program !== "string" || !input.program.trim() || input.program.includes("\0") ||
      !Array.isArray(input.args) || input.args.length > 128 ||
      input.args.some((arg) => typeof arg !== "string" || arg.includes("\0") || arg.length > 16_000) ||
      (input.clientFiles !== undefined && (!Array.isArray(input.clientFiles) || input.clientFiles.length > 16 ||
        input.clientFiles.some((file) => typeof file !== "string" || !file.trim()))) ||
      (input.challengeKind === "callback" && (typeof input.expectedOutput !== "string" || !input.expectedOutput.trim())) ||
      (input.expectedOutput?.length ?? 0) > 500) return "challengeKind, program, safe args and a callback effect marker when needed are required";
  if (input.timeoutMs !== undefined && (!Number.isInteger(input.timeoutMs) || input.timeoutMs < 1_000 || input.timeoutMs > 3_600_000)) {
    return "timeoutMs must be between 1000 and 3600000";
  }
  if (input.callbackWaitMs !== undefined && (!Number.isInteger(input.callbackWaitMs) ||
      input.callbackWaitMs < 100 || input.callbackWaitMs > 120_000)) return "callbackWaitMs must be between 100 and 120000";
  return undefined;
}

export function goalProofLogPath(projectRoot: string, runDir?: string): string | null {
  const dir = runDir === undefined ? secStateDir(projectRoot) : resolveRunDir(projectRoot, runDir);
  return dir ? path.join(dir, "goal-proofs.jsonl") : null;
}

export function readGoalProofs(projectRoot: string, runDir?: string): WitnessedGoalProof[] {
  const file = goalProofLogPath(projectRoot, runDir);
  if (!file) return [];
  try {
    if (fs.lstatSync(file).isSymbolicLink()) return [];
    if (fs.statSync(file).size > MAX_PROOF_LOG_BYTES) return [];
    const body = fs.readFileSync(file, "utf8");
    const complete = body.endsWith("\n") ? body : body.slice(0, body.lastIndexOf("\n") + 1);
    return complete.split("\n").flatMap((line) => {
      if (!line.trim()) return [];
      try {
        const item = JSON.parse(line) as WitnessedGoalProof;
        return validProofRecord(item) ? [item] : [];
      } catch { return []; }
    });
  } catch { return []; }
}

function validProofRecord(item: unknown): item is WitnessedGoalProof {
  if (!item || typeof item !== "object" || Array.isArray(item)) return false;
  const p = item as Partial<WitnessedGoalProof>;
  return (p.version === 1 || p.version === 2 || p.version === 3) && typeof p.id === "string" && /^GP-[a-f0-9]{16}$/.test(p.id) &&
    (p.kind === "runtime-callback" || p.kind === "runtime-response") &&
    typeof p.goalId === "string" && typeof p.findingId === "string" &&
    typeof p.impact === "string" && (p.authMode === "direct" || p.authMode === "bypass") &&
    (p.challengeKind === "posix-shell" || p.challengeKind === "powershell" ||
      p.challengeKind === "custom-command" || p.challengeKind === "callback") &&
    Array.isArray(p.artifacts) && p.artifacts.length > 0 && p.artifacts.length <= 12 &&
    p.artifacts.every((a) => a && typeof a.file === "string" && typeof a.sha256 === "string" && SHA256.test(a.sha256)) &&
    Array.isArray(p.authEvidenceIds) && Array.isArray(p.hops) && p.hops.length <= 24 &&
    p.hops.every((hop) => hop && validAnchor(hop.from) && validAnchor(hop.to) &&
      typeof hop.relation === "string" && Array.isArray(hop.evidenceIds) &&
      (hop.linkVerificationId === undefined || /^L-\d+$/.test(hop.linkVerificationId)) &&
      validSourceEdge(hop.sourceEdge)) &&
    typeof p.target?.host === "string" && Number.isInteger(p.target.port) &&
    typeof p.target.connectedIp === "string" && net.isIP(p.target.connectedIp) !== 0 &&
    Array.isArray(p.target.resolvedIps) && p.target.resolvedIps.every((address) => typeof address === "string") &&
    typeof p.trigger?.program === "string" && Array.isArray(p.trigger.args) &&
    Array.isArray(p.trigger.inputHashes) && p.trigger.inputHashes.every((hash) => hash &&
      typeof hash.file === "string" && typeof hash.sha256 === "string" && SHA256.test(hash.sha256)) &&
    typeof p.trigger.timedOut === "boolean" && typeof p.trigger.outputTruncated === "boolean" &&
    typeof p.witness?.nonce === "string" && /^[a-f0-9]{40}$/.test(p.witness.nonce) &&
    typeof p.witness.expectedOutput === "string" && typeof p.witness.effectMatched === "boolean" &&
    typeof p.witness.identityMatched === "boolean" && typeof p.witness.callbackHost === "string" &&
    Number.isInteger(p.witness.callbackPort) && Number.isInteger(p.witness.proxyPort) &&
    Number.isInteger(p.witness.proxyConnections) &&
    Number.isInteger(p.witness.requestBytes) && typeof p.witness.requestSha256 === "string" &&
    SHA256.test(p.witness.requestSha256) && (p.status === "supported" || p.status === "unknown") &&
    typeof p.reason === "string" &&
    (p.runtimeIdentity === undefined || /^R-\d+$/.test(p.runtimeIdentity.id) &&
      Number.isSafeInteger(p.runtimeIdentity.pid) && /^\d+$/.test(p.runtimeIdentity.processStartTicks) &&
      /^\d+$/.test(p.runtimeIdentity.socketInode) && typeof p.runtimeIdentity.verifiedAtWitness === "boolean" &&
      Array.isArray(p.runtimeIdentity.bindings) && p.runtimeIdentity.bindings.length <= 12 &&
      p.runtimeIdentity.bindings.every((binding) => binding && typeof binding.file === "string" &&
        typeof binding.mappedPath === "string" && typeof binding.deployedPath === "string" &&
        SHA256.test(binding.sha256)));
}

export function goalProofsForSnapshot(projectRoot: string, snapshot: TreeSnapshot): WitnessedGoalProof[] {
  if (!snapshot.loop) return readGoalProofs(projectRoot);
  const matching = listRuns(projectRoot).filter((run) => {
    const loop = loadSecIn(projectRoot, run.dir)?.snapshot.loop;
    return loop?.startedAt === snapshot.loop!.startedAt && loop?.objective === snapshot.loop!.objective;
  });
  return matching.length === 1 ? readGoalProofs(projectRoot, matching[0]!.dir) : [];
}

export function witnessedGoalProofCurrent(projectRoot: string, proof: WitnessedGoalProof): boolean {
  if (!validProofRecord(proof)) return false;
  const manifest = readTargetManifest(projectRoot);
  return proof.status === "supported" && (proof.version === 1 || proof.version === 2 || proof.version === 3) &&
    (proof.kind === "runtime-callback" || proof.kind === "runtime-response") &&
    Array.isArray(proof.artifacts) && proof.artifacts.length > 0 && proof.artifacts.every((item) =>
      manifest?.artifacts.some((original) => original.file === item.file && original.sha256 === item.sha256) &&
      artifactHashMatches(projectRoot, item.file, item.sha256)) &&
    Boolean(proof.trigger.programSha256 &&
      programHash(proof.trigger.program, projectRoot) === proof.trigger.programSha256 &&
      proof.trigger.exitCode === 0 && !proof.trigger.timedOut && !proof.trigger.outputTruncated &&
      proof.trigger.inputHashes.every((item) => {
        const current = triggerInputHashes(projectRoot, [item.file]).find((candidate) => candidate.file === item.file);
        return current?.sha256 === item.sha256;
      }) &&
      proof.witness.effectMatched && proof.witness.identityMatched &&
      proof.witness.proxyConnections > 0 && proof.witness.requestBytes > 0 &&
      proof.witness.callbackPeer === proof.target.connectedIp &&
      /^[a-f0-9]{40}$/.test(proof.witness.nonce));
}

async function listen(server: net.Server, host: string): Promise<number> {
  return await new Promise<number>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, host, () => {
      server.off("error", reject);
      const address = server.address();
      if (!address || typeof address === "string") reject(new Error("listener has no TCP port"));
      else resolve(address.port);
    });
  });
}

async function close(server: net.Server): Promise<void> {
  if (!server.listening) return;
  await new Promise<void>((resolve) => server.close(() => resolve()));
}

/** Run an unrestricted client through a recorded proxy and capture a plugin-owned callback witness. */
export async function runWitnessedGoalProof(projectRoot: string, input: WitnessedGoalProofInput):
  Promise<{ ok: true; value: WitnessedGoalProof } | { ok: false; error: string }> {
  const problem = validateInput(projectRoot, input);
  if (problem) return { ok: false, error: problem };
  const settings = loadSettings(projectRoot).settings;
  if (!settings.allowCommandProbes) return { ok: false, error: "allowCommandProbes=false for this project" };
  let resolvedIps: string[];
  try { resolvedIps = [...new Set((await lookup(input.targetHost, { all: true })).map((item) => ip(item.address)))]; }
  catch (error) { return { ok: false, error: `target host did not resolve: ${String(error)}` }; }
  if (resolvedIps.length === 0) return { ok: false, error: "target host did not resolve" };
  const connectedIp = resolvedIps[0]!;
  const runtimeRecord = input.runtimeIdentityId
    ? readRuntimeIdentities(projectRoot).find((item) => item.id === input.runtimeIdentityId) : undefined;
  if (input.runtimeIdentityId && (!runtimeRecord || runtimeRecord.status !== "supported" ||
      runtimeRecord.claim.host !== connectedIp || runtimeRecord.claim.port !== input.targetPort ||
      !runtimeIdentityBytesCurrent(projectRoot, runtimeRecord))) {
    return { ok: false, error: "R-id does not bind the current target listener and original deployed ELF bytes" };
  }
  const requiredElf = input.artifacts.filter((item) => readTargetManifest(projectRoot)?.artifacts.some((artifact) =>
    artifact.kind === "elf" && artifact.file === item.file && artifact.sha256 === item.sha256));
  if (runtimeRecord && (!requiredElf.length || requiredElf.some((item) => !runtimeRecord.bindings.some((binding) =>
      binding.file === item.file && binding.sha256 === item.sha256 && binding.deployedPath === item.deployedPath)))) {
    return { ok: false, error: "R-id must include every declared ELF artifact at the exact deployed path" };
  }
  const identityBefore = runtimeRecord ? inspectRuntimeIdentity(projectRoot, runtimeRecord.claim) : undefined;
  if (runtimeRecord && (identityBefore?.status !== "supported" ||
      identityBefore.processStartTicks !== runtimeRecord.processStartTicks ||
      identityBefore.socketInode !== runtimeRecord.socketInode)) {
    return { ok: false, error: "R-id no longer belongs to the same listener process" };
  }
  const callbackHost = input.callbackHost ?? "127.0.0.1";
  const id = `GP-${randomBytes(8).toString("hex")}`;
  const nonce = randomBytes(20).toString("hex");
  const a = randomBytes(2).readUInt16BE(0) + 1_000;
  const b = randomBytes(2).readUInt16BE(0) + 1_000;
  const c = randomBytes(2).readUInt16BE(0) + 1_000;
  const expectedOutput = input.challengeKind === "callback" ? input.expectedOutput!.trim() : `CALC:${a * b + c}`;
  const proofCommand = input.challengeKind === "posix-shell"
    ? `printf 'GOALSEC:${nonce}\\n'; printf 'CALC:%s\\n' "$(( ${a} * ${b} + ${c} ))"; ` +
      `sha256sum -- ${input.artifacts.map((item) => posixQuote(item.deployedPath!)).join(" ")}`
    : input.challengeKind === "powershell"
      ? `Write-Output 'GOALSEC:${nonce}'; Write-Output ('CALC:' + (${a} * ${b} + ${c})); ` +
        input.artifacts.map((item) => `(Get-FileHash -Algorithm SHA256 -LiteralPath ${powershellQuote(item.deployedPath!)}).Hash`).join("; ")
      : undefined;
  const requestHash = createHash("sha256");
  let proxyConnections = 0;
  let requestBytes = 0;
  let firstRequestAt = 0;
  let callbackAt = 0;
  let callbackPeer: string | undefined;
  let callbackBody: string | undefined;
  let responseBody: string | undefined;
  let responseAt = 0;
  const matchesWitness = (body: string): boolean => body.includes(`GOALSEC:${nonce}\n${expectedOutput}`) &&
    (input.challengeKind === "callback" || input.artifacts.every((item) => body.toLowerCase().includes(item.sha256)));
  const callback = net.createServer((socket) => {
    const peer = ip(socket.remoteAddress ?? "");
    let body = "";
    socket.setTimeout(5_000, () => socket.destroy());
    socket.on("data", (chunk: Buffer) => {
      body += chunk.toString("utf8");
      if (body.length > MAX_WITNESS_BYTES) { socket.destroy(); return; }
      const normalized = body.replace(/\r\n/g, "\n");
      if (!callbackBody && peer === connectedIp && matchesWitness(normalized)) {
        callbackPeer = peer; callbackBody = normalized; callbackAt = Date.now();
        socket.end("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
      }
    });
    socket.on("error", () => {});
  });
  const sockets = new Set<net.Socket>();
  const proxy = net.createServer((client) => {
    sockets.add(client);
    client.on("close", () => sockets.delete(client));
    if (!net.isIP(ip(client.remoteAddress ?? "")) || !["127.0.0.1", "::1"].includes(ip(client.remoteAddress ?? ""))) {
      client.destroy(); return;
    }
    const remote = net.connect({ host: connectedIp, port: input.targetPort });
    sockets.add(remote);
    remote.on("close", () => sockets.delete(remote));
    remote.on("connect", () => { proxyConnections++; });
    let response = "";
    remote.on("data", (chunk: Buffer) => {
      if (input.challengeKind === "callback" || responseBody) return;
      response += chunk.toString("utf8");
      if (response.length > MAX_WITNESS_BYTES) { response = response.slice(0, MAX_WITNESS_BYTES); return; }
      const normalized = response.replace(/\r\n/g, "\n");
      if (matchesWitness(normalized)) { responseBody = normalized; responseAt = Date.now(); }
    });
    client.on("data", (chunk: Buffer) => { if (!firstRequestAt) firstRequestAt = Date.now();
      requestBytes += chunk.length; requestHash.update(chunk); });
    client.on("error", () => remote.destroy());
    remote.on("error", () => client.destroy());
    client.pipe(remote); remote.pipe(client);
  });
  const timeoutMs = Math.min(input.timeoutMs ?? settings.commandTimeoutMs, settings.commandTimeoutMs);
  let proxyPort: number;
  let callbackPort: number;
  try { callbackPort = await listen(callback, callbackHost);
    proxyPort = await listen(proxy, "127.0.0.1"); }
  catch (error) { await close(callback); await close(proxy); return { ok: false, error: `witness listener failed: ${String(error)}` }; }
  const programSha256 = programHash(input.program, projectRoot);
  const inputHashes = triggerInputHashes(projectRoot, [...input.args, ...(input.clientFiles ?? [])]);
  if (input.clientFiles?.some((file) => {
    try {
      const absolute = fs.realpathSync(path.resolve(projectRoot, file));
      return !inputHashes.some((hash) => fs.realpathSync(path.resolve(projectRoot, hash.file)) === absolute);
    } catch { return true; }
  })) {
    await close(proxy); await close(callback);
    return { ok: false, error: "clientFiles must be readable project files" };
  }
  const runRoot = secStateDir(projectRoot);
  const work = path.join(runRoot, "runtime", "tmp", "goal-proof", id);
  try {
    fs.mkdirSync(work, { recursive: true });
    const realRoot = fs.realpathSync(projectRoot);
    const realWork = fs.realpathSync(work);
    const relative = path.relative(realRoot, realWork);
    if (relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
      throw new Error("proof workspace escaped the project");
    }
  }
  catch (error) { await close(proxy); await close(callback); return { ok: false, error: `proof workspace failed: ${String(error)}` }; }
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH ?? "/usr/bin:/bin", LANG: process.env.LANG ?? "C", HOME: work, TMPDIR: work,
    GOALSEC_NONCE: nonce, GOALSEC_PROXY_HOST: "127.0.0.1", GOALSEC_PROXY_PORT: String(proxyPort),
    GOALSEC_CALLBACK_HOST: callbackHost, GOALSEC_CALLBACK_PORT: String(callbackPort),
    ...(proofCommand ? { GOALSEC_PROOF_COMMAND: proofCommand } : {}),
    ...(input.challengeKind === "custom-command" ? { GOALSEC_CHALLENGE_JSON: JSON.stringify({ nonce, a, b, c,
      deployedPaths: input.artifacts.map((item) => item.deployedPath) }) } : {}),
  };
  let output = "";
  let outputTruncated = false;
  let exitCode: number | null = null;
  let timedOut = false;
  let spawnError: string | undefined;
  try {
    const child = spawn(input.program, input.args, { cwd: projectRoot, env, stdio: ["ignore", "pipe", "pipe"],
      ...(input.signal ? { signal: input.signal } : {}) });
    const accept = (chunk: Buffer): void => {
      if (output.length + chunk.length > MAX_TRIGGER_OUTPUT) outputTruncated = true;
      output = (output + chunk.toString("utf8")).slice(0, MAX_TRIGGER_OUTPUT);
    };
    child.stdout?.on("data", accept); child.stderr?.on("data", accept);
    exitCode = await new Promise<number | null>((resolve) => {
      const timer = setTimeout(() => { timedOut = true; child.kill("SIGTERM");
        setTimeout(() => child.kill("SIGKILL"), 5_000).unref(); }, timeoutMs);
      child.on("error", (error) => { spawnError = String(error); });
      child.on("close", (code) => { clearTimeout(timer); resolve(code); });
    });
    if (exitCode === 0 && !callbackBody && !responseBody) await new Promise((resolve) =>
      setTimeout(resolve, Math.min(input.callbackWaitMs ?? 10_000, settings.commandTimeoutMs)));
  } catch (error) { spawnError = String(error); }
  for (const socket of sockets) socket.destroy();
  await close(proxy); await close(callback);
  const identityAfter = runtimeRecord ? inspectRuntimeIdentity(projectRoot, runtimeRecord.claim) : undefined;
  const runtimeIdentityVerified = Boolean(runtimeRecord && identityBefore?.status === "supported" &&
    identityAfter?.status === "supported" && identityAfter.processStartTicks === identityBefore.processStartTicks &&
    identityAfter.socketInode === identityBefore.socketInode && runtimeIdentityBytesCurrent(projectRoot, runtimeRecord));
  const currentArtifacts = input.artifacts.every((item) => artifactHashMatches(projectRoot, item.file, item.sha256));
  const currentInputs = inputHashes.every((item) => triggerInputHashes(projectRoot, [item.file])[0]?.sha256 === item.sha256);
  const viaResponse = Boolean(responseBody && (!callbackBody || responseAt <= callbackAt));
  const observedBody = viaResponse ? responseBody : callbackBody;
  const observedPeer = viaResponse ? connectedIp : callbackPeer;
  const observedAt = viaResponse ? responseAt : callbackAt;
  const identityMatched = input.challengeKind === "callback" || Boolean(observedBody &&
    input.artifacts.every((item) => observedBody!.toLowerCase().includes(item.sha256)));
  const witnessed = Boolean(observedPeer && observedBody && identityMatched && proxyConnections > 0 && requestBytes > 0 &&
    observedAt >= firstRequestAt && firstRequestAt > 0 && exitCode === 0 && !timedOut &&
    programSha256 && currentArtifacts && currentInputs);
  const finding = loadSec(projectRoot).snapshot.findings.find((item) => item.id === input.findingId)!;
  const proof: WitnessedGoalProof = {
    version: 3, id, at: nowIso(), goalId: input.goalId, findingId: input.findingId,
    kind: viaResponse ? "runtime-response" : "runtime-callback",
    impact: finding.impact ?? "unknown", authMode: input.authMode,
    challengeKind: input.challengeKind,
    artifacts: input.artifacts, authEvidenceIds: input.authEvidenceIds, hops: input.hops,
    ...(runtimeRecord ? { runtimeIdentity: { id: runtimeRecord.id, pid: runtimeRecord.claim.pid,
      processStartTicks: runtimeRecord.processStartTicks!, socketInode: runtimeRecord.socketInode!,
      verifiedAtWitness: runtimeIdentityVerified,
      reason: runtimeIdentityVerified ? "same listener PID/socket and mapped ELF bytes before and after the witnessed request"
        : identityAfter?.reason ?? "listener or mapped ELF changed before the effect was witnessed",
      bindings: runtimeRecord.bindings } } : {}),
    target: { host: input.targetHost, port: input.targetPort, connectedIp, resolvedIps },
    trigger: { program: input.program, args: input.args.map((arg) => redactSecrets(arg).text), inputHashes,
      ...(programSha256 ? { programSha256 } : {}), exitCode,
      timedOut, output: redactSecrets(output).text, outputTruncated },
    witness: { nonce, ...(observedPeer ? { callbackPeer: observedPeer } : {}),
      ...(callbackBody ? { callbackBody: redactSecrets(callbackBody.slice(0, MAX_WITNESS_BYTES)).text } : {}),
      ...(responseBody ? { responseBody: redactSecrets(responseBody.slice(0, MAX_WITNESS_BYTES)).text } : {}),
      ...(observedBody ? { channel: viaResponse ? "response" : "callback" } : {}),
      expectedOutput, ...(proofCommand ? { proofCommand } : {}), effectMatched: Boolean(observedBody), identityMatched,
      callbackHost, callbackPort, proxyPort,
      proxyConnections, requestBytes, requestSha256: requestHash.digest("hex") },
    status: witnessed ? "supported" : "unknown",
    reason: witnessed ? `plugin proxy observed target traffic and a nonce-bearing ${viaResponse ? "response" : "callback"} from the target IP`
      : spawnError ?? (!programSha256 ? "trigger program identity could not be fingerprinted"
        : !currentArtifacts || !currentInputs ? "an original or client input file changed during the probe"
          : timedOut ? "trigger timed out" : exitCode !== 0 ? `trigger exited ${exitCode}`
            : proxyConnections === 0 || requestBytes === 0 ? "trigger did not send data through the target proxy"
              : observedAt > 0 && observedAt < firstRequestAt ? "target effect preceded the proxied request"
                : !identityMatched ? "target effect did not report hashes matching the original artifacts"
                : "no nonce-bearing target response or callback matched the predeclared effect"),
  };
  const file = goalProofLogPath(projectRoot)!;
  try {
    if (fs.existsSync(file) && fs.lstatSync(file).isSymbolicLink()) throw new Error("goal proof log is a symlink");
    if (fs.existsSync(file)) {
      const size = fs.statSync(file).size;
      if (size > MAX_PROOF_LOG_BYTES) throw new Error("goal proof log exceeds its read limit");
      if (size > 0) {
        const fd = fs.openSync(file, "r");
        const last = Buffer.alloc(1);
        try { fs.readSync(fd, last, 0, 1, size - 1); }
        finally { fs.closeSync(fd); }
        if (last[0] !== 10) throw new Error("goal proof log has an incomplete tail; repair before appending");
      }
    }
    const encoded = JSON.stringify(proof) + "\n";
    if (Buffer.byteLength(encoded) > MAX_PROOF_RECORD_BYTES) throw new Error("goal proof record exceeds 200 KB");
    if ((fs.existsSync(file) ? fs.statSync(file).size : 0) + Buffer.byteLength(encoded) > MAX_PROOF_LOG_BYTES) {
      throw new Error("goal proof log would exceed 20 MB");
    }
    fs.appendFileSync(file, encoded, "utf8");
  }
  catch (error) { return { ok: false, error: `witness ran but could not be recorded: ${String(error)}` }; }
  return { ok: true, value: proof };
}
