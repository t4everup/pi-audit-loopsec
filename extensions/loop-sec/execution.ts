/** Recorded local tool execution for an audit run. It never fences Pi's own tools. */
import * as fs from "node:fs";
import * as path from "node:path";
import { spawn } from "node:child_process";
import { StringDecoder } from "node:string_decoder";

import { secBaseDir, secStateDir, resolveRunDir, loadSecIn, nowIso } from "./store.js";
import { loadSettings } from "./settings.js";
import { redactSecrets } from "./redaction.js";
import { reserveExecutionId } from "./executionIds.js";
import { sha256File } from "./fileHash.js";
import { readExecutionProjection } from "./runProjection.js";
import { recordArchiveCoverage, type ArchiveCoverage } from "./archiveCoverage.js";

export type ExecutionPurpose = "inspect" | "build" | "decompile" | "test" | "verify";
export interface ExecutionInput {
  program: string;
  args?: string[];
  purpose: ExecutionPurpose;
  workspace?: "project" | "artifact";
  inputFiles?: string[];
  signal?: AbortSignal;
}
export interface ExecutionRecord {
  id: string;
  at: string;
  source?: "sec_exec" | "pi-bash" | "mcp-tool";
  toolCallId?: string;
  /** Native MCP tool identity; a profile binds a successful query to a prior open call. */
  toolName?: string;
  toolProfileId?: string;
  toolProfileSha256?: string;
  toolImplementationVersion?: string;
  toolImplementationSha256?: string;
  toolInput?: string;
  toolInputSha256?: string;
  sessionId?: string;
  mcpInstanceId?: string;
  mcpSetCurrent?: boolean;
  boundFromEvidenceId?: string;
  /** SHA-256 of the retained, redacted output file when one exists. */
  outputFileSha256?: string;
  /** Active audit round when this tool ran; absent on legacy records. */
  round?: number;
  purpose: ExecutionPurpose;
  program: string;
  args: string[];
  cwd: string;
  resolvedProgram?: string;
  programSha256?: string;
  /** Caller-declared sec_exec inputFiles, not independent proof of consumption; passive Pi bash has none. */
  inputHashes: { file: string; sha256: string }[];
  /** First 200 generated files for compact E-id display; the complete inventory is below. */
  artifacts: { file: string; sha256?: string }[];
  artifactManifestPath?: string;
  artifactManifestSha256?: string;
  artifactFileCount?: number;
  artifactSourceCount?: number;
  artifactSummaryTruncated?: boolean;
  archiveCoverage?: ArchiveCoverage;
  archiveCoverageError?: string;
  /** True only when the complete generated-file inventory could not be written. */
  artifactsTruncated: boolean;
  output: string;
  /** Redacted streamed output file, when sec_exec used a local process. */
  outputFile?: string;
  /** Raw output bytes observed before retention and model-facing summarization. */
  outputBytes?: number;
  retainedOutputBytes?: number;
  outputTruncated: boolean;
  fullOutputPath?: string;
  redacted: boolean;
  exitCode: number | null;
  timedOut: boolean;
  error?: string;
}

export function executionLogPath(projectRoot: string, runDir?: string): string {
  const dir = runDir === undefined ? secStateDir(projectRoot) : resolveRunDir(projectRoot, runDir);
  if (!dir) throw new Error("invalid execution run directory");
  return path.join(dir, "executions.jsonl");
}

export function readExecutions(projectRoot: string, runDir?: string): ExecutionRecord[] {
  const projected = readExecutionProjection(executionLogPath(projectRoot, runDir));
  if (projected !== undefined) return (projected as ExecutionRecord[]).map((record) =>
    record.source === "pi-bash" ? { ...record, inputHashes: [] } : record);
  return readExecutionsCanonical(projectRoot, runDir);
}

export function readExecutionsCanonical(projectRoot: string, runDir?: string): ExecutionRecord[] {
  try {
    return fs.readFileSync(executionLogPath(projectRoot, runDir), "utf8").split("\n").flatMap((line) => {
      if (!line.trim()) return [];
      try {
        const value: unknown = JSON.parse(line);
        if (!value || typeof value !== "object" || !/^E-\d+$/.test((value as ExecutionRecord).id)) return [];
        const record = value as ExecutionRecord;
        // Older passive bash records inferred target inputs from shell words. A filename
        // appearing in a command does not prove that the command read or analyzed it.
        // Keep the historical record on disk, but never use those inferred hashes as
        // current provenance for findings, artifact scope, or child tasks.
        return [record.source === "pi-bash" ? { ...record, inputHashes: [] } : record];
      } catch { return []; }
    });
  } catch { return []; }
}

/** Old collided ids remain visible for diagnosis but can never serve as unambiguous formal evidence. */
export function uniqueExecution(projectRoot: string, id: string, runDir?: string): ExecutionRecord | undefined {
  const projected = readExecutionProjection(executionLogPath(projectRoot, runDir), id);
  if (projected !== undefined) {
    const matches = projected as ExecutionRecord[];
    if (matches.length !== 1) return undefined;
    const record = matches[0]!;
    return record.source === "pi-bash" ? { ...record, inputHashes: [] } : record;
  }
  const matches = readExecutions(projectRoot, runDir).filter((item) => item.id === id);
  return matches.length === 1 ? matches[0] : undefined;
}

/** The complete derived-file inventory must still match the bytes recorded for this E-id. */
export function executionArtifactManifestCurrent(projectRoot: string, run: ExecutionRecord): boolean {
  if (!run.artifactManifestPath || !run.artifactManifestSha256 || run.artifactsTruncated ||
      !Number.isSafeInteger(run.artifactFileCount) || run.artifactFileCount! < 0) return false;
  try {
    const base = fs.realpathSync(secBaseDir(projectRoot));
    const file = fs.realpathSync(run.artifactManifestPath);
    const relative = path.relative(base, file);
    return relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative) &&
      path.basename(file) === `${run.id}.jsonl` && sha256File(file) === run.artifactManifestSha256;
  } catch { return false; }
}

export function repeatedFailedExecution(projectRoot: string): string | undefined {
  const last = readExecutions(projectRoot).slice(-2);
  const failed = (item: ExecutionRecord): boolean => item.timedOut || item.exitCode === null || item.exitCode !== 0 || Boolean(item.error && !item.output.trim());
  if (last.length < 2 || last.some((item) => !failed(item))) return undefined;
  const [a, b] = last as [ExecutionRecord, ExecutionRecord];
  return a.program === b.program && JSON.stringify(a.args) === JSON.stringify(b.args)
    ? `${b.program} ${b.args.join(" ")}`.trim() : undefined;
}

export function artifactDiskUsage(projectRoot: string): number {
  const runRoot = secStateDir(projectRoot);
  const stack = [path.join(runRoot, "artifacts"), path.join(runRoot, "artifact-manifests"),
    path.join(runRoot, "archive-coverage")];
  const databases = [path.join(runRoot, "state-index.sqlite"),
    path.join(projectRoot, ".pi-loopsec", "project", "artifact-index.sqlite")];
  let total = 0;
  for (const file of databases) for (const candidate of [file, `${file}-wal`, `${file}-shm`]) {
    try { total += fs.statSync(candidate).size; } catch { /* An absent cache costs no space. */ }
  }
  while (stack.length > 0) {
    const dir = stack.pop()!;
    let entries: fs.Dirent[];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const entry of entries) {
      const file = path.join(dir, entry.name);
      if (entry.isDirectory()) stack.push(file);
      else if (entry.isFile()) {
        try { total += fs.statSync(file).size; } catch { /* Missing during a concurrent write. */ }
      }
    }
  }
  return total;
}

function resolveProgram(program: string, cwd: string): string | undefined {
  const candidates = program.includes(path.sep)
    ? [path.resolve(cwd, program)]
    : (process.env.PATH ?? "").split(path.delimiter).map((dir) => path.join(dir, program));
  for (const candidate of candidates) {
    try { fs.accessSync(candidate, fs.constants.X_OK); return fs.realpathSync(candidate); }
    catch { /* Try the next PATH directory. */ }
  }
  return undefined;
}

function inputHashes(root: string, files: readonly string[]):
  { ok: true; value: ExecutionRecord["inputHashes"] } | { ok: false; error: string } {
  let realRoot: string;
  try { realRoot = fs.realpathSync(root); }
  catch { return { ok: false, error: "project root is unavailable for input fingerprinting" }; }
  const inputs: ExecutionRecord["inputHashes"] = [];
  for (const file of files) {
    if (typeof file !== "string" || !file.trim() || file.includes("\0")) {
      return { ok: false, error: "inputFiles must contain project-relative file paths" };
    }
    try {
      const real = fs.realpathSync(path.resolve(root, file));
      const relative = path.relative(realRoot, real);
      if (relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
        return { ok: false, error: `declared input is outside the project: ${file}` };
      }
      const sha256 = sha256File(real);
      if (!sha256) return { ok: false, error: `declared input could not be fingerprinted: ${file}` };
      const normalized = relative.split(path.sep).join("/");
      if (!inputs.some((item) => item.file === normalized)) inputs.push({ file: normalized, sha256 });
    } catch { return { ok: false, error: `declared input is missing or unreadable: ${file}` }; }
  }
  return { ok: true, value: inputs };
}

function artifactFiles(root: string, manifestPath: string): {
  files: ExecutionRecord["artifacts"]; truncated: boolean; summaryTruncated: boolean;
  fileCount: number; sourceCount: number; manifestSha256?: string;
} {
  const files: ExecutionRecord["artifacts"] = [];
  const stack = [root];
  let truncated = false;
  let fileCount = 0;
  let sourceCount = 0;
  let fd: number | undefined;
  try {
    fs.mkdirSync(path.dirname(manifestPath), { recursive: true });
    fd = fs.openSync(manifestPath, "wx");
  } catch { return { files, truncated: true, summaryTruncated: false, fileCount, sourceCount }; }
  const writeLine = (line: string): void => {
    const bytes = Buffer.from(line + "\n", "utf8");
    let offset = 0;
    while (offset < bytes.length) {
      const written = fs.writeSync(fd!, bytes, offset, bytes.length - offset);
      if (written <= 0) throw new Error("generated-file manifest write stalled");
      offset += written;
    }
  };
  const INTERNAL = new Set([".config", ".cache", ".tmp"]);
  const MAX_OUTPUT_FILES = 1_000_000;
  while (stack.length > 0) {
    const dir = stack.pop()!;
    let entries: fs.Dirent[];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); }
    catch { truncated = true; continue; }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const file = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (dir === root && INTERNAL.has(entry.name)) continue;
        stack.push(file);
      }
      else if (entry.isFile()) {
        if (dir === root && entry.name === "tool-output.txt") continue;
        if (fileCount >= MAX_OUTPUT_FILES) { truncated = true; break; }
        const sha256 = sha256File(file);
        if (!sha256) { truncated = true; continue; }
        const relative = path.relative(root, file).split(path.sep).join("/");
        try { writeLine(JSON.stringify({ file: relative, sha256, bytes: fs.statSync(file).size })); }
        catch { truncated = true; break; }
        fileCount++;
        if (/\.(?:java|kt|smali|json)$/i.test(relative)) sourceCount++;
        if (files.length < 200) files.push({ file: relative, sha256 });
      }
    }
    if (truncated) break;
  }
  try { fs.fsyncSync(fd); }
  catch { truncated = true; }
  try { fs.closeSync(fd); }
  catch { truncated = true; }
  const manifestSha256 = !truncated ? sha256File(manifestPath) : undefined;
  return { files, truncated: truncated || !manifestSha256, summaryTruncated: fileCount > files.length,
    fileCount, sourceCount, ...(manifestSha256 ? { manifestSha256 } : {}) };
}

export async function runExecution(projectRoot: string, input: ExecutionInput): Promise<{ ok: true; value: ExecutionRecord } | { ok: false; error: string }> {
  const program = input.program?.trim();
  if (!program || program.includes("\0")) return { ok: false, error: "program is required" };
  if (!Array.isArray(input.args ?? []) || (input.args?.length ?? 0) > 128 || input.args?.some((arg) => typeof arg !== "string" || arg.includes("\0") || arg.length > 16_000)) {
    return { ok: false, error: "args must be at most 128 safe strings" };
  }
  if (!["inspect", "build", "decompile", "test", "verify"].includes(input.purpose)) return { ok: false, error: "invalid execution purpose" };
  const logFile = executionLogPath(projectRoot);
  const runRoot = path.dirname(logFile);
  const runDir = path.relative(secBaseDir(projectRoot), runRoot) || ".";
  const settings = loadSettings(projectRoot, runDir).settings;
  const hashedInputs = inputHashes(projectRoot, input.inputFiles ?? []);
  if (!hashedInputs.ok) return { ok: false, error: hashedInputs.error };
  let id: string;
  try { id = reserveExecutionId(runRoot); }
  catch (error) { return { ok: false, error: `E-id could not be reserved: ${String(error)}` }; }
  const workspace = input.workspace ?? (["build", "decompile", "test"].includes(input.purpose) ? "artifact" : "project");
  const cwd = workspace === "artifact" ? path.join(runRoot, "artifacts", id) : path.resolve(projectRoot);
  // A declared input remains relative to the project, while artifact work runs elsewhere.
  // Rewrite only an argv element that exactly names that declared file.
  const args = (input.args ?? []).map((arg) => {
    if (workspace !== "artifact" || path.isAbsolute(arg)) return arg;
    const absolute = path.resolve(projectRoot, arg);
    const relative = path.relative(path.resolve(projectRoot), absolute).split(path.sep).join("/");
    return hashedInputs.value.some((item) => item.file === relative) ? absolute : arg;
  });
  try { fs.mkdirSync(cwd, { recursive: true }); }
  catch (error) { return { ok: false, error: `could not create execution workspace: ${String(error)}` }; }
  const env = { ...process.env };
  if (workspace === "artifact") {
    env.XDG_CONFIG_HOME = path.join(cwd, ".config");
    env.XDG_CACHE_HOME = path.join(cwd, ".cache");
    env.TMPDIR = path.join(cwd, ".tmp");
    for (const dir of [env.XDG_CONFIG_HOME, env.XDG_CACHE_HOME, env.TMPDIR]) fs.mkdirSync(dir, { recursive: true });
  }
  const inputs = hashedInputs.value;
  const resolvedProgram = resolveProgram(program, cwd);
  const programSha256 = resolvedProgram ? sha256File(resolvedProgram) : undefined;
  const at = nowIso();
  const outputDir = path.join(runRoot, "artifacts", id);
  const outputFile = path.join(outputDir, "tool-output.txt");
  try { fs.mkdirSync(outputDir, { recursive: true }); fs.writeFileSync(outputFile, "", "utf8"); }
  catch (error) { return { ok: false, error: `could not create execution output file: ${String(error)}` }; }
  const decoder = new StringDecoder("utf8");
  let carry = "";
  let outputBytes = 0;
  let retainedOutputBytes = 0;
  let outputChars = 0;
  let head = "";
  let tail = "";
  let redactedAny = false;
  let retentionTruncated = false;
  let writeError: string | undefined;
  const tailLimit = Math.max(100, Math.floor(settings.maxOutputChars / 2));
  const acceptText = (value: string): void => {
    if (!value) return;
    const cleaned = redactSecrets(value);
    redactedAny ||= cleaned.changed;
    outputChars += cleaned.text.length;
    if (head.length < settings.maxOutputChars) head += cleaned.text.slice(0, settings.maxOutputChars - head.length);
    tail = (tail + cleaned.text).slice(-tailLimit);
    const encoded = Buffer.from(cleaned.text, "utf8");
    const room = Math.max(0, settings.maxExecutionOutputBytes - retainedOutputBytes);
    if (encoded.length > room) retentionTruncated = true;
    if (room > 0 && !writeError) {
      const kept = encoded.subarray(0, room);
      try { fs.appendFileSync(outputFile, kept); retainedOutputBytes += kept.length; }
      catch (error) { writeError = String(error); }
    }
  };
  const acceptChunk = (chunk: Buffer): void => {
    outputBytes += chunk.length;
    const joined = carry + decoder.write(chunk);
    if (joined.length > 1_024) {
      acceptText(joined.slice(0, -1_024));
      carry = joined.slice(-1_024);
    } else carry = joined;
  };
  let child: ReturnType<typeof spawn>;
  try {
    child = spawn(program, args, { cwd, shell: false, env, stdio: ["ignore", "pipe", "pipe"],
      ...(input.signal ? { signal: input.signal } : {}) });
  } catch (error) { return { ok: false, error: `command could not start: ${String(error)}` }; }
  let spawnError: string | undefined;
  let timedOut = false;
  const exitCode = await new Promise<number | null>((resolve) => {
    child.stdout?.on("data", acceptChunk);
    child.stderr?.on("data", acceptChunk);
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGTERM");
      const force = setTimeout(() => child.kill("SIGKILL"), 5_000);
      force.unref();
    }, settings.commandTimeoutMs);
    child.on("error", (error) => { spawnError = error.message; });
    child.on("close", (code) => { clearTimeout(timer); resolve(code); });
  });
  acceptText(carry + decoder.end());
  const outputTruncated = outputChars > settings.maxOutputChars || retentionTruncated || Boolean(writeError);
  const output = outputChars > settings.maxOutputChars
    ? `${head.slice(0, tailLimit)}\n… [omitted from model summary; redacted output: ${outputFile}${retentionTruncated ? "; file capped" : ""}]\n${tail}`
    : head;
  const artifactManifestPath = path.join(runRoot, "artifact-manifests", `${id}.jsonl`);
  const artifacts = workspace === "artifact" ? artifactFiles(cwd, artifactManifestPath)
    : { files: [], truncated: false, summaryTruncated: false, fileCount: 0, sourceCount: 0 };
  const archiveInputs = inputs.filter((item) => /\.(?:jar|war)$/i.test(item.file));
  const archiveCoverage = workspace === "artifact" && input.purpose === "decompile" &&
    exitCode === 0 && !timedOut &&
    archiveInputs.length === 1 && artifacts.manifestSha256 && !artifacts.truncated
    ? await recordArchiveCoverage({ runRoot, id,
      originalFile: path.resolve(projectRoot, archiveInputs[0]!.file),
      originalSha256: archiveInputs[0]!.sha256, outputManifestPath: artifactManifestPath,
      outputManifestSha256: artifacts.manifestSha256 }) : undefined;
  const activeRound = loadSecIn(projectRoot, runDir)?.snapshot.loop?.round;
  const executionError = spawnError && !(exitCode === 0 && (output.trim() || artifacts.files.length > 0))
    ? spawnError : writeError;
  const record: ExecutionRecord = {
    id, at, purpose: input.purpose, program, args, cwd,
    source: "sec_exec",
    ...(activeRound ? { round: activeRound } : {}),
    ...(resolvedProgram ? { resolvedProgram } : {}),
    ...(programSha256 ? { programSha256 } : {}),
    inputHashes: inputs, artifacts: artifacts.files, artifactsTruncated: artifacts.truncated,
    ...(workspace === "artifact" ? { artifactManifestPath, artifactFileCount: artifacts.fileCount,
      artifactSourceCount: artifacts.sourceCount, artifactSummaryTruncated: artifacts.summaryTruncated } : {}),
    ...(artifacts.manifestSha256 ? { artifactManifestSha256: artifacts.manifestSha256 } : {}),
    ...(archiveCoverage?.ok ? { archiveCoverage: archiveCoverage.value } :
      archiveCoverage && !archiveCoverage.ok ? { archiveCoverageError: archiveCoverage.error } : {}),
    output, outputFile, outputBytes, retainedOutputBytes, outputTruncated, redacted: redactedAny,
    exitCode,
    timedOut,
    ...(executionError ? { error: executionError } : {}),
  };
  try {
    fs.mkdirSync(runRoot, { recursive: true });
    fs.appendFileSync(logFile, JSON.stringify(record) + "\n", "utf8");
  } catch (error) {
    return { ok: false, error: `${id} ran but could not be recorded: ${String(error)}` };
  }
  return { ok: true, value: record };
}

/** Attach an already-completed Pi bash call without rerunning it or fencing bash. */
export function recordExternalBashResult(projectRoot: string, input: { toolCallId: string; command: string;
  round?: number; output: string; exitCode?: number | null; truncated?: boolean; fullOutputPath?: string; isError: boolean }):
  { ok: true; value: ExecutionRecord } | { ok: false; error: string } {
  const existing = readExecutions(projectRoot);
  const duplicate = existing.find((item) => item.source === "pi-bash" && item.toolCallId === input.toolCallId);
  if (duplicate) return { ok: true, value: duplicate };
  if (!input.command?.trim() || !input.toolCallId) return { ok: false, error: "bash call has no command or toolCallId" };
  const settings = loadSettings(projectRoot).settings;
  const logFile = executionLogPath(projectRoot);
  let id: string;
  try { id = reserveExecutionId(path.dirname(logFile)); }
  catch (error) { return { ok: false, error: `bash call completed but E-id could not be reserved: ${String(error)}` }; }
  const program = resolveProgram("bash", projectRoot);
  const programSha256 = program ? sha256File(program) : undefined;
  const clipped = input.output.length > settings.maxOutputChars
    ? `${input.output.slice(0, settings.maxOutputChars)}\n… [clipped]` : input.output;
  const redacted = redactSecrets(clipped);
  const record: ExecutionRecord = {
    id, at: nowIso(), source: "pi-bash", toolCallId: input.toolCallId,
    ...(input.round !== undefined ? { round: input.round } : {}),
    purpose: "inspect", program: "bash", args: ["-lc", input.command], cwd: path.resolve(projectRoot),
    ...(program ? { resolvedProgram: program } : {}),
    ...(programSha256 ? { programSha256 } : {}),
    // Pi's general bash tool has no explicit inputFiles declaration. The command
    // string alone cannot establish which project files the process consumed.
    // Use sec_exec with inputFiles when the result must count as source evidence.
    inputHashes: [], artifacts: [], artifactsTruncated: false,
    output: redacted.text, outputTruncated: input.truncated === true || input.output.length > settings.maxOutputChars,
    ...(input.fullOutputPath ? { fullOutputPath: input.fullOutputPath } : {}),
    redacted: redacted.changed, exitCode: typeof input.exitCode === "number" && Number.isFinite(input.exitCode) ? input.exitCode : null,
    timedOut: false, ...(input.isError && input.exitCode == null ? { error: "Pi bash returned an error without a recorded exit code" } : {}),
  };
  try {
    fs.mkdirSync(path.dirname(logFile), { recursive: true });
    fs.appendFileSync(logFile, JSON.stringify(record) + "\n", "utf8");
    return { ok: true, value: record };
  } catch (error) { return { ok: false, error: `bash call completed but E-id could not be recorded: ${String(error)}` }; }
}
