/** Archive native MCP results with original-artifact provenance when the tool exposes a verifiable binding. */
import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { executionLogPath, readExecutions, type ExecutionRecord } from "./execution.js";
import { reserveExecutionId } from "./executionIds.js";
import { MCP_PROFILE_DIR, loadMcpCatalog, profileForMcpTool, type McpProfile } from "./mcpCatalog.js";
import { redactSecrets } from "./redaction.js";
import { loadSettings } from "./settings.js";
import { nowIso, resolveRunDir } from "./store.js";
import { artifactHashMatches, readTargetManifest } from "./targetManifest.js";

export interface NativeToolResultInput {
  toolName: string;
  toolCallId: string;
  input: unknown;
  content: Array<{ type?: string; text?: string }>;
  details?: unknown;
  structuredContent?: unknown;
  isError: boolean;
  sessionId?: string;
  round?: number;
}

type Recorded = { ok: true; value: ExecutionRecord } | { ok: false; error: string } | undefined;

function object(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}
function sha256(value: Buffer | string): string { return createHash("sha256").update(value).digest("hex"); }
function inside(root: string, file: string): boolean {
  const relative = path.relative(root, file);
  return relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
}
function originalInput(projectRoot: string, runDir: string, requested: unknown,
  kinds: readonly string[]): ExecutionRecord["inputHashes"] {
  if (typeof requested !== "string" || !requested.trim()) return [];
  try {
    const root = fs.realpathSync(projectRoot);
    const real = fs.realpathSync(path.resolve(root, requested));
    if (!inside(root, real) || !fs.statSync(real).isFile()) return [];
    const file = path.relative(root, real).split(path.sep).join("/");
    const manifest = readTargetManifest(projectRoot, runDir);
    const artifact = manifest?.artifacts.find((item) => item.file === file && kinds.includes(item.kind));
    return artifact?.sha256 && artifactHashMatches(projectRoot, file, artifact.sha256)
      ? [{ file, sha256: artifact.sha256 }] : [];
  } catch { return []; }
}
function responseInstance(input: NativeToolResultInput): string | undefined {
  const structured = object(input.structuredContent);
  if (typeof structured.instance_id === "string" && structured.instance_id.trim()) return structured.instance_id;
  const raw = input.content.filter((part) => part.type === "text" && typeof part.text === "string")
    .map((part) => part.text).join("\n").trim();
  if (!raw || raw.length > 100_000) return undefined;
  try {
    const parsed = object(JSON.parse(raw.replace(/^```(?:json)?\s*|\s*```$/g, "")));
    return typeof parsed.instance_id === "string" && parsed.instance_id.trim() ? parsed.instance_id : undefined;
  } catch { return undefined; }
}

function implementationIdentity(profile: McpProfile): { version: string; sha256: string } | undefined {
  if (!profile.implementationPackage || !profile.implementationFiles?.length) return undefined;
  const thisPackage = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
  const roots = [path.join(path.dirname(thisPackage), profile.implementationPackage)];
  if (process.env.GOALSEC_HOST === "omp") roots.push(
    path.join(os.homedir(), ".omp", "plugins", "node_modules", profile.implementationPackage));
  for (const candidate of roots) {
    try {
      const root = fs.realpathSync(candidate);
      const details = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8")) as { version?: unknown };
      if (typeof details.version !== "string" || !details.version) continue;
      const digest = createHash("sha256");
      for (const name of profile.implementationFiles) {
        const file = fs.realpathSync(path.join(root, name));
        const stat = fs.statSync(file);
        if (!inside(root, file) || !stat.isFile() || stat.size > 10_000_000) throw new Error("invalid implementation file");
        digest.update(name).update("\0").update(fs.readFileSync(file)).update("\0");
      }
      return { version: details.version, sha256: digest.digest("hex") };
    } catch { /* Try another installed package root. */ }
  }
  return undefined;
}

/** A query belongs to the last current open in the same OMP session, or an explicitly named instance. */
function boundOpen(records: readonly ExecutionRecord[], profile: McpProfile, sessionId: string | undefined,
  requestedInstance: string | undefined): ExecutionRecord | undefined {
  if (!sessionId) return undefined;
  const instances = new Map<string, ExecutionRecord>();
  let current: ExecutionRecord | undefined;
  for (const record of records) {
    if (record.source !== "mcp-tool" || record.toolProfileId !== profile.id ||
        record.sessionId !== sessionId || record.exitCode !== 0) continue;
    if (record.toolName === profile.openTool) {
      if (record.inputHashes.length === 0) continue;
      if (record.mcpInstanceId) instances.set(record.mcpInstanceId, record);
      if (record.mcpSetCurrent !== false) current = record;
    } else if (record.toolName === profile.closeTool) {
      const closed = record.mcpInstanceId ?? current?.mcpInstanceId;
      if (closed) instances.delete(closed);
      if (!closed || current?.mcpInstanceId === closed) current = undefined;
    }
  }
  return requestedInstance ? instances.get(requestedInstance) : current;
}

function retainedText(projectRoot: string, runDir: string, id: string, input: NativeToolResultInput):
  { output: string; outputFile: string; outputFileSha256: string; outputBytes: number;
    retainedOutputBytes: number; outputTruncated: boolean; redacted: boolean } {
  const settings = loadSettings(projectRoot, runDir).settings;
  const visible = input.content.filter((part) => part.type === "text" && typeof part.text === "string")
    .map((part) => part.text!).join("\n");
  let full = visible;
  let complete = true;
  const candidate = object(input.details).fullOutputPath;
  if (typeof candidate === "string" && path.isAbsolute(candidate)) {
    try {
      const real = fs.realpathSync(candidate);
      const temp = fs.realpathSync(os.tmpdir());
      const run = fs.realpathSync(resolveRunDir(projectRoot, runDir)!);
      const stat = fs.statSync(real);
      if ((!inside(temp, real) && !inside(run, real)) || !stat.isFile() ||
          stat.size > settings.maxExecutionOutputBytes) throw new Error("full output is outside the run or retention budget");
      full = fs.readFileSync(real, "utf8");
    } catch { complete = false; }
  } else if (/\[Output truncated\b|\[output truncated\b/i.test(visible)) complete = false;
  const bytes = Buffer.byteLength(full);
  const max = settings.maxExecutionOutputBytes;
  if (bytes > max) { full = Buffer.from(full).subarray(0, max).toString("utf8"); complete = false; }
  const cleaned = redactSecrets(full);
  const outputDir = path.join(resolveRunDir(projectRoot, runDir)!, "artifacts", id);
  fs.mkdirSync(outputDir, { recursive: true });
  const outputFile = path.join(outputDir, "tool-output.txt");
  fs.writeFileSync(outputFile, cleaned.text, "utf8");
  const limit = settings.maxOutputChars;
  const output = cleaned.text.length > limit ?
    `${cleaned.text.slice(0, Math.floor(limit / 2))}\n… [full redacted output: ${outputFile}]\n${cleaned.text.slice(-Math.floor(limit / 2))}`
    : cleaned.text;
  return { output, outputFile, outputFileSha256: sha256(cleaned.text), outputBytes: bytes,
    retainedOutputBytes: Buffer.byteLength(cleaned.text), outputTruncated: !complete, redacted: cleaned.changed };
}

/** Re-read the retained output only from this project's audit directory and verify its digest. */
export function readMcpEvidenceOutput(projectRoot: string, record: ExecutionRecord): string | undefined {
  if (record.source !== "mcp-tool" || !record.outputFile || !record.outputFileSha256 || record.outputTruncated) return undefined;
  try {
    const base = fs.realpathSync(path.join(projectRoot, ".pi-loopsec"));
    const file = fs.realpathSync(record.outputFile);
    const stat = fs.statSync(file);
    if (!inside(base, file) || !stat.isFile() || stat.size !== record.retainedOutputBytes ||
        stat.size > 100_000_000) return undefined;
    const text = fs.readFileSync(file, "utf8");
    return sha256(text) === record.outputFileSha256 ? text : undefined;
  } catch { return undefined; }
}

/** Returns undefined for tools without an MCP profile; those still remain in tool-events.jsonl. */
export function recordMcpToolResult(projectRoot: string, runDir: string, input: NativeToolResultInput): Recorded {
  const catalog = loadMcpCatalog();
  const profile = profileForMcpTool(catalog, input.toolName);
  if (!profile) return undefined;
  const existing = readExecutions(projectRoot, runDir);
  const duplicate = existing.find((item) => item.source === "mcp-tool" && item.toolCallId === input.toolCallId);
  if (duplicate) return { ok: true, value: duplicate };
  if (!input.toolCallId) return { ok: false, error: "MCP result has no toolCallId" };
  let id: string;
  try { id = reserveExecutionId(path.dirname(executionLogPath(projectRoot, runDir))); }
  catch (error) { return { ok: false, error: `MCP result E-id could not be reserved: ${String(error)}` }; }
  const params = object(input.input);
  const requestedInstance = typeof params[profile.instanceArg] === "string" && params[profile.instanceArg]
    ? params[profile.instanceArg] as string : undefined;
  const open = input.toolName === profile.openTool;
  const close = input.toolName === profile.closeTool;
  const binding = !open ? boundOpen(existing, profile, input.sessionId, requestedInstance) : undefined;
  const boundHashes = binding?.inputHashes.filter((item) =>
    artifactHashMatches(projectRoot, item.file, item.sha256)) ?? [];
  const inputHashes = open ? originalInput(projectRoot, runDir, params[profile.pathArg], profile.artifactKinds)
    : profile.queryTools.includes(input.toolName) ? boundHashes : [];
  const instanceId = open ? responseInstance(input) : requestedInstance ?? binding?.mcpInstanceId;
  let retained: ReturnType<typeof retainedText>;
  try { retained = retainedText(projectRoot, runDir, id, input); }
  catch (error) { return { ok: false, error: `MCP output could not be retained: ${String(error)}` }; }
  let profileSha256: string | undefined;
  try { profileSha256 = sha256(fs.readFileSync(path.join(MCP_PROFILE_DIR, `${profile.id}.json`))); }
  catch { /* The tool call is retained but cannot be formal evidence without profile provenance. */ }
  const implementation = implementationIdentity(profile);
  let rawInput = "";
  try { rawInput = JSON.stringify(input.input) ?? ""; } catch { /* Keep the call result without serializing cyclic input. */ }
  const cleanedInput = redactSecrets(rawInput.slice(0, 20_000));
  const record: ExecutionRecord = {
    id, at: nowIso(), source: "mcp-tool", toolCallId: input.toolCallId, toolName: input.toolName,
    toolProfileId: profile.id, ...(profileSha256 ? { toolProfileSha256: profileSha256 } : {}),
    ...(implementation ? { toolImplementationVersion: implementation.version,
      toolImplementationSha256: implementation.sha256 } : {}),
    ...(rawInput ? { toolInput: cleanedInput.text, toolInputSha256: sha256(rawInput) } : {}),
    ...(input.sessionId ? { sessionId: input.sessionId } : {}),
    ...(input.round !== undefined ? { round: input.round } : {}),
    ...(instanceId ? { mcpInstanceId: instanceId } : {}),
    ...(open ? { mcpSetCurrent: params[profile.setCurrentArg ?? "set_current"] !== false } : {}),
    ...(!open && !close && binding && inputHashes.length ? { boundFromEvidenceId: binding.id } : {}),
    purpose: "inspect", program: input.toolName, args: [], cwd: path.resolve(projectRoot),
    inputHashes, artifacts: [], artifactsTruncated: false,
    ...retained, redacted: retained.redacted || cleanedInput.changed,
    exitCode: input.isError ? 1 : 0, timedOut: false,
    ...(input.isError ? { error: "MCP tool returned an error" } : {}),
  };
  try {
    const file = executionLogPath(projectRoot, runDir);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.appendFileSync(file, JSON.stringify(record) + "\n", "utf8");
    return { ok: true, value: record };
  } catch (error) { return { ok: false, error: `MCP result could not be recorded: ${String(error)}` }; }
}
