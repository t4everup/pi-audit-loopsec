/** Drive a real /goalsec run through Pi RPC; print a compact, machine-readable result. */
import * as fs from "node:fs";
import * as path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";

import { listRuns, loadSecIn } from "../extensions/loop-sec/store.js";
import { pauseLoop } from "../extensions/loop-sec/loop.js";
import { writeSecReport } from "../extensions/loop-sec/sec.js";
import { saveSettings } from "../extensions/loop-sec/settings.js";
// This isolated fixture runner loads only the audit extension. Its explicit --tools list
// is a benchmark configuration, not a restriction imposed by /goalsec in normal Pi sessions.
const BENCHMARK_TOOLS = [
  "read", "grep", "find", "ls", "bash", "write", "edit",
  "sec_recon", "sec_finding", "sec_surface", "sec_clear", "sec_dig", "sec_reopen",
  "sec_update", "sec_verify", "sec_observe", "sec_recall", "sec_show",
  "sec_escalate", "sec_research", "sec_goal", "sec_constraint",
  "sec_exec", "sec_target", "sec_skill", "sec_source_scan", "sec_scope", "sec_artifact_scope", "sec_binary_verify", "sec_delegate_suggest", "sec_delegate", "sec_tasks",
];

const root = process.argv[2] ? path.resolve(process.argv[2]) : "";
const objective = process.argv[3] ?? "";
const fullEnvironment = process.env.GOALSEC_BENCH_FULL_ENV === "1";
const model = process.argv[4] ?? (fullEnvironment ? "" : "free01/gpt-6-sol");
const maxRounds = Number(process.argv[5] ?? "12");
const timeoutMs = Number(process.argv[6] ?? "1200000");
const resume = process.argv[7] === "resume";
if (!root || !fs.existsSync(root) || !objective || !model || !Number.isInteger(maxRounds) || maxRounds < 1 ||
    !Number.isInteger(timeoutMs) || timeoutMs < 60000) {
  process.stderr.write("Usage: npm run benchmark:goal-audit -- /absolute/fixture/root 'objective' [model] [maxRounds] [timeoutMs] [resume]\nFull-environment runs require an explicit model.\n");
  process.exit(1);
}
if (fs.existsSync(path.join(root, "label.json"))) {
  process.stderr.write("Remove label.json from the audited project; keep answer keys outside the model's source tree.\n");
  process.exit(1);
}
if ((!resume && listRuns(root).length > 0) || (resume && listRuns(root).length !== 1)) {
  process.stderr.write(resume ? "Resume requires exactly one existing run.\n" :
    "Use a fresh fixture copy so one run has an unambiguous score.\n");
  process.exit(1);
}
const maxRoundMs = Number(process.env.GOALSEC_BENCH_MAX_ROUND_MS ?? "0");
const maxRoundTokens = Number(process.env.GOALSEC_BENCH_MAX_ROUND_TOKENS ?? "0");
const maxRoundToolCalls = Number(process.env.GOALSEC_BENCH_MAX_ROUND_TOOL_CALLS ?? "0");
if ([maxRoundMs, maxRoundTokens, maxRoundToolCalls].some((value) => !Number.isSafeInteger(value) || value < 0)) {
  process.stderr.write("GOALSEC_BENCH_MAX_ROUND_MS/TOKENS/TOOL_CALLS must be nonnegative integers.\n");
  process.exit(1);
}
if (maxRoundMs > 0 || maxRoundTokens > 0 || maxRoundToolCalls > 0) {
  const saved = saveSettings(root, {
    ...(maxRoundMs > 0 ? { maxRoundMs } : {}),
    ...(maxRoundTokens > 0 ? { maxRoundTokens } : {}),
    ...(maxRoundToolCalls > 0 ? { maxRoundToolCalls } : {}),
  });
  if (!saved.ok) {
    process.stderr.write(`Could not set the round budget: ${saved.errors.join("; ")}\n`);
    process.exit(1);
  }
}
const extension = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../extensions/loop-sec/index.ts");
if (fullEnvironment) {
  const listed = spawnSync("pi", ["list"], { encoding: "utf8", timeout: 20_000 });
  const localPackage = path.resolve(path.dirname(extension), "../..");
  if (listed.status !== 0 || !listed.stdout.includes(localPackage)) {
    process.stderr.write(`Full-environment benchmark requires Pi to load the local package at ${localPackage}.\n`);
    process.exit(1);
  }
}
const extensionDir = path.dirname(extension);
const extensionDigest = createHash("sha256");
for (const file of fs.readdirSync(extensionDir).filter((name) => name.endsWith(".ts")).sort()) {
  extensionDigest.update(file).update(fs.readFileSync(path.join(extensionDir, file)));
}
const sourceDigest = extensionDigest.digest("hex").slice(0, 16);
const child = spawn("pi", ["--mode", "rpc", "--no-session", "--model", model,
  ...(fullEnvironment ? [] : ["--no-extensions", "--extension", extension, "--tools", BENCHMARK_TOOLS.join(",")]),
  "--approve"],
{ cwd: root, stdio: ["pipe", "pipe", "pipe"] });
const started = Date.now();
let stdout = "";
let stderr = "";
let accepted = false;
let seenRunning = false;
let eventCount = 0;
const eventTypes: Record<string, number> = {};
const toolNames: Record<string, number> = {};
const diagnostics: string[] = [];
let finishing = false;
let finalized = false;
const finalize = (why: string): void => {
  if (finalized) return;
  finalized = true;
  if (why === "timeout") {
    const pending = listRuns(root).at(-1);
    const snapshot = pending ? loadSecIn(root, pending.dir)?.snapshot : undefined;
    if (pending && snapshot?.loop?.status === "running") {
      const paused = pauseLoop(root, snapshot, "Benchmark wall-clock timeout; model process ended before audit completion.",
        new Date().toISOString(), "sec", pending.dir);
      if (paused.ok) {
        const after = loadSecIn(root, pending.dir)?.snapshot;
        if (after?.loop) writeSecReport(root, after, after.loop, { runDir: pending.dir });
      }
    }
  }
  const run = listRuns(root).at(-1);
  const loop = run ? loadSecIn(root, run.dir)?.snapshot.loop : undefined;
  process.stdout.write(JSON.stringify({ kind: "goal-audit-pilot", root, model, sourceDigest, fullEnvironment, why, accepted,
    elapsedMs: Date.now() - started, eventCount, eventTypes, toolNames, diagnostics: diagnostics.slice(-8),
    run: run?.run ?? null, status: loop?.status ?? null,
    rounds: loop?.round ?? null, stderr: stderr.slice(-2000) }) + "\n");
  process.exitCode = why === "settled" && loop?.status === "complete" ? 0 : 2;
};
const finish = (why: string): void => {
  if (finishing) return;
  finishing = true;
  clearInterval(poll);
  if (why === "pi-exited" || why === "spawn-error" || child.exitCode !== null) return finalize(why);
  child.once("exit", () => finalize(why));
  child.kill("SIGTERM");
  // A provider request may not unwind on SIGTERM. Do not leave a model call running
  // after the benchmark has reported timeout.
  const hardStop = setTimeout(() => {
    if (child.exitCode === null) child.kill("SIGKILL");
  }, 5_000);
  hardStop.unref();
};
child.stdout.on("data", (chunk: Buffer) => {
  stdout += chunk.toString("utf8");
  for (;;) {
    const end = stdout.indexOf("\n");
    if (end < 0) break;
    const line = stdout.slice(0, end);
    stdout = stdout.slice(end + 1);
    if (!line.trim()) continue;
    eventCount++;
    try {
      const event = JSON.parse(line) as { type?: string; id?: string; success?: boolean;
        error?: string; message?: unknown; reason?: string; toolName?: string };
      eventTypes[event.type ?? "unknown"] = (eventTypes[event.type ?? "unknown"] ?? 0) + 1;
      if (event.type === "response" && event.id === "start") accepted = event.success === true;
      if (event.type === "tool_execution_start" && event.toolName) {
        toolNames[event.toolName] = (toolNames[event.toolName] ?? 0) + 1;
      }
      if (event.type === "error") diagnostics.push(JSON.stringify({ error: event.error, reason: event.reason }).slice(0, 500));
      if (event.type === "message_end" && typeof event.message === "object" && event.message &&
          "role" in event.message && (event.message as { role?: string }).role === "assistant") {
        const content = (event.message as { content?: unknown }).content;
        const text = Array.isArray(content) ? content.filter((part) => part?.type === "text")
          .map((part) => String(part.text ?? "")).join(" ").slice(0, 500) : "";
        if (text) diagnostics.push(text);
      }
    } catch { stderr += `Invalid RPC line: ${line.slice(0, 200)}\n`; }
  }
});
child.stderr.on("data", (chunk: Buffer) => { stderr = (stderr + chunk.toString("utf8")).slice(-4000); });
child.on("error", (error) => { stderr += String(error); finish("spawn-error"); });
child.on("exit", () => finish("pi-exited"));
child.stdin.write(JSON.stringify({ id: "start", type: "prompt",
  message: resume ? `/goalsec resume maxRounds=${maxRounds}` :
    `/goalsec start "${objective.replaceAll('"', "'")}" maxRounds=${maxRounds} plateau=4` }) + "\n");
const poll = setInterval(() => {
  if (Date.now() - started > timeoutMs) return finish("timeout");
  const run = listRuns(root).at(-1);
  const loop = run ? loadSecIn(root, run.dir)?.snapshot.loop : undefined;
  if (loop?.status === "running") seenRunning = true;
  if (accepted && loop && (loop.status === "complete" || loop.status === "stopped" ||
      loop.status === "paused" && seenRunning)) finish("settled");
}, 1000);
