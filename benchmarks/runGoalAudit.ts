/** Drive a real /goalsec run through Pi RPC; print a compact, machine-readable result. */
import * as fs from "node:fs";
import * as path from "node:path";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";

import { listRuns, loadSecIn } from "../extensions/loop-sec/store.js";
// This isolated fixture runner loads only the audit extension. Its explicit --tools list
// is a benchmark configuration, not a restriction imposed by /goalsec in normal Pi sessions.
const BENCHMARK_TOOLS = [
  "read", "grep", "find", "ls", "bash", "write", "edit",
  "sec_recon", "sec_finding", "sec_surface", "sec_clear", "sec_dig", "sec_reopen",
  "sec_update", "sec_verify", "sec_observe", "sec_recall", "sec_show",
  "sec_escalate", "sec_research", "sec_goal", "sec_constraint",
];

const root = process.argv[2] ? path.resolve(process.argv[2]) : "";
const objective = process.argv[3] ?? "";
const model = process.argv[4] ?? "free01/gpt-6-sol";
const maxRounds = Number(process.argv[5] ?? "12");
const timeoutMs = Number(process.argv[6] ?? "1200000");
const resume = process.argv[7] === "resume";
if (!root || !fs.existsSync(root) || !objective || !Number.isInteger(maxRounds) || maxRounds < 1 ||
    !Number.isInteger(timeoutMs) || timeoutMs < 60000) {
  process.stderr.write("Usage: npm run benchmark:goal-audit -- /absolute/fixture/root 'objective' [model] [maxRounds] [timeoutMs] [resume]\n");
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
const extension = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../extensions/loop-sec/index.ts");
const extensionDir = path.dirname(extension);
const extensionDigest = createHash("sha256");
for (const file of fs.readdirSync(extensionDir).filter((name) => name.endsWith(".ts")).sort()) {
  extensionDigest.update(file).update(fs.readFileSync(path.join(extensionDir, file)));
}
const sourceDigest = extensionDigest.digest("hex").slice(0, 16);
const child = spawn("pi", ["--mode", "rpc", "--no-session", "--model", model, "--no-extensions",
  "--extension", extension, "--tools", BENCHMARK_TOOLS.join(","), "--approve"],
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
let finished = false;
const finish = (why: string): void => {
  if (finished) return;
  finished = true;
  clearInterval(poll);
  const run = listRuns(root).at(-1);
  const loop = run ? loadSecIn(root, run.dir)?.snapshot.loop : undefined;
  process.stdout.write(JSON.stringify({ kind: "goal-audit-pilot", root, model, sourceDigest, why, accepted,
    elapsedMs: Date.now() - started, eventCount, eventTypes, toolNames, diagnostics: diagnostics.slice(-8),
    run: run?.run ?? null, status: loop?.status ?? null,
    rounds: loop?.round ?? null, stderr: stderr.slice(-2000) }) + "\n");
  child.kill("SIGTERM");
  process.exitCode = why === "settled" && loop?.status === "complete" ? 0 : 2;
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
