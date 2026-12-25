/** Passive trace of Pi tool outcomes during an audit round. Never blocks a tool. */
import * as fs from "node:fs";
import * as path from "node:path";

import { secStateDir, nowIso } from "./store.js";
import { redactSecrets } from "./redaction.js";

export interface ToolTraceInput {
  toolName: string;
  toolCallId: string;
  round?: number;
  parentToolCallId?: string;
  input: unknown;
  content: unknown;
  isError: boolean;
}

function summarized(value: unknown, limit = 4_000): { text: string; truncated: boolean; redacted: boolean } {
  let raw: string;
  try { raw = typeof value === "string" ? value : JSON.stringify(value) ?? "null"; }
  catch { raw = "[unserializable tool data]"; }
  const truncated = raw.length > limit;
  const cleaned = redactSecrets(truncated ? `${raw.slice(0, limit)}\n… [clipped]` : raw);
  return { text: cleaned.text, truncated, redacted: cleaned.changed };
}

export function toolTracePath(projectRoot: string): string {
  return path.join(secStateDir(projectRoot), "tool-events.jsonl");
}

export function recordToolResult(projectRoot: string, input: ToolTraceInput): boolean {
  const args = summarized(input.input);
  const result = summarized(input.content);
  try {
    const file = toolTracePath(projectRoot);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.appendFileSync(file, JSON.stringify({
      at: nowIso(), toolName: input.toolName, toolCallId: input.toolCallId,
      ...(input.round !== undefined ? { round: input.round } : {}),
      ...(input.parentToolCallId ? { parentToolCallId: input.parentToolCallId } : {}),
      isError: input.isError, input: args.text, output: result.text,
      inputTruncated: args.truncated, outputTruncated: result.truncated,
      redacted: args.redacted || result.redacted,
    }) + "\n", "utf8");
    return true;
  } catch { return false; }
}

export function toolResultsForRound(projectRoot: string, round: number): number {
  try {
    return fs.readFileSync(toolTracePath(projectRoot), "utf8").split("\n").reduce((count, line) => {
      if (!line.trim()) return count;
      try { return count + (JSON.parse(line).round === round ? 1 : 0); }
      catch { return count; }
    }, 0);
  } catch { return 0; }
}

/** Suggest existing project files after an ENOENT; never reads file contents or reaches outside the root. */
export function suggestExistingPaths(projectRoot: string, requested: string, limit = 5): string[] {
  const root = path.resolve(projectRoot);
  const wanted = path.resolve(root, requested);
  const relative = path.relative(root, wanted);
  if (relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) return [];
  const name = path.basename(requested).toLowerCase();
  const parents = relative.split(path.sep).slice(0, -1).reverse().map((item) => item.toLowerCase());
  const skip = new Set([".git", ".pi-loopsec", ".pi-hypothesis", "node_modules", "vendor", ".venv"]);
  const stack = [root];
  const matches: { file: string; score: number }[] = [];
  let seen = 0;
  while (stack.length && seen < 8_000) {
    const dir = stack.pop()!;
    let entries: fs.Dirent[];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const entry of entries) {
      const absolute = path.join(dir, entry.name);
      if (entry.isDirectory()) { if (!skip.has(entry.name)) stack.push(absolute); continue; }
      if (!entry.isFile()) continue;
      seen++;
      const candidateName = entry.name.toLowerCase();
      if (candidateName !== name && !candidateName.includes(name) && !name.includes(candidateName)) continue;
      const file = path.relative(root, absolute).split(path.sep).join("/");
      const candidateParents = file.split("/").slice(0, -1).reverse().map((item) => item.toLowerCase());
      const parentScore = parents.reduce((sum, item, index) => sum + (candidateParents[index] === item ? 10 : 0), 0);
      matches.push({ file, score: (candidateName === name ? 100 : 20) + parentScore });
    }
  }
  return matches.sort((a, b) => b.score - a.score || a.file.localeCompare(b.file)).slice(0, Math.max(1, limit)).map((item) => item.file);
}
