/** Per-run model usage accounting; all limits are opt-in and never fence tools. */
import * as fs from "node:fs";
import * as path from "node:path";

import { secStateDir, nowIso } from "./store.js";

export interface UsageRecord {
  at: string;
  messageEntryId: string;
  round?: number;
  model: string;
  tokens: number;
  costUsd: number;
  billed: boolean;
}

function usagePath(projectRoot: string): string { return path.join(secStateDir(projectRoot), "usage.jsonl"); }

export function readUsage(projectRoot: string): UsageRecord[] {
  try {
    const unique = new Map<string, UsageRecord>();
    for (const line of fs.readFileSync(usagePath(projectRoot), "utf8").split("\n")) {
      if (!line.trim()) continue;
      try {
        const item = JSON.parse(line) as UsageRecord;
        if (item.messageEntryId && Number.isFinite(item.costUsd) && item.costUsd >= 0) unique.set(item.messageEntryId, item);
      } catch { /* Ignore a torn append. */ }
    }
    return [...unique.values()];
  } catch { return []; }
}

export function recordUsage(projectRoot: string, input: Omit<UsageRecord, "at">): boolean {
  if (!input.messageEntryId || !Number.isFinite(input.costUsd) || input.costUsd < 0) return false;
  if (readUsage(projectRoot).some((item) => item.messageEntryId === input.messageEntryId)) return true;
  try {
    const file = usagePath(projectRoot);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.appendFileSync(file, JSON.stringify({ ...input, at: nowIso() }) + "\n", "utf8");
    return true;
  } catch { return false; }
}

export function usageTotalUsd(projectRoot: string): number {
  return readUsage(projectRoot).reduce((sum, item) => sum + item.costUsd, 0);
}

export function usageTokensForRound(projectRoot: string, round: number): number {
  return readUsage(projectRoot).filter((item) => item.round === round)
    .reduce((sum, item) => sum + item.tokens, 0);
}
