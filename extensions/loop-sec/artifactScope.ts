/** Explicit group dispositions for compiled artifacts; the full inventory remains visible. */
import * as fs from "node:fs";
import * as path from "node:path";

import { nowIso, resolveRunDir, secStateDir } from "./store.js";
import { artifactHashMatches, type ArtifactRole, type TargetManifest } from "./targetManifest.js";

export interface ArtifactDisposition {
  at: string;
  role: ArtifactRole;
  status: "deferred" | "excluded";
  reason: string;
  evidenceIds: string[];
  artifacts: { file: string; sha256: string }[];
}

export function artifactDispositionPath(projectRoot: string, runDir?: string): string {
  const dir = runDir === undefined ? secStateDir(projectRoot) : resolveRunDir(projectRoot, runDir);
  if (!dir) throw new Error("invalid artifact disposition run directory");
  return path.join(dir, "artifact-dispositions.jsonl");
}

export function readArtifactDispositions(projectRoot: string, runDir?: string): ArtifactDisposition[] {
  try {
    const latest = new Map<string, ArtifactDisposition>();
    for (const line of fs.readFileSync(artifactDispositionPath(projectRoot, runDir), "utf8").split("\n")) {
      if (!line.trim()) continue;
      try {
        const item = JSON.parse(line) as ArtifactDisposition;
        if (["service", "application", "plugin", "library", "runtime", "unknown"].includes(item.role) &&
            (item.status === "deferred" || item.status === "excluded") && Array.isArray(item.artifacts)) {
          latest.set(item.role, item);
        }
      } catch { /* Ignore an incomplete append. */ }
    }
    return [...latest.values()];
  } catch { return []; }
}

export function dispositionCurrent(projectRoot: string, manifest: TargetManifest, item: ArtifactDisposition): boolean {
  const group = manifest.artifacts.filter((artifact) => artifact.role === item.role);
  if (group.length === 0 || group.length !== item.artifacts.length) return false;
  return group.every((artifact) => artifact.sha256 && item.artifacts.some((stamp) =>
    stamp.file === artifact.file && stamp.sha256 === artifact.sha256 && artifactHashMatches(projectRoot, stamp.file, stamp.sha256)));
}

export function recordArtifactDisposition(projectRoot: string, manifest: TargetManifest, input: {
  role: ArtifactRole; status: "deferred" | "excluded"; reason: string; evidenceIds?: string[];
}): { ok: true; value: ArtifactDisposition } | { ok: false; error: string } {
  const group = manifest.artifacts.filter((artifact) => artifact.role === input.role);
  if (group.length === 0) return { ok: false, error: `no ${input.role} artifacts in this manifest` };
  if (input.reason?.trim().length < 20) return { ok: false, error: "state why this entire artifact group is deferred or excluded (at least 20 characters)" };
  if (input.status === "deferred" && (input.role !== "library" && input.role !== "runtime" ||
      group.some((artifact) => artifact.priority < 4))) {
    return { ok: false, error: "only non-target library/runtime groups can be deferred; applications, plugins and named artifacts remain individually reviewable" };
  }
  if (input.status === "excluded" && input.role !== "library" && input.role !== "runtime") {
    return { ok: false, error: "only library and runtime groups can be excluded together; review services and applications individually" };
  }
  if (input.status === "excluded" && group.some((artifact) => artifact.priority === 0)) {
    return { ok: false, error: "an artifact named in the objective cannot be excluded with its whole dependency group" };
  }
  if (input.status === "excluded" && !(input.evidenceIds?.length)) return { ok: false, error: "excluding a group requires a recorded evidence ID" };
  if (group.some((artifact) => !artifact.sha256 || !artifactHashMatches(projectRoot, artifact.file, artifact.sha256))) {
    return { ok: false, error: "every artifact in the group needs a current original-file SHA-256; refresh sec_target" };
  }
  const item: ArtifactDisposition = { at: nowIso(), role: input.role, status: input.status,
    reason: input.reason.trim(), evidenceIds: [...new Set(input.evidenceIds ?? [])],
    artifacts: group.map((artifact) => ({ file: artifact.file, sha256: artifact.sha256! })) };
  try {
    const file = artifactDispositionPath(projectRoot);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.appendFileSync(file, JSON.stringify(item) + "\n", "utf8");
    return { ok: true, value: item };
  } catch (error) { return { ok: false, error: `could not record artifact disposition: ${String(error)}` }; }
}
