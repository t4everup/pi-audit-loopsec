/**
 * PROJECT-LEVEL ASSET INDEX — what an earlier run already enumerated, and whether it can still be trusted.
 *
 * Every run is isolated: `secStateDir()` resolves to ONE `runs/<slug>/` and `loadSec` reads only that
 * directory. That isolation is what lets several runs rotate without knowing about each other, and it is
 * right for FINDINGS — a claim belongs to the run that made it. It is wrong for the MAP.
 *
 * Measured: a run that spent 31 rounds enumerating 22 entrypoints of one project left nothing behind for the
 * next objective on the same code. The second run began at round 1 with an empty surface list, re-read the
 * same files, re-enumerated the same routes — and, worse, could record a clearance contradicting one the
 * first run had already established, with nothing comparing them.
 *
 * So the enumeration is promoted to the project. What is NOT promoted is anything that is a claim: a
 * clearance or a finding stays in the run that made it. An entry here says only "this place is worth
 * checking, and these classes were the angles" — a hint, never a conclusion.
 *
 * ---- THE STALENESS RULE, and why it had to come first ----
 *
 * An entry carries a `stamp`: what the code looked like when it was enumerated (the git commit, or a marker
 * meaning "no VCS"). A line number from a different stamp may point at a different line now, and a clearance
 * that cites a wrong line is WORSE than no clearance — it reads checkable and is not. So a run compares the
 * entry's stamp with the current one: equal means the entry is still applicable; different means it is a
 * HINT to verify, and the report says which is which.
 *
 * This module has no imports beyond node builtins on purpose: it is unit-tested without the host SDK.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { spawnSync } from "node:child_process";

/** The classes an entry was enumerated for. Free-form, like everything else in this tool. */
export interface ProjectAsset {
  /** ISO timestamp of the enumeration. */
  at: string;
  /** The run that enumerated it, e.g. `sec001-挖掘认证前rce`. */
  run: string;
  /** What the code looked like then. See `projectStamp`. */
  stamp: string;
  kind: string;
  title: string;
  file?: string;
  line?: number;
  artifactLocation?: { file: string; sha256: string; address: string; symbol?: string };
  categories?: string[];
}

const DIR = "project";
const FILE = "assets.jsonl";
/** What `projectStamp` answers when it cannot identify the code state. Never treated as "fresh". */
export const NO_VCS = "nogit";

export function projectAssetsDir(projectRoot: string): string {
  return path.join(projectRoot, ".pi-loopsec", DIR);
}

export function projectAssetsPath(projectRoot: string): string {
  return path.join(projectAssetsDir(projectRoot), FILE);
}

/**
 * What the audited code looks like RIGHT NOW, cheaply.
 *
 * The git commit when there is one: it is the only stamp that is both exact and free. Without git there is
 * nothing cheap that is also precise, so the answer is `nogit` — and everything becomes a hint to verify.
 * That is the honest degradation: a stamp nobody can compute must not silently become "still valid".
 */
export function projectStamp(projectRoot: string): string {
  // `git rev-parse HEAD` in the project root. Any failure — no git, not a repo, a worktree without a
  // commit, a hung binary — is the same answer, and it is not an error: this is a heuristic for staleness,
  // not a dependency.
  //
  // A STATIC IMPORT, not `require`. This package is "type": "module", and under Node `require` is not
  // defined — so a lazy require inside a try/catch made this function answer `nogit` in EVERY production
  // run, git repo or not, while the unit test still passed because it accepted `nogit` as a valid answer.
  // A caught error that turns a feature off is worse than a crash: nothing anywhere says the stamp is dead.
  try {
    const r = spawnSync("git", ["rev-parse", "HEAD"], {
      cwd: projectRoot,
      encoding: "utf8",
      timeout: 4000,
      windowsHide: true,
    });
    if (r.status === 0 && typeof r.stdout === "string") {
      const head = r.stdout.trim();
      if (/^[0-9a-f]{7,64}$/i.test(head)) {
        // A DIRTY TREE IS A DIFFERENT CODE STATE. `git status --porcelain` costs one more process but it is
        // the difference between "the commit we indexed" and "the commit plus whatever the operator is
        // editing right now", and the second one is what a clearance would actually be checked against.
        const dirty = spawnSync("git", ["status", "--porcelain"], {
          cwd: projectRoot,
          encoding: "utf8",
          timeout: 4000,
          windowsHide: true,
        });
        const suffix = dirty.status === 0 && typeof dirty.stdout === "string" && dirty.stdout.trim() ? "+dirty" : "";
        return `${head.slice(0, 12)}${suffix}`;
      }
    }
  } catch {
    /* fall through to the marker */
  }
  return NO_VCS;
}

/** Is an entry from `stamp` still describing the code we are looking at? */
export function stampFresh(stamp: string, current: string): boolean {
  // "BOTH UNKNOWN" IS NOT "BOTH THE SAME". Without a VCS there is no way to tell whether the tree moved,
  // and answering "fresh" would be the one thing this rule exists to prevent: a line number inherited from a
  // state nobody can identify, cited as a guard.
  if (!stamp || !current || stamp === NO_VCS || current === NO_VCS) return false;
  return stamp === current;
}

/** Append the surfaces a run just enumerated. Append-only: this filesystem cannot rename, so it cannot compact. */
export function appendProjectAssets(
  projectRoot: string,
  run: string,
  stamp: string,
  items: readonly ProjectAsset[],
): boolean {
  if (items.length === 0) return true;
  try {
    fs.mkdirSync(projectAssetsDir(projectRoot), { recursive: true });
    const lines = items.map((it) => JSON.stringify({ ...it, run, stamp })).join("\n") + "\n";
    fs.appendFileSync(projectAssetsPath(projectRoot), lines, "utf8");
    return true;
  } catch {
    // The index is an optimisation. A read-only project must still be auditable, so this never fails a round.
    return false;
  }
}

/** Everything any run has enumerated here, newest first, deduped by its actual coordinate. */
export function loadProjectAssets(projectRoot: string): ProjectAsset[] {
  let raw = "";
  try {
    raw = fs.readFileSync(projectAssetsPath(projectRoot), "utf8");
  } catch {
    return [];
  }
  const seen = new Set<string>();
  const out: ProjectAsset[] = [];
  for (const line of raw.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      continue; // a torn line is skipped, never fatal
    }
    if (!parsed || typeof parsed !== "object") continue;
    const o = parsed as Record<string, unknown>;
    const title = typeof o.title === "string" ? o.title.trim() : "";
    if (!title) continue;
    const file = typeof o.file === "string" ? o.file : undefined;
    const lineNo = typeof o.line === "number" ? o.line : undefined;
    const rawArtifact = o.artifactLocation && typeof o.artifactLocation === "object" && !Array.isArray(o.artifactLocation)
      ? o.artifactLocation as Record<string, unknown> : undefined;
    const artifactLocation = rawArtifact && typeof rawArtifact.file === "string" &&
      typeof rawArtifact.sha256 === "string" && /^[a-f0-9]{64}$/.test(rawArtifact.sha256) &&
      typeof rawArtifact.address === "string" && /^0x[0-9a-f]+$/i.test(rawArtifact.address)
      ? { file: rawArtifact.file, sha256: rawArtifact.sha256, address: rawArtifact.address,
        ...(typeof rawArtifact.symbol === "string" ? { symbol: rawArtifact.symbol } : {}) } : undefined;
    const key = `${title.toLowerCase()}|${artifactLocation
      ? `${artifactLocation.file}|${artifactLocation.sha256}|${artifactLocation.address.toLowerCase()}`
      : `${file ?? ""}|${lineNo ?? 0}`}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const categories = Array.isArray(o.categories)
      ? (o.categories as unknown[]).filter((c): c is string => typeof c === "string" && !!c.trim())
      : [];
    out.push({
      at: typeof o.at === "string" ? o.at : "",
      run: typeof o.run === "string" ? o.run : "",
      stamp: typeof o.stamp === "string" ? o.stamp : "",
      kind: typeof o.kind === "string" ? o.kind : "other",
      title,
      ...(file ? { file } : {}),
      ...(lineNo && lineNo > 0 ? { line: lineNo } : {}),
      ...(artifactLocation ? { artifactLocation } : {}),
      ...(categories.length > 0 ? { categories } : {}),
    });
  }
  return out.reverse(); // newest first — appended order is chronological
}

/**
 * The entries worth showing a run that has just started: everything OTHER runs enumerated, split by whether
 * the code still matches. Both halves are returned, because "here is a hint you must verify" and "here is
 * the current map" are different offers and conflating them is how a stale line becomes a clearance.
 */
export function adoptableAssets(
  projectRoot: string,
  currentRun: string,
  currentStamp: string,
): { fresh: ProjectAsset[]; stale: ProjectAsset[] } {
  const fresh: ProjectAsset[] = [];
  const stale: ProjectAsset[] = [];
  for (const asset of loadProjectAssets(projectRoot)) {
    if (asset.run === currentRun) continue;
    (stampFresh(asset.stamp, currentStamp) ? fresh : stale).push(asset);
  }
  return { fresh, stale };
}
