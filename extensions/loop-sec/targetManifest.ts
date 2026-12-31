/** Bounded project inventory for source and compiled targets. */
import * as fs from "node:fs";
import * as path from "node:path";

import { languageForFile } from "./languageRegistry.js";
import { secStateDir, resolveRunDir, nowIso } from "./store.js";
import { piSkillsDir } from "./skillRouter.js";
import { loadToolCatalog, toolsForArtifact, type DiscoveredTool, type ToolCatalog } from "./toolCatalog.js";
import { sha256File } from "./fileHash.js";
import { recordOriginalArtifactStates } from "./fileState.js";

export type ArtifactKind = "jar" | "war" | "apk" | "class" | "dotnet" | "pe" | "elf" | "pyc" | "ida";
export type ArtifactRole = "service" | "application" | "plugin" | "library" | "runtime" | "unknown";
export interface TargetArtifact {
  file: string;
  kind: ArtifactKind;
  role: ArtifactRole;
  /** Lower is more relevant to this run's declared objective. */
  priority: number;
  priorityReason: string;
  bytes: number;
  mtimeMs: number;
  sha256?: string;
  /** Data-driven alternatives, including supporting tools and unavailable profiles. */
  toolCandidates?: string[];
  /** MCP analyzers exposed by the current OMP session, filled by sec_target. */
  mcpCandidates?: string[];
  /** Legacy summary fields, now derived from the first usable primary profile. */
  suggestedTool: string;
  toolAvailable: boolean;
  skill?: string;
}
export interface TargetManifest {
  at: string;
  projectRoot: string;
  objective?: string;
  scannedFiles: number;
  sourceLanguages: Record<string, number>;
  /** Top-level application areas containing recognized source or artifacts. */
  modules: Record<string, number>;
  directoryStamps: { directory: string; mtimeMs: number }[];
  artifacts: TargetArtifact[];
  dependencyManifests: { file: string; sha256?: string }[];
  /** Snapshot of the installed tools and their plugin-shipped JSON profiles. */
  toolCatalog?: DiscoveredTool[];
  mcpAnalyzers?: { id: string; label: string; capabilities: string[]; artifactKinds: string[];
    available: boolean; toolNames: string[] }[];
  toolProfileErrors?: string[];
  optionalScanners: Record<string, boolean>;
  artifactCount: number;
  truncated: boolean;
  reason?: string;
  excludedDirectories: string[];
  suggestedSkills: string[];
}

const SKIP = new Set([".git", ".pi-loopsec", ".pi-hypothesis", "node_modules", "vendor", ".venv", "venv", ".gradle"]);
/** Generated decompiler trees are source leads, not a second delivery of every embedded .class. */
const DERIVED_OUTPUT_DIRS = new Set(["jadx-re", "jadx-out", "cfr-re", "cfr-out", "decompile-output"]);
const DEPENDENCY_FILES = /^(?:composer\.lock|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|pom\.xml|build\.gradle(?:\.kts)?|requirements(?:-[^/]*)?\.txt|poetry\.lock|Cargo\.lock|go\.mod|Gemfile\.lock|packages\.config)$/i;

/** Managed PE is identified from the CLI data directory, not a stray BSJB byte sequence. */
function managedPe(head: Buffer): boolean {
  if (head.length < 0x40 || head.toString("ascii", 0, 2) !== "MZ") return false;
  const pe = head.readUInt32LE(0x3c);
  if (pe + 26 > head.length || head.toString("ascii", pe, pe + 4) !== "PE\0\0") return false;
  const optional = pe + 24;
  const optionalSize = head.readUInt16LE(pe + 20);
  const magic = head.readUInt16LE(optional);
  const directories = magic === 0x10b ? optional + 96 : magic === 0x20b ? optional + 112 : 0;
  const countOffset = magic === 0x10b ? optional + 92 : magic === 0x20b ? optional + 108 : 0;
  if (!directories || optionalSize < directories - optional + 15 * 8 ||
      head.readUInt32LE(countOffset) < 15 || directories + 15 * 8 > head.length) return false;
  return head.readUInt32LE(directories + 14 * 8) !== 0 &&
    head.readUInt32LE(directories + 14 * 8 + 4) >= 0x48;
}

function classify(file: string, head: Buffer): ArtifactKind | undefined {
  const ext = path.extname(file).toLowerCase();
  if (ext === ".jar") return "jar";
  if (ext === ".war") return "war";
  if (ext === ".apk") return "apk";
  if (ext === ".class") return "class";
  if (ext === ".pyc" || ext === ".pyo") return "pyc";
  if (ext === ".i64") return "ida";
  if (head.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46]))) return "elf";
  if (head.subarray(0, 2).toString() === "MZ" || ext === ".dll" || ext === ".exe") {
    return managedPe(head) ? "dotnet" : "pe";
  }
  return undefined;
}

function artifactPriority(file: string, kind: ArtifactKind, objective: string): Pick<TargetArtifact, "role" | "priority" | "priorityReason"> {
  const lower = file.toLowerCase();
  const base = path.basename(lower).replace(/\.so(?:\..*)?$/i, "")
    .replace(/\.(?:exe|dll|jar|war|apk|class|pyc|pyo)$/i, "");
  const named = base.length >= 4 && objective.toLowerCase().includes(base);
  const role: ArtifactRole = /(?:^|\/)ld-linux[^/]*$/.test(lower) ? "runtime"
    : /(?:^|\/)(?:lib|lib64|usr\/lib|usr\/lib64)\//.test(lower) || /^lib[^/]*\.so(?:\.|$)/.test(path.basename(lower)) ? "library"
      : /(?:^|\/)(?:sbin|usr\/sbin)\//.test(lower) ? "service"
        : /(?:^|\/)plugins?\//.test(lower) ? "plugin"
          : ["jar", "war", "apk", "dotnet", "pyc", "class"].includes(kind) || /(?:^|\/)bin\//.test(lower)
            ? "application" : "unknown";
  const priority = named ? 0 : role === "service" ? 1 : role === "application" || role === "plugin" ? 2
    : role === "unknown" ? 3 : role === "library" ? 4 : 5;
  return { role, priority, priorityReason: named ? "named in objective" : `${role} path and artifact kind` };
}

/** Original-artifact discovery has its own budget; decompiled source files do not consume it. */
export function discoverTarget(projectRoot: string, maxMagicFiles = 100_000, objective = "", catalog: ToolCatalog = loadToolCatalog()): TargetManifest {
  const root = path.resolve(projectRoot);
  const stack = [root];
  const candidates: Array<Pick<TargetArtifact, "file" | "kind" | "bytes" | "mtimeMs" | "role" | "priority" | "priorityReason">> = [];
  const dependencyManifests: TargetManifest["dependencyManifests"] = [];
  const sourceLanguages: Record<string, number> = {};
  const modules: Record<string, number> = {};
  const directoryStamps: TargetManifest["directoryStamps"] = [];
  const excludedDirectories: string[] = [];
  let scannedFiles = 0;
  let magicFiles = 0;
  const reasons = new Set<string>();
  // Generated source file counts never consume this artifact budget. Even after the
  // ambiguous-file inspection budget is exhausted, known archive extensions are still found.
  const MAX_DIRECTORIES = 100_000;
  const KNOWN_ARTIFACT = /\.(?:jar|war|apk|class|pyc|pyo|i64|dll|exe)$/i;
  const EXTENSION_IDENTIFIED = /\.(?:jar|war|apk|class|pyc|pyo|i64)$/i;
  while (stack.length > 0) {
    if (directoryStamps.length >= MAX_DIRECTORIES) {
      reasons.add(`${MAX_DIRECTORIES}-directory original-artifact inventory budget reached`);
      break;
    }
    const dir = stack.pop()!;
    try { directoryStamps.push({ directory: path.relative(root, dir) || ".", mtimeMs: fs.statSync(dir).mtimeMs }); }
    catch { reasons.add(`unreadable directory: ${path.relative(root, dir) || "."}`); continue; }
    let entries: fs.Dirent[];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); }
    catch { reasons.add(`unreadable directory: ${path.relative(root, dir) || "."}`); continue; }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const absolute = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP.has(entry.name) || DERIVED_OUTPUT_DIRS.has(entry.name)) {
          excludedDirectories.push(path.relative(root, absolute));
        }
        else stack.push(absolute);
        continue;
      }
      if (!entry.isFile()) continue;
      scannedFiles++;
      const relative = path.relative(root, absolute).split(path.sep).join("/");
      const language = languageForFile(relative);
      if (language) sourceLanguages[language.id] = (sourceLanguages[language.id] ?? 0) + 1;
      if (DEPENDENCY_FILES.test(entry.name)) {
        const dependencyHash = sha256File(absolute);
        dependencyManifests.push({ file: relative, ...(dependencyHash ? { sha256: dependencyHash } : {}) });
      }
      // Known source text is accounted for by the separate source scanner. It does not consume
      // the original-artifact inspection budget or force the scanner to stop before later JARs.
      if (language && !KNOWN_ARTIFACT.test(relative)) {
        const module = relative.includes("/") ? relative.split("/")[0]! : ".";
        modules[module] = (modules[module] ?? 0) + 1;
        continue;
      }
      const known = KNOWN_ARTIFACT.test(relative);
      if (!known && ++magicFiles > maxMagicFiles) {
        reasons.add(`${maxMagicFiles}-file extensionless/unknown-artifact inspection budget reached`);
        continue;
      }
      let bytes: number;
      let mtimeMs: number;
      let head = Buffer.alloc(0);
      try {
        const stat = fs.statSync(absolute);
        bytes = stat.size;
        mtimeMs = stat.mtimeMs;
        if (!EXTENSION_IDENTIFIED.test(relative)) {
          const fd = fs.openSync(absolute, "r");
          try {
            head = Buffer.alloc(Math.min(bytes, /\.(?:dll|exe)$/i.test(relative) ? 2_000_000 : 8192));
            fs.readSync(fd, head, 0, head.length, 0);
          } finally { fs.closeSync(fd); }
        }
      } catch { reasons.add(`unreadable artifact candidate: ${relative}`); continue; }
      const kind = classify(relative, head);
      if (!kind) continue;
      const module = relative.includes("/") ? relative.split("/")[0]! : ".";
      modules[module] = (modules[module] ?? 0) + 1;
      candidates.push({ file: relative, kind, bytes, mtimeMs, ...artifactPriority(relative, kind, objective) });
    }
  }
  const artifactCount = candidates.length;
  if (artifactCount > 200) reasons.add("more than 200 compiled artifacts; the highest-priority 200 are listed");
  const aggregate = (kind: ArtifactKind): number => kind === "class" || kind === "pyc" ? 1 : 0;
  candidates.sort((a, b) => a.priority - b.priority || aggregate(a.kind) - aggregate(b.kind) || a.file.localeCompare(b.file));
  const artifacts: TargetArtifact[] = candidates.slice(0, 200).map((candidate) => {
      const { file: relative, kind, bytes, mtimeMs } = candidate;
      const candidates = toolsForArtifact(catalog, kind).sort((a, b) =>
        Number(b.available) - Number(a.available) ||
        Number(b.analysisRole === "primary") - Number(a.analysisRole === "primary") ||
        a.priority - b.priority || a.id.localeCompare(b.id));
      const primary = candidates.find((tool) => tool.analysisRole === "primary" && tool.available) ??
        candidates.find((tool) => tool.analysisRole === "primary");
      const skillName = primary?.skills.find((name) => fs.existsSync(path.join(piSkillsDir(), name, "SKILL.md")));
      const fingerprint = sha256File(path.join(root, relative));
      return { ...candidate,
        ...(fingerprint ? { sha256: fingerprint } : {}),
        toolCandidates: candidates.map((tool) => tool.id),
        suggestedTool: primary?.executables[0] ?? "none", toolAvailable: primary?.available ?? false,
        ...(skillName ? { skill: path.join(piSkillsDir(), skillName, "SKILL.md") } : {}) };
  });
  const suggestedSkills = new Set(artifacts.flatMap((item) => (item.toolCandidates ?? []).flatMap((id) =>
    catalog.tools.find((tool) => tool.id === id)?.skills.filter((name) =>
      fs.existsSync(path.join(piSkillsDir(), name, "SKILL.md"))).map((name) =>
      path.join(piSkillsDir(), name, "SKILL.md")) ?? [])));
  for (const language of Object.keys(sourceLanguages)) {
    const name = language === "php" ? "php-audit-pipeline" : language === "java" || language === "kotlin" ? "java-audit-pipeline" : undefined;
    if (name && fs.existsSync(path.join(piSkillsDir(), name, "SKILL.md"))) suggestedSkills.add(path.join(piSkillsDir(), name, "SKILL.md"));
  }
  if (artifacts.some((item) => ["jar", "war", "apk", "class"].includes(item.kind)) &&
      fs.existsSync(path.join(piSkillsDir(), "java-audit-pipeline", "SKILL.md"))) {
    suggestedSkills.add(path.join(piSkillsDir(), "java-audit-pipeline", "SKILL.md"));
  }
  return { at: nowIso(), projectRoot: root, ...(objective ? { objective } : {}), scannedFiles, sourceLanguages, modules, directoryStamps, artifacts, dependencyManifests,
    toolCatalog: catalog.tools, ...(catalog.errors.length ? { toolProfileErrors: catalog.errors } : {}),
    optionalScanners: Object.fromEntries(catalog.tools.filter((tool) => tool.mode === "source")
      .map((tool) => [tool.id, tool.available])), artifactCount,
    truncated: reasons.size > 0, ...(reasons.size ? { reason: [...reasons].slice(0, 5).join("; ") } : {}),
    excludedDirectories, suggestedSkills: [...suggestedSkills] };
}

export function saveTargetManifest(projectRoot: string, manifest: TargetManifest, runDir?: string): string {
  const dir = runDir === undefined ? secStateDir(projectRoot) : resolveRunDir(projectRoot, runDir);
  if (!dir) throw new Error("invalid target manifest run directory");
  const file = path.join(dir, "target-manifest.json");
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const saved = { ...manifest, directoryStamps: manifest.directoryStamps.map((stamp) => stamp.directory === "."
    ? { ...stamp, mtimeMs: fs.statSync(projectRoot).mtimeMs } : stamp) };
  fs.writeFileSync(file, JSON.stringify(saved, null, 2) + "\n", "utf8");
  recordOriginalArtifactStates(projectRoot, saved.artifacts);
  return file;
}

export function readTargetManifest(projectRoot: string, runDir?: string): TargetManifest | undefined {
  try {
    const dir = runDir === undefined ? secStateDir(projectRoot) : resolveRunDir(projectRoot, runDir);
    if (!dir) return undefined;
    const file = path.join(dir, "target-manifest.json");
    const value: unknown = JSON.parse(fs.readFileSync(file, "utf8"));
    if (!value || typeof value !== "object" || !Array.isArray((value as TargetManifest).artifacts) ||
        (value as TargetManifest).projectRoot !== path.resolve(projectRoot)) return undefined;
    return value as TargetManifest;
  } catch { return undefined; }
}

export function targetManifestFresh(projectRoot: string, manifest: TargetManifest): { fresh: boolean; reason?: string } {
  if (!manifest.directoryStamps?.length) return { fresh: false, reason: "directory stamps absent" };
  const root = path.resolve(projectRoot);
  const inside = (file: string): string | undefined => {
    const absolute = path.resolve(root, file);
    try {
      const real = fs.realpathSync(absolute);
      const relative = path.relative(fs.realpathSync(root), real);
      return relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative) ? undefined : real;
    } catch { return undefined; }
  };
  for (const stamp of manifest.directoryStamps ?? []) {
    const absolute = inside(stamp.directory);
    if (!absolute) return { fresh: false, reason: `invalid directory path: ${stamp.directory}` };
    try {
      if (fs.statSync(absolute).mtimeMs !== stamp.mtimeMs) {
        return { fresh: false, reason: `directory changed: ${stamp.directory}` };
      }
    } catch { return { fresh: false, reason: `directory unavailable: ${stamp.directory}` }; }
  }
  for (const artifact of manifest.artifacts) {
    const absolute = inside(artifact.file);
    if (!absolute) return { fresh: false, reason: `invalid artifact path: ${artifact.file}` };
    try {
      const stat = fs.statSync(absolute);
      if (stat.size !== artifact.bytes || stat.mtimeMs !== artifact.mtimeMs) {
        return { fresh: false, reason: `artifact changed: ${artifact.file}` };
      }
    } catch { return { fresh: false, reason: `artifact unavailable: ${artifact.file}` }; }
  }
  for (const dependency of manifest.dependencyManifests ?? []) {
    const absolute = inside(dependency.file);
    try {
      if (!absolute || !dependency.sha256 || sha256File(absolute) !== dependency.sha256) {
        return { fresh: false, reason: `dependency manifest changed or unavailable: ${dependency.file}` };
      }
    } catch { return { fresh: false, reason: `dependency manifest unavailable: ${dependency.file}` }; }
  }
  return { fresh: true };
}

/** Verify an execution's original artifact against the current bytes, not just a stored manifest line. */
export function artifactHashMatches(projectRoot: string, file: string, sha: string): boolean {
  if (!/^[a-f0-9]{64}$/.test(sha)) return false;
  try {
    const root = fs.realpathSync(projectRoot);
    const absolute = fs.realpathSync(path.resolve(root, file));
    const relative = path.relative(root, absolute);
    if (relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) return false;
    return sha256File(absolute) === sha;
  } catch { return false; }
}
