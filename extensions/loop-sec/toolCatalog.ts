/** Data-driven descriptions of external audit tools. Profiles suggest tools; they never gate native tools. */
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

export const TOOL_PROFILE_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), "tool-profiles");

export type ToolMode = "metadata" | "static" | "dynamic" | "source";
export type AnalysisRole = "primary" | "supporting";
export type UnitIndexFormat = "pycdas-v1" | "ilspy-il-v1" | "r2-afl-v1";
export interface UnitIndexProfile {
  format: UnitIndexFormat;
  purpose: "inspect" | "decompile";
  /** Exactly one argv element must be {input}; the plugin substitutes the current original path. */
  args: string[];
}

export interface ToolProfile {
  schemaVersion: 1;
  id: string;
  label: string;
  description: string;
  executables: string[];
  /** Empty means this tool is not suggested for compiled artifacts. */
  artifactKinds: string[];
  /** Empty means this tool is not suggested for source analysis. */
  sourceLanguages: string[];
  capabilities: string[];
  mode: ToolMode;
  /** A primary tool can make an artifact eligible for independent tool inspection. */
  analysisRole: AnalysisRole;
  priority: number;
  outputFormats: string[];
  skills: string[];
  usage?: string;
  versionArgs?: string[];
  /** Extra --option=/path forms; a plain exact path argument is always supported. */
  inputOptions?: string[];
  unitIndex?: UnitIndexProfile;
}

export interface DiscoveredTool extends ToolProfile {
  available: boolean;
  command: string;
  resolvedPath?: string;
  profileFile: string;
}

export interface ToolCatalog {
  tools: DiscoveredTool[];
  errors: string[];
}

const PROFILE_KEYS = new Set([
  "schemaVersion", "id", "label", "description", "executables", "artifactKinds",
  "sourceLanguages", "capabilities", "mode", "analysisRole", "priority",
  "outputFormats", "skills", "usage", "versionArgs", "inputOptions", "unitIndex",
]);
const MODES = new Set<ToolMode>(["metadata", "static", "dynamic", "source"]);
const ROLES = new Set<AnalysisRole>(["primary", "supporting"]);
const ARTIFACT_KINDS = new Set(["jar", "war", "apk", "class", "dotnet", "pe", "elf", "pyc", "ida"]);
const ID = /^[a-z][a-z0-9]*(?:[-.][a-z0-9]+)*$/;
const TAG = /^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$/;

function object(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}

function stringList(value: unknown, field: string, pattern: RegExp, max = 64): string[] {
  if (!Array.isArray(value) || value.length > max ||
      !value.every((item) => typeof item === "string" && item.length > 0 && item.length <= 160 && pattern.test(item))) {
    throw new Error(`${field} must be an array of valid strings (at most ${max})`);
  }
  if (new Set(value).size !== value.length) throw new Error(`${field} contains duplicates`);
  return value as string[];
}

export function parseToolProfile(value: unknown, filename = "profile.json"): ToolProfile {
  const raw = object(value);
  if (!raw) throw new Error("profile must be a JSON object");
  const unknown = Object.keys(raw).filter((key) => !PROFILE_KEYS.has(key));
  if (unknown.length) throw new Error(`unknown field(s): ${unknown.join(", ")}`);
  if (raw.schemaVersion !== 1) throw new Error("schemaVersion must be 1");
  if (typeof raw.id !== "string" || !ID.test(raw.id) || raw.id !== path.basename(filename, ".json")) {
    throw new Error("id must match the JSON filename and use lowercase letters, digits, hyphens or dots");
  }
  if (typeof raw.label !== "string" || !raw.label.trim() || raw.label.length > 100) throw new Error("label is required (up to 100 characters)");
  if (typeof raw.description !== "string" || !raw.description.trim() || raw.description.length > 500) {
    throw new Error("description is required (up to 500 characters)");
  }
  const executablePattern = /^(?:[A-Za-z0-9_.+-]+|\/[A-Za-z0-9_./+-]+)$/;
  const executables = stringList(raw.executables, "executables", executablePattern, 8);
  if (executables.length === 0) throw new Error("executables must name at least one program");
  const artifactKinds = stringList(raw.artifactKinds ?? [], "artifactKinds", TAG);
  if (artifactKinds.some((kind) => !ARTIFACT_KINDS.has(kind))) throw new Error("artifactKinds contains an unknown target kind");
  const sourceLanguages = stringList(raw.sourceLanguages ?? [], "sourceLanguages", TAG);
  if (artifactKinds.length === 0 && sourceLanguages.length === 0) throw new Error("declare artifactKinds or sourceLanguages");
  const capabilities = stringList(raw.capabilities, "capabilities", TAG);
  if (capabilities.length === 0) throw new Error("capabilities must not be empty");
  if (!MODES.has(raw.mode as ToolMode)) throw new Error("mode must be metadata, static, dynamic or source");
  if (!ROLES.has(raw.analysisRole as AnalysisRole)) throw new Error("analysisRole must be primary or supporting");
  if (artifactKinds.length > 0 && raw.analysisRole === "primary" && raw.mode !== "static") {
    throw new Error("a primary compiled-artifact tool must have mode=static");
  }
  if (!Number.isSafeInteger(raw.priority) || (raw.priority as number) < 0 || (raw.priority as number) > 1000) {
    throw new Error("priority must be an integer from 0 to 1000");
  }
  const outputFormats = stringList(raw.outputFormats ?? [], "outputFormats", TAG);
  const skills = stringList(raw.skills ?? [], "skills", ID);
  if (raw.usage !== undefined && (typeof raw.usage !== "string" || raw.usage.length > 1000)) {
    throw new Error("usage must be text up to 1000 characters");
  }
  const versionArgs = raw.versionArgs === undefined ? undefined
    : stringList(raw.versionArgs, "versionArgs", /^[^\x00\r\n]{1,160}$/, 8);
  const inputOptions = raw.inputOptions === undefined ? undefined
    : stringList(raw.inputOptions, "inputOptions", /^--?[A-Za-z][A-Za-z0-9-]*$/, 16);
  let unitIndex: UnitIndexProfile | undefined;
  if (raw.unitIndex !== undefined) {
    const item = object(raw.unitIndex);
    if (!item || Object.keys(item).some((key) => !["format", "purpose", "args"].includes(key)) ||
        !["pycdas-v1", "ilspy-il-v1", "r2-afl-v1"].includes(item.format as string) ||
        (item.purpose !== "inspect" && item.purpose !== "decompile") ||
        !Array.isArray(item.args) || item.args.length < 2 || item.args.length > 24 ||
        !item.args.every((arg) => typeof arg === "string" && arg.length > 0 &&
          arg.length <= 1_000 && !/[\0\r\n]/.test(arg)) ||
        item.args.filter((arg) => arg === "{input}").length !== 1 ||
        item.args.some((arg) => arg !== "{input}" && arg.includes("{input}"))) {
      throw new Error("unitIndex needs a known format, inspect/decompile purpose and argv with one {input}");
    }
    const matchingKind = item.format === "pycdas-v1" ? artifactKinds.includes("pyc")
      : item.format === "ilspy-il-v1" ? artifactKinds.includes("dotnet")
        : artifactKinds.some((kind) => kind === "elf" || kind === "pe");
    if (!matchingKind || raw.mode !== "static" || raw.analysisRole !== "primary") {
      throw new Error("unitIndex format needs a matching primary static artifact profile");
    }
    unitIndex = { format: item.format as UnitIndexFormat,
      purpose: item.purpose as UnitIndexProfile["purpose"], args: item.args as string[] };
  }
  return {
    schemaVersion: 1, id: raw.id, label: raw.label, description: raw.description,
    executables, artifactKinds, sourceLanguages, capabilities, mode: raw.mode as ToolMode,
    analysisRole: raw.analysisRole as AnalysisRole, priority: raw.priority as number,
    outputFormats, skills,
    ...(raw.usage !== undefined ? { usage: raw.usage as string } : {}),
    ...(versionArgs ? { versionArgs } : {}),
    ...(inputOptions ? { inputOptions } : {}),
    ...(unitIndex ? { unitIndex } : {}),
  };
}

function executablePath(name: string, searchPath: string): string | undefined {
  const candidates = path.isAbsolute(name) ? [name]
    : searchPath.split(path.delimiter).filter(Boolean).map((directory) => path.join(directory, name));
  for (const candidate of candidates) {
    try {
      const stat = fs.statSync(candidate);
      if (!stat.isFile()) continue;
      fs.accessSync(candidate, fs.constants.X_OK);
      return fs.realpathSync(candidate);
    } catch { /* Try another PATH entry or alias. */ }
  }
  return undefined;
}

/** Re-read on every inventory refresh, so adding one JSON needs no plugin code change or restart. */
export function loadToolCatalog(directory = TOOL_PROFILE_DIR, searchPath = process.env.PATH ?? ""): ToolCatalog {
  const tools: DiscoveredTool[] = [];
  const errors: string[] = [];
  let entries: fs.Dirent[];
  try { entries = fs.readdirSync(directory, { withFileTypes: true }); }
  catch (error) { return { tools, errors: [`cannot read tool profiles in ${directory}: ${String(error)}`] }; }
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    if (!entry.name.endsWith(".json")) continue;
    if (!entry.isFile()) { errors.push(`${entry.name}: profile is not a regular file`); continue; }
    try {
      const profileFile = path.join(directory, entry.name);
      if (fs.statSync(profileFile).size > 64_000) throw new Error("profile exceeds 64 KB");
      const profile = parseToolProfile(JSON.parse(fs.readFileSync(profileFile, "utf8")), entry.name);
      if (tools.some((tool) => tool.id === profile.id)) throw new Error(`duplicate profile id ${profile.id}`);
      const found = profile.executables.map((name) => executablePath(name, searchPath)).find(Boolean);
      tools.push({ ...profile, available: Boolean(found), command: found ?? profile.executables[0]!,
        ...(found ? { resolvedPath: found } : {}), profileFile });
    } catch (error) {
      errors.push(`${entry.name}: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  tools.sort((a, b) => a.priority - b.priority || a.id.localeCompare(b.id));
  return { tools, errors };
}

export function toolsForArtifact(catalog: ToolCatalog, kind: string): DiscoveredTool[] {
  return catalog.tools.filter((tool) => tool.artifactKinds.includes(kind));
}
