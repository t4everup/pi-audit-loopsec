/** Declarative MCP analyzer bindings. MCP tools remain owned and permissioned by the host. */
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

export const MCP_PROFILE_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), "mcp-profiles");

export interface McpProfile {
  schemaVersion: 1;
  id: string;
  label: string;
  description: string;
  toolNames: string[];
  artifactKinds: string[];
  capabilities: string[];
  openTool: string;
  queryTools: string[];
  closeTool?: string;
  pathArg: string;
  instanceArg: string;
  setCurrentArg?: string;
  skills: string[];
  /** Optional installed package files used to identify the actual MCP implementation. */
  implementationPackage?: string;
  implementationFiles?: string[];
}

export interface McpCatalog { profiles: McpProfile[]; errors: string[] }

const ID = /^[a-z][a-z0-9]*(?:[-.][a-z0-9]+)*$/;
const NAME = /^[a-zA-Z][a-zA-Z0-9_]*$/;
const TAG = /^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$/;
const KINDS = new Set(["jar", "war", "apk", "class", "dotnet", "pe", "elf", "pyc", "ida"]);
const KEYS = new Set(["schemaVersion", "id", "label", "description", "toolNames", "artifactKinds",
  "capabilities", "openTool", "queryTools", "closeTool", "pathArg", "instanceArg", "setCurrentArg", "skills",
  "implementationPackage", "implementationFiles"]);

function list(value: unknown, name: string, pattern: RegExp): string[] {
  if (!Array.isArray(value) || value.length > 32 || !value.every((item) => typeof item === "string" &&
      item.length <= 120 && pattern.test(item)) || new Set(value).size !== value.length) {
    throw new Error(`${name} must be an array of distinct valid strings`);
  }
  return value as string[];
}

export function parseMcpProfile(value: unknown, filename: string): McpProfile {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("profile must be an object");
  const raw = value as Record<string, unknown>;
  const unknown = Object.keys(raw).filter((key) => !KEYS.has(key));
  if (unknown.length) throw new Error(`unknown field(s): ${unknown.join(", ")}`);
  if (raw.schemaVersion !== 1) throw new Error("schemaVersion must be 1");
  if (typeof raw.id !== "string" || !ID.test(raw.id) || raw.id !== path.basename(filename, ".json")) {
    throw new Error("id must match the JSON filename");
  }
  if (typeof raw.label !== "string" || !raw.label.trim() || raw.label.length > 100 ||
      typeof raw.description !== "string" || !raw.description.trim() || raw.description.length > 500) {
    throw new Error("label and description are required");
  }
  const toolNames = list(raw.toolNames, "toolNames", NAME);
  const artifactKinds = list(raw.artifactKinds, "artifactKinds", TAG);
  if (!artifactKinds.length || artifactKinds.some((item) => !KINDS.has(item))) throw new Error("artifactKinds must name known compiled target kinds");
  const capabilities = list(raw.capabilities, "capabilities", TAG);
  if (!capabilities.length) throw new Error("capabilities must not be empty");
  const queryTools = list(raw.queryTools, "queryTools", NAME);
  const skills = list(raw.skills ?? [], "skills", ID);
  if (raw.implementationPackage !== undefined &&
      (typeof raw.implementationPackage !== "string" || !ID.test(raw.implementationPackage))) {
    throw new Error("implementationPackage must be a safe package name");
  }
  const implementationFiles = raw.implementationFiles === undefined ? undefined
    : list(raw.implementationFiles, "implementationFiles", /^[A-Za-z0-9_.+-]+(?:\/[A-Za-z0-9_.+-]+)*$/);
  if (implementationFiles && !raw.implementationPackage) throw new Error("implementationFiles need implementationPackage");
  for (const field of ["openTool", "pathArg", "instanceArg"] as const) {
    if (typeof raw[field] !== "string" || !NAME.test(raw[field])) throw new Error(`${field} must be a tool or argument name`);
  }
  for (const field of ["closeTool", "setCurrentArg"] as const) {
    if (raw[field] !== undefined && (typeof raw[field] !== "string" || !NAME.test(raw[field]))) {
      throw new Error(`${field} must be a tool or argument name`);
    }
  }
  if (!toolNames.includes(raw.openTool as string) || !queryTools.length ||
      queryTools.some((tool) => !toolNames.includes(tool)) ||
      raw.closeTool && !toolNames.includes(raw.closeTool as string)) {
    throw new Error("openTool, queryTools and closeTool must appear in toolNames");
  }
  return { schemaVersion: 1, id: raw.id, label: raw.label, description: raw.description,
    toolNames, artifactKinds, capabilities, openTool: raw.openTool as string,
    queryTools, pathArg: raw.pathArg as string, instanceArg: raw.instanceArg as string,
    ...(raw.closeTool ? { closeTool: raw.closeTool as string } : {}),
    ...(raw.setCurrentArg ? { setCurrentArg: raw.setCurrentArg as string } : {}), skills,
    ...(raw.implementationPackage ? { implementationPackage: raw.implementationPackage as string } : {}),
    ...(implementationFiles ? { implementationFiles } : {}) };
}

/** Re-read when queried; adding another MCP profile does not require TypeScript changes. */
export function loadMcpCatalog(directory = MCP_PROFILE_DIR): McpCatalog {
  const profiles: McpProfile[] = [];
  const errors: string[] = [];
  let entries: fs.Dirent[];
  try { entries = fs.readdirSync(directory, { withFileTypes: true }); }
  catch (error) { return { profiles, errors: [`cannot read MCP profiles in ${directory}: ${String(error)}`] }; }
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    if (!entry.name.endsWith(".json")) continue;
    try {
      if (!entry.isFile()) throw new Error("profile is not a regular file");
      const file = path.join(directory, entry.name);
      if (fs.statSync(file).size > 64_000) throw new Error("profile exceeds 64 KB");
      const profile = parseMcpProfile(JSON.parse(fs.readFileSync(file, "utf8")), entry.name);
      if (profiles.some((item) => item.id === profile.id || item.toolNames.some((name) => profile.toolNames.includes(name)))) {
        throw new Error("duplicate profile id or tool name");
      }
      profiles.push(profile);
    } catch (error) { errors.push(`${entry.name}: ${error instanceof Error ? error.message : String(error)}`); }
  }
  return { profiles, errors };
}

export function profileForMcpTool(catalog: McpCatalog, toolName: string): McpProfile | undefined {
  return catalog.profiles.find((profile) => profile.toolNames.includes(toolName));
}
