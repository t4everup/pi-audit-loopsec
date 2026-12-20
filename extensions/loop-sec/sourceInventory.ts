/** Conservative, source-derived entry and sink candidates for a goal run. */
import * as fs from "node:fs";
import * as path from "node:path";
import { createHash } from "node:crypto";

import { walkProject, splitLines } from "./executor.js";
import { loadSettings } from "./settings.js";

export interface SourceCandidate {
  kind: "entry" | "sink";
  file: string;
  line: number;
  signal: string;
  fingerprint: string;
}

export interface SourceInventory {
  candidates: SourceCandidate[];
  scannedFiles: number;
  scannedLines: number;
  unsupportedFiles: number;
  unsupportedSamples: string[];
  excludedFiles: number;
  excludedSamples: string[];
  excludedDirectories: number;
  excludedDirectorySamples: string[];
  skippedOversized: string[];
  unreadableDirectories: string[];
  truncated: boolean;
  reason: string;
}

const SOURCE_EXTENSIONS = new Set([
  ".c", ".cc", ".cpp", ".cs", ".go", ".h", ".java", ".js", ".jsx", ".kt", ".php",
  ".py", ".rb", ".rs", ".scala", ".ts", ".tsx", ".vue", ".mjs", ".cjs", ".mts", ".cts",
]);
const ENTRY = /\b(?:app|router|server|fastify|Route)\s*(?:\.|::)\s*(?:get|post|put|patch|delete|all|use|route|resource)\s*\(|@\s*(?:GetMapping|PostMapping|PutMapping|PatchMapping|DeleteMapping|RequestMapping|app\.(?:get|post|put|patch|delete|route)|router\.(?:get|post|put|patch|delete))\s*\(|\b(?:HandleFunc|add_url_rule|evhttp_set_cb|mg_set_request_handler)\s*\(|#\[Route\s*\(/i;
const RCE = /\b(?:system|popen|exec|eval|spawn|execFile|ProcessBuilder|shell_exec|passthru|proc_open)\s*\(|\b(?:Runtime\.getRuntime\(\)\.exec|child_process\.(?:exec|spawn)|subprocess\.(?:run|Popen|call)|exec\.Command|vm\.runInNewContext)\s*\(/i;
const SSRF = /\b(?:fetch|urlopen|requests\.(?:get|post|request)|axios\.(?:get|post|request)|http\.(?:Get|Post|NewRequest)|client\.Do|curl_exec|openConnection)\s*\(/i;
const FILE_READ = /\b(?:readFileSync|readFile|FileInputStream|fopen|open|Files\.read\w*)\s*\(/i;
const FILE_WRITE = /\b(?:writeFileSync|writeFile|FileOutputStream|fopen|open|Files\.write\w*|os\.WriteFile)\s*\(/i;
const SQL = /\b(?:query|execute|raw|QueryContext|ExecContext)\s*\(/i;
const AUTH = /\b(?:authorize|authenticate|check_auth|isAuthenticated|hasRole)\s*\(/i;
const XSS = /\b(?:innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\()/i;
const XXE = /\b(?:DocumentBuilderFactory|SAXParserFactory|XMLReaderFactory|etree\.parse|lxml\.etree\.parse)\b/i;

function fingerprint(line: string): string {
  return createHash("sha256").update(line).digest("hex");
}

/** A source-line stamp, used to invalidate a review when the code at that line changes. */
export function sourceLineFingerprint(projectRoot: string, file: string, line: number): string | undefined {
  try {
    const root = fs.realpathSync(projectRoot);
    const absolute = fs.realpathSync(path.resolve(projectRoot, file));
    const relative = path.relative(root, absolute);
    if (relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) return undefined;
    const body = splitLines(fs.readFileSync(absolute, "utf8"));
    return Number.isInteger(line) && line > 0 && line <= body.length ? fingerprint(body[line - 1]!) : undefined;
  } catch { return undefined; }
}

/** Heuristics find review candidates; they do not establish reachability or a vulnerability. */
export function sourceCandidateInventory(projectRoot: string, impacts: readonly string[]): SourceInventory {
  const settings = loadSettings(projectRoot).settings;
  const walked = walkProject(projectRoot, undefined, settings);
  const targets = new Set(impacts.map((impact) => impact.toLowerCase()));
  const sinks: RegExp[] = [];
  if ([...targets].some((impact) => impact === "rce" || impact.startsWith("rce-") || impact === "fixed-command")) sinks.push(RCE);
  if (targets.has("ssrf")) sinks.push(SSRF);
  if (targets.has("file-read")) sinks.push(FILE_READ);
  if (targets.has("file-write")) sinks.push(FILE_WRITE);
  if (targets.has("sqli")) sinks.push(SQL);
  if (targets.has("auth-bypass")) sinks.push(AUTH);
  if (targets.has("xss")) sinks.push(XSS);
  if (targets.has("xxe")) sinks.push(XXE);
  const candidates: SourceCandidate[] = [];
  let scannedFiles = 0;
  let scannedLines = 0;
  let truncated = walked.truncated;
  let reason = walked.reason;
  let unsupportedFiles = 0;
  const unsupportedSamples: string[] = [];
  let excludedFiles = 0;
  const excludedSamples: string[] = [];
  const skippedOversized = walked.skippedOversized.filter((file) => SOURCE_EXTENSIONS.has(path.extname(file).toLowerCase()));
  if (skippedOversized.length > 0 || walked.unreadableDirectories.length > 0) {
    truncated = true;
    if (!reason) reason = `${skippedOversized.length} oversized source files; ${walked.unreadableDirectories.length} unreadable directories`;
  }
  for (const absolute of walked.files) {
    const relative = path.relative(path.resolve(projectRoot), absolute).split(path.sep).join("/");
    if (!SOURCE_EXTENSIONS.has(path.extname(relative).toLowerCase())) {
      unsupportedFiles++;
      if (unsupportedSamples.length < 12) unsupportedSamples.push(relative);
      continue;
    }
    if (/(?:^|\/)(?:test|tests|__tests__|fixtures|examples)\//i.test(relative) ||
        /(?:\.min\.js|\.test\.[jt]sx?|\.spec\.[jt]sx?)$/i.test(relative)) {
      excludedFiles++;
      if (excludedSamples.length < 12) excludedSamples.push(relative);
      continue;
    }
    let content: string;
    try { content = fs.readFileSync(absolute, "utf8"); } catch { truncated = true; reason = `could not read ${relative}`; continue; }
    if (content.includes("\0")) continue;
    scannedFiles++;
    for (const [index, line] of splitLines(content).entries()) {
      if (scannedLines >= settings.maxLinesScanned) {
        truncated = true;
        reason = `stopped at the ${settings.maxLinesScanned}-line budget`;
        break;
      }
      scannedLines++;
      const signal = line.trim().slice(0, 120);
      const stamp = fingerprint(line);
      if (ENTRY.test(line) || (relative.endsWith(".py") && /\b(?:path|re_path|url)\s*\(\s*["']\//.test(line)) ||
          (relative.endsWith(".rb") && /\b(?:get|post|put|delete)\s+["']\//.test(line))) {
        candidates.push({ kind: "entry", file: relative, line: index + 1, signal, fingerprint: stamp });
      }
      if (sinks.some((pattern) => pattern.test(line))) candidates.push({ kind: "sink", file: relative, line: index + 1, signal, fingerprint: stamp });
    }
    if (truncated && reason.includes("line budget")) break;
  }
  return { candidates, scannedFiles, scannedLines, unsupportedFiles, unsupportedSamples,
    excludedFiles, excludedSamples,
    excludedDirectories: walked.excludedDirectories.length,
    excludedDirectorySamples: walked.excludedDirectories.slice(0, 12), skippedOversized,
    unreadableDirectories: walked.unreadableDirectories, truncated, reason };
}
