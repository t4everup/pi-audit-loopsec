/** Conservative, source-derived entry and sink candidates for a goal run. */
import * as fs from "node:fs";
import * as path from "node:path";

import { walkProject, splitLines } from "./executor.js";
import { loadSettings } from "./settings.js";

export interface SourceCandidate {
  kind: "entry" | "sink";
  file: string;
  line: number;
  signal: string;
}

export interface SourceInventory {
  candidates: SourceCandidate[];
  scannedFiles: number;
  truncated: boolean;
  reason: string;
}

const SOURCE_EXTENSIONS = new Set([
  ".c", ".cc", ".cpp", ".cs", ".go", ".h", ".java", ".js", ".jsx", ".kt", ".php",
  ".py", ".rb", ".rs", ".scala", ".ts", ".tsx", ".vue",
]);
const ENTRY = /\b(?:app|router|server|fastify|Route)\s*(?:\.|::)\s*(?:get|post|put|patch|delete|all|use|route|resource)\s*\(|@\s*(?:GetMapping|PostMapping|PutMapping|PatchMapping|DeleteMapping|RequestMapping|app\.(?:get|post|put|patch|delete|route)|router\.(?:get|post|put|patch|delete))\s*\(|\b(?:HandleFunc|add_url_rule|evhttp_set_cb|mg_set_request_handler)\s*\(/i;
const RCE = /\b(?:system|popen|exec|eval|spawn|execFile|ProcessBuilder)\s*\(|\b(?:Runtime\.getRuntime\(\)\.exec|child_process\.(?:exec|spawn)|subprocess\.(?:run|Popen|call))\s*\(/i;
const SSRF = /\b(?:fetch|urlopen|requests\.(?:get|post|request)|axios\.(?:get|post|request)|http\.(?:Get|Post)|client\.Do)\s*\(/i;
const FILE_READ = /\b(?:readFileSync|readFile|FileInputStream|fopen|open|Files\.read\w*)\s*\(/i;
const FILE_WRITE = /\b(?:writeFileSync|writeFile|FileOutputStream|fopen|open|Files\.write\w*)\s*\(/i;
const SQL = /\b(?:query|execute|raw)\s*\(/i;
const AUTH = /\b(?:authorize|authenticate|check_auth|isAuthenticated|hasRole)\s*\(/i;
const XSS = /\b(?:innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\()/i;
const XXE = /\b(?:DocumentBuilderFactory|SAXParserFactory|XMLReaderFactory|etree\.parse|lxml\.etree\.parse)\b/i;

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
  for (const absolute of walked.files) {
    const relative = path.relative(path.resolve(projectRoot), absolute).split(path.sep).join("/");
    if (!SOURCE_EXTENSIONS.has(path.extname(relative).toLowerCase()) ||
        /(?:^|\/)(?:test|tests|__tests__|fixtures|examples)\//i.test(relative) ||
        /(?:\.min\.js|\.test\.[jt]sx?|\.spec\.[jt]sx?)$/i.test(relative)) continue;
    let content: string;
    try { content = fs.readFileSync(absolute, "utf8"); } catch { truncated = true; reason = `could not read ${relative}`; continue; }
    if (content.includes("\0")) continue;
    scannedFiles++;
    for (const [index, line] of splitLines(content).entries()) {
      scannedLines++;
      if (scannedLines > settings.maxLinesScanned) {
        truncated = true;
        reason = `stopped at the ${settings.maxLinesScanned}-line budget`;
        break;
      }
      const signal = line.trim().slice(0, 120);
      if (ENTRY.test(line)) candidates.push({ kind: "entry", file: relative, line: index + 1, signal });
      if (sinks.some((pattern) => pattern.test(line))) candidates.push({ kind: "sink", file: relative, line: index + 1, signal });
    }
    if (scannedLines > settings.maxLinesScanned) break;
  }
  return { candidates, scannedFiles, truncated, reason };
}
