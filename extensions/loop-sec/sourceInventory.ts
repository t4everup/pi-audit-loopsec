/** Conservative, source-derived entry and sink candidates for a goal run. */
import * as fs from "node:fs";
import * as path from "node:path";
import { createHash } from "node:crypto";

import { walkProject, splitLines } from "./executor.js";
import { loadSettings } from "./settings.js";
import { capabilityLeads } from "./capabilityGraph.js";
import { codeOnly } from "./pathVerifier.js";
import { languageForFile, type HopCapability } from "./languageRegistry.js";

export interface SourceCandidate {
  kind: "entry" | "sink" | "bridge";
  file: string;
  line: number;
  signal: string;
  fingerprint: string;
  capability?: string;
  priority?: number;
  relation?: string;
  /** Exploratory graph ancestors are leads, not mandatory scope obligations. */
  mandatory?: boolean;
}

export interface SourceInventory {
  candidates: SourceCandidate[];
  /** Exact files and hashes covered by this bounded pass, for resumable shards. */
  fileFingerprints: { file: string; sha256: string }[];
  fileLineCounts: { file: string; lines: number }[];
  scannedFiles: number;
  scannedLines: number;
  unsupportedFiles: number;
  unsupportedSamples: string[];
  /** Source-like files whose language has no candidate or path adapter. */
  unsupportedSourceFiles: number;
  unsupportedSourceSamples: string[];
  excludedFiles: number;
  excludedSamples: string[];
  excludedDirectories: number;
  excludedDirectorySamples: string[];
  skippedOversized: string[];
  unreadableDirectories: string[];
  truncated: boolean;
  reason: string;
  /** Per-language scan count and the checks independently available to the path verifier. */
  languageCoverage: { language: string; files: number; checks: readonly HopCapability[] }[];
}

const ENTRY = /\b(?:app|router|server|fastify|Route)\s*(?:\.|::)\s*(?:get|post|put|patch|delete|all|use|route|resource)\s*\(|\baxum::Router::new\s*\(\s*\)\s*\.route\s*\(|\bapp\s*\.\s*Map(?:Get|Post|Put|Patch|Delete)\s*\(|@\s*(?:GetMapping|PostMapping|PutMapping|PatchMapping|DeleteMapping|RequestMapping|app\.(?:get|post|put|patch|delete|route)|router\.(?:get|post|put|patch|delete))\s*\(|\b(?:HandleFunc|add_url_rule|evhttp_set_cb|mg_set_request_handler)\s*\(|#\[Route\s*\(/i;
const DYNAMIC_ENTRY = /\b(?:app|router)\s*\[\s*[A-Za-z_$][\w$]*\s*\]\s*\(|\b(?:registerRoute|addRoute|register_route)\s*\(/i;
const RCE = /(?<![\w.])(?:system|popen|exec|eval|spawn|execFile|ProcessBuilder|shell_exec|passthru|proc_open)\s*\(|\b(?:Runtime\.getRuntime\(\)\.exec|os\.system|child_process\.(?:exec|spawn)|subprocess\.(?:run|Popen|call)|exec\.Command|Process\.Start|vm\.runInNewContext|Kernel\.system|std::process::Command::new|Command::new)\s*\(/i;
const SSRF = /\b(?:fetch|urlopen|requests\.(?:get|post|request)|axios\.(?:get|post|request)|http\.(?:Get|Post|NewRequest)|client\.Do|HttpClient\(\)\.GetAsync|curl_exec|openConnection|reqwest::get|Net::HTTP\.get)\s*\(/i;
const FILE_READ = /\b(?:readFileSync|readFile|FileInputStream|fopen|open|Files\.read\w*)\s*\(/i;
const FILE_WRITE = /\b(?:writeFileSync|writeFile|createWriteStream|FileOutputStream|fopen|open|Files\.write\w*|os\.WriteFile|file_put_contents|File\.write|std::fs::write|java\.nio\.file\.Files\.write|writeText)\s*\(/i;
const FILE_WRITE_BRIDGE = /\b(?:writeFileSync|writeFile|createWriteStream|FileOutputStream|Files\.write\w*|os\.WriteFile|file_put_contents|File\.write|std::fs::write|java\.nio\.file\.Files\.write|writeText)\s*\(/i;
const FILE_READ_BRIDGE = /\b(?:readFileSync|readFile|createReadStream|FileInputStream|Files\.read\w*)\s*\(/i;
const SQL = /\b(?:query|execute|raw|QueryContext|ExecContext|mysqli_query|cursor\.execute|ActiveRecord::Base\.connection\.execute)\s*\(/i;
const DESERIALIZATION = /\b(?:pickle\.loads|yaml\.load|Marshal\.load|unserialize|deserialize|ObjectInputStream)\s*\(/i;
const AUTH = /\b(?:authorize|authenticate|check_auth|isAuthenticated|hasRole)\s*\(/i;
const XSS = /\b(?:innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\()/i;
const XXE = /\b(?:DocumentBuilderFactory|SAXParserFactory|XMLReaderFactory|etree\.(?:parse|fromstring|XMLParser)|lxml\.etree\.parse)\b/i;
const BRIDGE_PATTERNS: Readonly<Record<string, RegExp>> = {
  ssrf: SSRF,
  "file-read": FILE_READ_BRIDGE,
  "file-write": FILE_WRITE_BRIDGE,
  "auth-bypass": AUTH,
  sqli: SQL,
  "file-upload": /\b(?:multer|upload\.single|upload\.array|FileUpload|formidable)\s*\(/i,
  deserialization: DESERIALIZATION,
  ssti: /\b(?:renderString|renderTemplate|render_template_string|compileTemplate)\s*\(/i,
};
const UNKNOWN_SOURCE = /\.(?:exs?|erl|hrl|swift|dart|lua|pl|pm|r|jl|zig|nim|fs|fsx|clj|cljs|groovy)$/i;
const RUNTIME_SHELL = /(?:^|\/)(?:cgi-bin|src|app|server|bin)\/.*\.(?:sh|bash)$/i;

/** Unknown code language or a registered language that only has candidate scanning. */
export function sourceLanguageUnverifiable(file: string): boolean {
  const support = languageForFile(file);
  return support ? support.checks.length === 0 : UNKNOWN_SOURCE.test(file) || RUNTIME_SHELL.test(file);
}

function fingerprint(line: string): string {
  return createHash("sha256").update(line).digest("hex");
}

/** A source-line stamp, used to invalidate a review when the code at that line changes. */
export function sourceLineFingerprint(projectRoot: string, file: string, line: number): string | undefined {
  if (!Number.isInteger(line) || line < 1) return undefined;
  try {
    const root = fs.realpathSync(projectRoot);
    const absolute = fs.realpathSync(path.resolve(projectRoot, file));
    const relative = path.relative(root, absolute);
    if (relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) return undefined;
    if (!fs.statSync(absolute).isFile()) return undefined;
    const fd = fs.openSync(absolute, "r");
    const chunk = Buffer.allocUnsafe(65_536);
    const one = Buffer.allocUnsafe(1);
    const hash = createHash("sha256");
    let lineNumber = 1;
    let pending: number | undefined;
    let readBytes = 0;
    let endedWithNewline = false;
    try {
      for (;;) {
        const length = fs.readSync(fd, chunk, 0, chunk.length, null);
        if (length === 0) break;
        readBytes += length;
        for (let index = 0; index < length; index++) {
          const byte = chunk[index]!;
          if (byte === 10) {
            if (lineNumber === line) {
              if (pending !== undefined && pending !== 13) { one[0] = pending; hash.update(one); }
              return hash.digest("hex");
            }
            lineNumber++;
            pending = undefined;
            endedWithNewline = true;
          } else {
            if (lineNumber === line) {
              if (pending !== undefined) { one[0] = pending; hash.update(one); }
              pending = byte;
            }
            endedWithNewline = false;
          }
        }
      }
      if (lineNumber !== line || (endedWithNewline && readBytes > 0)) return undefined;
      if (pending !== undefined) { one[0] = pending; hash.update(one); }
      return hash.digest("hex");
    } finally { fs.closeSync(fd); }
  } catch { return undefined; }
}

/** Streamed whole-file stamp; conservative invalidation also catches changes around the cited line. */
export function sourceFileFingerprint(projectRoot: string, file: string): string | undefined {
  try {
    const root = fs.realpathSync(projectRoot);
    const absolute = fs.realpathSync(path.resolve(projectRoot, file));
    const relative = path.relative(root, absolute);
    if (relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) return undefined;
    const stat = fs.statSync(absolute);
    if (!stat.isFile()) return undefined;
    const fd = fs.openSync(absolute, "r");
    const chunk = Buffer.allocUnsafe(65_536);
    const hash = createHash("sha256");
    try {
      for (;;) {
        const length = fs.readSync(fd, chunk, 0, chunk.length, null);
        if (length === 0) break;
        hash.update(chunk.subarray(0, length));
      }
      return hash.digest("hex");
    } finally { fs.closeSync(fd); }
  } catch { return undefined; }
}

/** Heuristics find review candidates; they do not establish reachability or a vulnerability. */
export function sourceCandidateInventory(projectRoot: string, impacts: readonly string[], observed: readonly string[] = [], subPath?: string): SourceInventory {
  const settings = loadSettings(projectRoot).settings;
  const walked = walkProject(projectRoot, subPath, settings);
  const hasServerTree = walked.files.some((file) => path.relative(path.resolve(projectRoot), file).split(path.sep)[0] === "server");
  const targets = new Set(impacts.map((impact) => impact.toLowerCase()));
  const known = new Set(observed.map((impact) => impact.toLowerCase()));
  const sinks: RegExp[] = [];
  if ([...targets].some((impact) => impact === "rce" || impact.startsWith("rce-") || impact === "fixed-command")) sinks.push(RCE);
  if (targets.has("ssrf")) sinks.push(SSRF);
  if (targets.has("file-read")) sinks.push(FILE_READ);
  if (targets.has("file-write")) sinks.push(FILE_WRITE);
  if (targets.has("sqli")) sinks.push(SQL);
  if (targets.has("deserialization")) sinks.push(DESERIALIZATION);
  if (targets.has("auth-bypass")) sinks.push(AUTH);
  if (targets.has("xss")) sinks.push(XSS);
  if (targets.has("xxe")) sinks.push(XXE);
  const bridges = capabilityLeads(impacts, observed).flatMap((lead) => {
    const pattern = BRIDGE_PATTERNS[lead.capability];
    return pattern ? [{ ...lead, pattern }] : [];
  });
  const candidates: SourceCandidate[] = [];
  const fileFingerprints: SourceInventory["fileFingerprints"] = [];
  const fileLineCounts: SourceInventory["fileLineCounts"] = [];
  let scannedFiles = 0;
  let scannedLines = 0;
  let truncated = walked.truncated;
  let reason = walked.reason;
  let unsupportedFiles = 0;
  const unsupportedSamples: string[] = [];
  let unsupportedSourceFiles = 0;
  const unsupportedSourceSamples: string[] = [];
  let excludedFiles = 0;
  const excludedSamples: string[] = [];
  const skippedOversized = walked.skippedOversized.filter((file) => languageForFile(file) !== undefined);
  const languageCounts = new Map<string, { files: number; checks: readonly HopCapability[] }>();
  if (skippedOversized.length > 0 || walked.unreadableDirectories.length > 0) {
    truncated = true;
    if (!reason) reason = `${skippedOversized.length} oversized source files; ${walked.unreadableDirectories.length} unreadable directories`;
  }
  for (const absolute of walked.files) {
    const relative = path.relative(path.resolve(projectRoot), absolute).split(path.sep).join("/");
    const support = languageForFile(relative);
    if (!support) {
      unsupportedFiles++;
      if (unsupportedSamples.length < 12) unsupportedSamples.push(relative);
      if (sourceLanguageUnverifiable(relative) && !/(?:^|\/)(?:test|tests|spec|__tests__|fixtures|examples|codefixes)\//i.test(relative)) {
        unsupportedSourceFiles++;
        if (unsupportedSourceSamples.length < 12) unsupportedSourceSamples.push(relative);
      }
      continue;
    }
    if (/(?:^|\/)(?:test|tests|spec|__tests__|fixtures|examples|codefixes)\//i.test(relative) ||
        /(?:\.min\.js|\.test\.[jt]sx?|\.spec\.[jt]sx?)$/i.test(relative)) {
      excludedFiles++;
      if (excludedSamples.length < 12) excludedSamples.push(relative);
      continue;
    }
    let content: string;
    let fileHash: string;
    try {
      const bytes = fs.readFileSync(absolute);
      content = bytes.toString("utf8");
      fileHash = createHash("sha256").update(bytes).digest("hex");
    } catch { truncated = true; reason = `could not read ${relative}`; continue; }
    if (content.includes("\0")) continue;
    fileFingerprints.push({ file: relative, sha256: fileHash });
    scannedFiles++;
    const tally = languageCounts.get(support.id) ?? { files: 0, checks: support.checks };
    tally.files++;
    languageCounts.set(support.id, tally);
    const rawLines = splitLines(content);
    fileLineCounts.push({ file: relative, lines: rawLines.length });
    const codeLines = support.mask === "none" ? rawLines : codeOnly(rawLines, support.mask);
    for (const [index, line] of rawLines.entries()) {
      if (scannedLines >= settings.maxLinesScanned) {
        truncated = true;
        reason = `stopped at the ${settings.maxLinesScanned}-line budget`;
        break;
      }
      scannedLines++;
      const signal = line.trim().slice(0, 120);
      const stamp = fingerprint(line);
      const code = codeLines[index]!;
      const browserOnly = /^(?:public|static)\//i.test(relative);
      const browserLikely = hasServerTree && /^src\/(?:components|pages(?!\/api(?:\/|$))|utils|hooks|contexts?)\//i.test(relative);
      const migration = /(?:^|\/)(?:migration|migrations)\//i.test(relative);
      if (ENTRY.test(code) || DYNAMIC_ENTRY.test(code) || (relative.endsWith(".rs") && /^\s*\.route\s*\(/.test(code) &&
          codeLines.slice(Math.max(0, index - 40), index).some((prior) => /\bRouter::new\s*\(/.test(prior))) ||
          (relative.endsWith(".kt") && /\bbind\s+(?:GET|POST|PUT|PATCH|DELETE)\s+to\b/.test(code) &&
          /^\s*["'][^"']+["']\s+bind\b/.test(line)) ||
          (relative.endsWith(".py") && /\b(?:path|re_path|url)\s*\(/.test(code) &&
          /\b(?:path|re_path|url)\s*\(\s*["']\//.test(line)) ||
          (relative === "config/routes.rb" && /^\s*(?:get|post|put|patch|delete)\s+["'][^"']+["']/.test(line) &&
          /\b(?:get|post|put|patch|delete)\b/.test(code)) ||
          (relative.endsWith(".rb") && /\b(?:get|post|put|delete)\s+["']\//.test(line) && code.trim() !== "")) {
        candidates.push({ kind: "entry", file: relative, line: index + 1, signal, fingerprint: stamp, priority: 0 });
      }
      if ((!browserOnly && sinks.some((pattern) => pattern.test(code))) ||
          (browserOnly && targets.has("xss") && XSS.test(code))) {
        candidates.push({ kind: "sink", file: relative, line: index + 1, signal, fingerprint: stamp, priority: 1 });
      }
      if (targets.has("auth-bypass") && relative.endsWith(".py") &&
          /\bsession\s*\[\s*["']is_admin["']\s*\]\s*=\s*True\b/.test(line) &&
          /\bsession\s*\[/.test(code) && /=\s*True\b/.test(code)) {
        candidates.push({ kind: "sink", file: relative, line: index + 1, signal, fingerprint: stamp, priority: 1 });
      }
      for (const bridge of bridges) {
        if ((browserOnly && bridge.capability === "ssrf") || (migration && bridge.capability === "sqli")) continue;
        if (!bridge.pattern.test(code)) continue;
        candidates.push({ kind: "bridge", file: relative, line: index + 1, signal, fingerprint: stamp,
          capability: bridge.capability, priority: 2 + bridge.priority,
          mandatory: !(bridge.capability === "ssrf" && browserLikely) &&
            (targets.has(bridge.capability) || known.has(bridge.capability)),
          relation: `${bridge.capability} → ${bridge.next}: ${bridge.requires}` });
      }
    }
    if (truncated && reason.includes("line budget")) {
      fileFingerprints.pop();
      fileLineCounts.pop();
      scannedFiles--;
      break;
    }
  }
  candidates.sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0) ||
    a.file.localeCompare(b.file) || a.line - b.line || (a.capability ?? "").localeCompare(b.capability ?? ""));
  return { candidates, fileFingerprints, fileLineCounts, scannedFiles, scannedLines, unsupportedFiles, unsupportedSamples,
    unsupportedSourceFiles, unsupportedSourceSamples,
    languageCoverage: [...languageCounts].sort(([left], [right]) => left.localeCompare(right))
      .map(([language, tally]) => ({ language, files: tally.files, checks: tally.checks })),
    excludedFiles, excludedSamples,
    excludedDirectories: walked.excludedDirectories.length,
    excludedDirectorySamples: walked.excludedDirectories.slice(0, 12), skippedOversized,
    unreadableDirectories: walked.unreadableDirectories, truncated, reason };
}
