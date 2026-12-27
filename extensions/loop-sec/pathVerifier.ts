/** Conservative source check for one direct call in a goal path. Unknown never means safe or refuted. */
import * as fs from "node:fs";
import * as path from "node:path";

import { splitLines } from "./executor.js";
import { languageForFile, type MaskMode, type VerifierFamily } from "./languageRegistry.js";
import { adapterFor } from "./structuredAdapters.js";
import { hasEffectRule, hasPriorExit, matchEffect, nodeFsBound } from "./terminalEffects.js";

export interface PathPoint { file: string; line: number }
export interface HopVerification { status: "supported" | "unknown"; reason: string; received?: string }
export interface TransferDescriptor { product: string; object: string; consumption: string; trigger?: PathPoint }

export interface SourceFile { lines: string[]; codeLines: string[]; language: VerifierFamily }
interface Definition { name: string; params: string[]; headerEnd: number; body: string; startLine: number; endLine: number }

const IDENTIFIER = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$/;
const GUARD = /\b(?:if|switch|case|while|for|catch|try|authorize|authenticate|check_auth|requireAuth|verifyToken|hasRole|isAuthenticated)\b\s*(?:\(|:|\b)/i;

function escapedName(value: string): string { return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }
function exactName(value: string): string { return `(?<![\\w$])${escapedName(value)}(?![\\w$])`; }

function flaskSessionBound(source: SourceFile, scope: Definition, received: string): boolean {
  if (source.language !== "python" || received !== "session" || scope.params.includes("session")) return false;
  const binding = source.lines.findIndex((line) => /^\s*from\s+flask\s+import\s+session\s*$/.test(line));
  if (binding < 0 || !/^\s*from\s+flask\s+import\s+session\s*$/.test(source.codeLines[binding] ?? "") ||
      source.lines.filter((line) =>
    /^\s*(?:from\s+\S+\s+import\s+session\b|import\s+\S+\s+as\s+session\b)/.test(line)).length !== 1) return false;
  return !source.codeLines.some((line, index) => index !== binding &&
    /(?:^|[;\s])session\s*=(?!=)|^\s*(?:async\s+)?def\s+\w+\s*\([^)]*\bsession\b|^\s*(?:class|def)\s+session\b/.test(line));
}

function hasGuardBefore(body: string, callAt: number): boolean {
  const prefix = body.slice(0, callAt);
  return GUARD.test(prefix) || /&&|\|\||\?|\b(?:and|or)\b/.test(prefix);
}

function hasConditionalSuffix(callSite: string, callAt: number): boolean {
  return /\)[ \t]+if\b/.test(callSite.slice(callAt));
}

function phpHasUnresolvedMiddleware(source: SourceFile, through: number): boolean {
  return source.codeLines.slice(0, through + 1).some((line, index) =>
    /\b(?:middleware|auth)\s*\(/i.test(line) &&
    !/->middleware\(\s*['"]guest['"]\s*\)/.test(source.lines[index] ?? ""));
}

function escapedAt(line: string, index: number): boolean {
  let slashes = 0;
  for (let cursor = index - 1; cursor >= 0 && line[cursor] === "\\"; cursor--) slashes++;
  return slashes % 2 === 1;
}

/** Preserve positions and indentation while hiding comments and quoted text from syntax checks. */
export function codeOnly(lines: string[], language: MaskMode): string[] {
  let blockComment = false;
  let quote = "";
  let triple = false;
  return lines.map((line) => {
    let result = "";
    for (let index = 0; index < line.length;) {
      const char = line[index]!;
      const pair = line.slice(index, index + 2);
      if (blockComment) {
        if (pair === "*/") { blockComment = false; result += "  "; index += 2; }
        else { result += " "; index++; }
        continue;
      }
      if (quote) {
        if (triple && line.slice(index, index + 3) === quote.repeat(3)) {
          quote = ""; triple = false; result += "   "; index += 3;
        } else if (!triple && char === quote && !escapedAt(line, index)) {
          quote = ""; result += " "; index++;
        } else { result += " "; index++; }
        continue;
      }
      if (language !== "python" && language !== "none" && pair === "/*") { blockComment = true; result += "  "; index += 2; continue; }
      if ((language !== "python" && pair === "//") || (language !== "brace" && language !== "rust" && char === "#")) {
        result += " ".repeat(line.length - index); break;
      }
      // A Rust lifetime such as &'a is not a character literal. Masking the rest of
      // the line as a quote here would erase real calls and route registrations.
      const rustLifetime = language === "rust" && char === "'" && /^[A-Za-z_]\w*/.test(line.slice(index + 1)) &&
        !/^'[A-Za-z_]\w*'/.test(line.slice(index));
      if (!rustLifetime && (char === "'" || char === '"' || ((language === "brace" || language === "rust") && char === "`"))) {
        quote = char;
        triple = language === "python" && line.slice(index, index + 3) === char.repeat(3);
        const width = triple ? 3 : 1;
        result += " ".repeat(width); index += width; continue;
      }
      result += char; index++;
    }
    return result;
  });
}

function readSource(projectRoot: string, point: PathPoint): SourceFile | undefined {
  try {
    const root = fs.realpathSync(projectRoot);
    const absolute = fs.realpathSync(path.resolve(projectRoot, point.file));
    const relative = path.relative(root, absolute);
    if (relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) return undefined;
    const support = languageForFile(absolute);
    if (!support || support.verifier === "none" || fs.statSync(absolute).size > 2_000_000) return undefined;
    const lines = splitLines(fs.readFileSync(absolute, "utf8"));
    if (!Number.isInteger(point.line) || point.line < 1 || point.line > lines.length) return undefined;
    return { lines, codeLines: codeOnly(lines, support.mask), language: support.verifier };
  } catch { return undefined; }
}

function flaskImportAt(source: SourceFile, name: string): number {
  return source.lines.findIndex((line, index) => {
    const names = /^\s*from\s+flask\s+import\s+([A-Za-z_][\w]*(?:\s*,\s*[A-Za-z_][\w]*)*)\s*$/.exec(line)?.[1];
    return Boolean(names?.split(",").map((item) => item.trim()).includes(name) &&
      /^\s*from\s+flask\s+import\s+/.test(source.codeLines[index] ?? ""));
  });
}

/** Public-exposure premises still need a source route, even when no live host is supplied. */
export function verifyStaticPublicEntry(projectRoot: string, point: PathPoint): HopVerification {
  const source = readSource(projectRoot, point);
  if (!source) return { status: "unknown", reason: "入口源码不可读或语言不支持" };
  const adapter = adapterFor(source.language);
  if (adapter) return adapter.entry(source, point);
  const index = point.line - 1;
  const route = /\b(?:app|router|server|fastify|Route)\s*(?:\.|::)\s*(?:get|post|put|patch|delete|all|use|route)\s*\(|\b(?:HandleFunc|add_url_rule|evhttp_set_cb|mg_set_request_handler)\s*\(/i;
  const line = source.codeLines[index]!;
  if (source.language === "php" && phpHasUnresolvedMiddleware(source, index)) {
    return { status: "unknown", reason: "PHP 路由前存在尚未核验的中间件或认证包装" };
  }
  if (route.test(line)) return { status: "supported", reason: "入口位于路由注册语句" };
  if (source.language === "python") {
    const scope = enclosingDefinition(source, index);
    const decorator = scope ? source.codeLines[scope.startLine - 1] ?? "" : "";
    if (scope && /^\s*@\s*(?:app|router|blueprint)\s*\.\s*(?:route|get|post|put|patch|delete)\s*\(/i.test(decorator)) {
      return { status: "supported", reason: "入口位于路由装饰器处理函数" };
    }
    return { status: "unknown", reason: "未找到与入口处理函数相连的路由装饰器或注册语句" };
  }
  const nextApi = /(?:^|\/)pages\/api\//.test(point.file) && source.codeLines.some((item) => /\bexport\s+default\b/.test(item));
  if (nextApi) return { status: "supported", reason: "Next API 路由文件导出处理函数" };
  for (let cursor = index - 1; cursor >= Math.max(0, index - 40); cursor--) {
    const candidate = source.codeLines[cursor]!;
    if (!route.test(candidate) || !/\{/.test(candidate)) continue;
    let depth = 0;
    for (let lineIndex = cursor; lineIndex <= index; lineIndex++) {
      const code = source.codeLines[lineIndex]!;
      for (const char of code) {
        if (char === "{") depth++;
        else if (char === "}") depth--;
      }
      if (depth <= 0 && lineIndex < index) break;
    }
    if (depth > 0) return { status: "supported", reason: "入口位于路由注册的内联处理函数" };
  }
  return { status: "unknown", reason: "入口附近未找到包裹该语句的路由注册" };
}

/** A goal chain must begin at a checked external input, not an arbitrary function parameter. */
export function verifyStaticAttackerInput(projectRoot: string, point: PathPoint, carrier: string): HopVerification {
  const source = readSource(projectRoot, point);
  if (!source || !carrier.trim()) return { status: "unknown", reason: "输入来源源码或传递变量不可定位" };
  if (source.language === "python") {
    const scope = enclosingDefinition(source, point.line - 1);
    if (!scope) return { status: "unknown", reason: "Python 输入不在可识别的处理函数内" };
    const route = source.lines[scope.startLine - 1] ?? "";
    const routePath = /^\s*@app\.(?:route|get|post|put|patch|delete)\s*\(\s*["']([^"']+)["']/.exec(route ?? "")?.[1];
    const importAt = flaskImportAt(source, "Flask");
    const appAt = source.codeLines.findIndex((line) => /^\s*app\s*=\s*Flask\s*\(/.test(line));
    if (!routePath || importAt < 0 || appAt <= importAt || appAt >= scope.startLine ||
        source.codeLines.filter((line) => /^\s*app\s*=/.test(line)).length !== 1 ||
        verifyStaticPublicEntry(projectRoot, { file: point.file, line: scope.startLine + 1 }).status !== "supported") {
      return { status: "unknown", reason: "Python 处理函数缺少同文件绑定的 Flask HTTP 入口" };
    }
    const raw = source.lines[point.line - 1] ?? "";
    const code = source.codeLines[point.line - 1] ?? "";
    if (point.line - 1 === scope.startLine && scope.params.includes(carrier) &&
        routePath.includes(`<${carrier}>`)) {
      return { status: "supported", reason: `Flask 路由路径变量 ${carrier} 来自请求` , received: carrier };
    }
    if (point.line - 1 === scope.startLine && carrier === "session" &&
        flaskImportAt(source, "session") >= 0) {
      return { status: "supported", reason: "Flask 路由可接收请求并访问服务端 session", received: carrier };
    }
    const field = new RegExp(`^\\s*${exactName(carrier)}\\s*=\\s*request\\.(?:args|form)\\.get\\(\\s*["'][^"']+["']\\s*(?:,\\s*(?:["'][^"']*["']|None|[0-9]+)\\s*)?\\)\\s*$`);
    const body = new RegExp(`^\\s*${exactName(carrier)}\\s*=\\s*request\\.get_data\\(\\s*\\)\\s*$`);
    if ((field.test(raw) || body.test(raw)) && /^\s*[A-Za-z_]\w*\s*=/.test(code) &&
        flaskImportAt(source, "request") >= 0 && !scope.params.includes("request") &&
        !source.codeLines.slice(importAt + 1, point.line - 1).some((line) => /(?:^|[;\s])request\s*=(?!=)/.test(line))) {
      return { status: "supported", reason: `Flask 请求字段赋给 ${carrier}`, received: carrier };
    }
    return { status: "unknown", reason: `未证明 ${carrier} 由 Flask 路由变量或请求字段产生` };
  }
  if (source.language === "brace" && /\.[cm]?[jt]sx?$/i.test(point.file)) {
    const raw = source.lines[point.line - 1] ?? "";
    const code = source.codeLines[point.line - 1] ?? "";
    const scope = enclosingDefinition(source, point.line - 1);
    const hash = new RegExp(`^\\s*(?:const|let)\\s+${exactName(carrier)}\\s*=\\s*location\\.hash(?:\\.slice\\(\\s*1\\s*\\))?\\s*;?\\s*$`);
    if (scope && hash.test(raw) && /^\s*(?:const|let)\s+/.test(code) &&
        !source.codeLines.some((line) => /\b(?:const|let|var|function)\s+location\b/.test(line)) &&
        source.lines.some((line, index) =>
          new RegExp(`window\\.addEventListener\\(\\s*["']hashchange["']\\s*,\\s*${exactName(scope.name)}\\s*\\)`).test(line) &&
          /window\.addEventListener\s*\(/.test(source.codeLines[index] ?? "") &&
          !enclosingDefinition(source, index))) {
      return { status: "supported", reason: `${carrier} 来自浏览器 URL hash，并由 hashchange 处理函数消费`, received: carrier };
    }
    if (/^\s*(?:app|router)\.(?:get|post|put|patch|delete|all)\s*\(/.test(code) &&
        verifyStaticPublicEntry(projectRoot, point).status === "supported") {
      return { status: "supported", reason: "输入从 HTTP 路由注册进入后续处理函数", received: carrier };
    }
    return { status: "unknown", reason: `未证明 ${carrier} 来自浏览器 URL 或 HTTP 路由输入` };
  }
  return verifyStaticPublicEntry(projectRoot, point);
}

/** A local file read only becomes a response disclosure when the reading function is the route handler. */
export function verifyFileReadDisclosure(projectRoot: string, point: PathPoint): HopVerification {
  const source = readSource(projectRoot, point);
  const scope = source && enclosingDefinition(source, point.line - 1);
  const importAt = source ? flaskImportAt(source, "Flask") : -1;
  const appAt = source?.codeLines.findIndex((line) => /^\s*app\s*=\s*Flask\s*\(/.test(line)) ?? -1;
  if (!source || source.language !== "python" || !scope ||
      !/^\s*@app\.(?:route|get|post)\s*\(/.test(source.lines[scope.startLine - 1] ?? "") ||
      importAt < 0 || appAt <= importAt || appAt >= scope.startLine ||
      source.codeLines.filter((line) => /^\s*app\s*=/.test(line)).length !== 1 ||
      verifyStaticPublicEntry(projectRoot, { file: point.file, line: scope.startLine + 1 }).status !== "supported") {
    return { status: "unknown", reason: "文件读取结果未证明由 Flask 路由处理函数直接返回" };
  }
  return { status: "supported", reason: "文件读取发生在 Flask 路由处理函数的直接返回语句中" };
}

function splitArguments(value: string): string[] {
  const result: string[] = [];
  let depth = 0;
  let quote = "";
  let start = 0;
  for (let index = 0; index < value.length; index++) {
    const char = value[index]!;
    if (quote) {
      if (char === quote && value[index - 1] !== "\\") quote = "";
    } else if (char === "'" || char === '"' || char === "`") quote = char;
    else if (char === "(" || char === "[" || char === "{") depth++;
    else if (char === ")" || char === "]" || char === "}") depth--;
    else if (char === "," && depth === 0) {
      result.push(value.slice(start, index).trim());
      start = index + 1;
    }
  }
  if (value.slice(start).trim()) result.push(value.slice(start).trim());
  return result;
}

function parameterName(raw: string, language: VerifierFamily): string | undefined {
  const value = raw.trim();
  if (!value) return undefined;
  if (language === "python") return /^([A-Za-z_]\w*)/.exec(value.replace(/^\*+/, ""))?.[1];
  const withoutDefault = value.split("=")[0]!.trim();
  if (withoutDefault.includes(":")) return /^([A-Za-z_$][\w$]*)\s*:/.exec(withoutDefault)?.[1];
  return /([A-Za-z_$][\w$]*)\s*$/.exec(withoutDefault)?.[1];
}

function definitionAt(source: SourceFile, lineIndex: number): Definition | undefined {
  const line = source.codeLines[lineIndex];
  if (line === undefined) return undefined;
  const header = source.language === "python"
    ? /^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^()]*)\)\s*:/.exec(line)
    : source.language === "php"
      ? /^\s*(?:(?:final|public|private|protected|static)\s+)*function\s+([A-Za-z_]\w*)\s*\(([^()]*)\)\s*(?::\s*\??[\\A-Za-z_]\w*)?\s*(?:\{|$)/.exec(line)
      : /(?:^|[;{}]\s*)(?:(?:export|async|static|public|private|protected)\s+)*(?:(?:function|[A-Za-z_$][\w$*<>]*)\s+)+([A-Za-z_$][\w$]*)\s*\(([^()]*)\)\s*\{/.exec(line);
  if (!header || header.index === undefined) return undefined;
  const params = splitArguments(header[2]!).map((item) => parameterName(item, source.language) ?? "");
  let openingLine = lineIndex;
  let headerEnd = header.index + header[0].length;
  if (source.language === "python") {
    const indent = line.match(/^\s*/)?.[0].length ?? 0;
    let endLine = lineIndex;
    for (let index = lineIndex + 1; index < Math.min(source.codeLines.length, lineIndex + 80); index++) {
      const next = source.codeLines[index]!;
      if (next.trim() && (next.match(/^\s*/)?.[0].length ?? 0) <= indent) break;
      endLine = index;
    }
    return { name: header[1]!, params, headerEnd, startLine: lineIndex, endLine,
      body: [line.slice(headerEnd), ...source.codeLines.slice(lineIndex + 1, endLine + 1)].join("\n") };
  }
  if (source.language === "php" && !header[0].includes("{")) {
    if (!/^\s*\{/.test(source.codeLines[lineIndex + 1] ?? "")) return undefined;
    openingLine = lineIndex + 1;
    headerEnd = source.codeLines[openingLine]!.indexOf("{") + 1;
  }
  let depth = 1;
  const body: string[] = [];
  let endLine = lineIndex;
  for (let index = openingLine; index < Math.min(source.codeLines.length, lineIndex + (source.language === "php" ? 500 : 80)); index++) {
    const fragment = index === openingLine ? source.codeLines[index]!.slice(headerEnd) : source.codeLines[index]!;
    let end = fragment.length;
    for (let position = 0; position < fragment.length; position++) {
      if (fragment[position] === "{") depth++;
      if (fragment[position] === "}") depth--;
      if (depth === 0) { end = position; break; }
    }
    body.push(fragment.slice(0, end));
    endLine = index;
    if (depth === 0) break;
  }
  if (depth !== 0) return undefined;
  return { name: header[1]!, params, headerEnd, body: body.join("\n"), startLine: lineIndex, endLine };
}

function enclosingDefinition(source: SourceFile, lineIndex: number): Definition | undefined {
  for (let index = lineIndex; index >= Math.max(0, lineIndex - 80); index--) {
    const definition = definitionAt(source, index);
    if (definition && definition.endLine >= lineIndex) return definition;
  }
  return undefined;
}

function callArguments(line: string, name: string): string[] | undefined {
  const match = new RegExp(`${exactName(name)}\\s*\\(`).exec(line);
  if (!match) return undefined;
  const start = match.index + match[0].length;
  let depth = 1;
  for (let index = start; index < line.length; index++) {
    if (line[index] === "(") depth++;
    if (line[index] === ")") depth--;
    if (depth === 0) return splitArguments(line.slice(start, index));
  }
  return undefined;
}

function pythonModulePath(projectRoot: string, fromFile: string, module: string): string | undefined {
  const leadingDots = /^\.+/.exec(module)?.[0].length ?? 0;
  const parts = module.slice(leadingDots).split(".").filter(Boolean);
  if (!parts.length) return undefined;
  const base = leadingDots > 0
    ? path.resolve(projectRoot, path.dirname(fromFile), ...Array.from({ length: leadingDots - 1 }, () => ".."))
    : projectRoot;
  return path.resolve(base, ...parts) + ".py";
}

/** Braceless PHP control statements can guard the next line while brace depth stays zero. */
const PHP_CONTROL_BEFORE = /\b(?:if|elseif|else|for|foreach|while|do|switch|try|catch)\b\s*(?:\(|:|\b)/i;

function phpRequiredFile(projectRoot: string, from: PathPoint, to: PathPoint,
  source: SourceFile, target: SourceFile): boolean {
  const caller = enclosingDefinition(source, from.line - 1);
  if (!caller || source.codeLines.some((line) => /^\s*namespace\b/.test(line)) ||
      target.codeLines.some((line) => /^\s*namespace\b/.test(line))) return false;
  const includes = source.codeLines.flatMap((line, index) =>
    index < caller.startLine && /^\s*require_once\b/.test(line) ? [index] : []);
  if (includes.length !== 1) return false;
  const index = includes[0]!;
  const raw = source.lines[index] ?? "";
  const matched = /^\s*require_once\s*(?:\(\s*)?__DIR__\s*\.\s*(["'])(\/?[^"']+\.php)\1\s*\)?\s*;\s*$/.exec(raw);
  if (!matched || !/^\s*require_once\s*(?:\(\s*)?__DIR__\s*\./.test(source.codeLines[index] ?? "")) return false;
  const preceding = source.codeLines.slice(0, index).join("\n");
  const depth = [...preceding].reduce((sum, char) => sum + (char === "{" ? 1 : char === "}" ? -1 : 0), 0);
  if (depth !== 0 || PHP_CONTROL_BEFORE.test(preceding) ||
      /\b(?:return|exit|die|goto)\s*(?:\(|;|\b)/.test(preceding)) return false;
  const relative = matched[2]!.startsWith("/") ? `.${matched[2]}` : matched[2]!;
  try {
    const required = fs.realpathSync(path.resolve(projectRoot, path.dirname(from.file), relative));
    return required === fs.realpathSync(path.resolve(projectRoot, to.file));
  } catch { return false; }
}

/** Bind a PHP global function only through one unconditional, literal require_once. */
function phpRequiredFunction(projectRoot: string, from: PathPoint, to: PathPoint,
  source: SourceFile, target: SourceFile, name: string): boolean {
  if (!phpRequiredFile(projectRoot, from, to, source, target) ||
      source.codeLines.some((line) => new RegExp(`\\bfunction\\s+${exactName(name)}\\s*\\(`).test(line)) ||
      target.codeLines.filter((line) => new RegExp(`\\bfunction\\s+${exactName(name)}\\s*\\(`).test(line)).length !== 1) return false;
  const before = target.codeLines.slice(0, to.line - 1).join("\n");
  return [...before].reduce((depth, char) => depth + (char === "{" ? 1 : char === "}" ? -1 : 0), 0) === 0;
}

/** A PHP method is bound only when the caller constructs that exact required class locally. */
function phpRequiredMethod(projectRoot: string, from: PathPoint, to: PathPoint,
  source: SourceFile, target: SourceFile, name: string, callSite: string): boolean {
  if (!phpRequiredFile(projectRoot, from, to, source, target)) return false;
  const classes = target.codeLines.flatMap((line, index) => {
    const match = /^\s*(?:final\s+)?class\s+([A-Za-z_]\w*)\s*\{\s*$/.exec(line);
    return match && index < to.line - 1 ? [{ name: match[1]!, index }] : [];
  });
  if (classes.length !== 1 || target.codeLines.filter((line) =>
    new RegExp(`\\bfunction\\s+${exactName(name)}\\s*\\(`).test(line)).length !== 1) return false;
  const className = classes[0]!.name;
  const targetPrefix = target.codeLines.slice(0, to.line - 1).join("\n");
  if ([...targetPrefix].reduce((depth, char) => depth + (char === "{" ? 1 : char === "}" ? -1 : 0), 0) !== 1) return false;
  const call = new RegExp(`^\\s*(\\$[A-Za-z_]\\w*)\\s*->\\s*${exactName(name)}\\s*\\(`).exec(callSite);
  if (!call) return false;
  const object = call[1]!;
  const caller = enclosingDefinition(source, from.line - 1);
  if (!caller || hasPriorExit(source, caller.startLine, from, call.index)) return false;
  const prior = source.codeLines.slice(caller.startLine + 1, from.line - 1);
  const constructor = new RegExp(`^\\s*${exactName(object)}\\s*=\\s*new\\s+${exactName(className)}\\s*\\(\\s*\\)\\s*;\\s*$`);
  const bindings = prior.flatMap((line, index) => constructor.test(line) ? [index] : []);
  if (bindings.length !== 1) return false;
  return !prior.slice(bindings[0]! + 1).some((line) =>
    new RegExp(`${exactName(object)}\\s*=(?!=)`).test(line));
}

function crossFileResolved(projectRoot: string, from: PathPoint, to: PathPoint,
  source: SourceFile, target: SourceFile, name: string, callSite: string): boolean {
  if (path.resolve(projectRoot, from.file) === path.resolve(projectRoot, to.file)) return true;
  if (source.language === "python") {
    const targetPath = path.resolve(projectRoot, to.file);
    return source.codeLines.some((line) => {
      const imported = /^\s*from\s+([\w.]+)\s+import\s+(.+)$/.exec(line);
      if (imported && pythonModulePath(projectRoot, from.file, imported[1]!) === targetPath &&
          imported[2]!.split(/[;,]/).some((part) => part.trim() === name)) return true;
      const importedModule = /^\s*import\s+([\w.]+)\s*$/.exec(line)?.[1];
      return Boolean(importedModule && pythonModulePath(projectRoot, from.file, importedModule) === targetPath &&
        new RegExp(`${exactName(importedModule!)}\\.${escapedName(name)}\\s*\\(`).test(callSite));
    });
  }
  if (source.language === "php") return phpRequiredFunction(projectRoot, from, to, source, target, name) ||
    phpRequiredMethod(projectRoot, from, to, source, target, name, callSite);
  const fromExt = path.extname(from.file).toLowerCase();
  if ([".c", ".h", ".cc", ".cpp"].includes(fromExt)) {
    const prototype = new RegExp(`(?:^|;)\\s*(?:extern\\s+)?(?:void|char|int|long|short|float|double|bool|size_t|struct\\s+[A-Za-z_]\\w*)\\s*\\**\\s*${exactName(name)}\\s*\\([^()]*\\)\\s*;`);
    const declared = source.codeLines.some((line) => prototype.test(line));
    const privateTarget = /^\s*static\b/.test(target.codeLines[to.line - 1] ?? "");
    return declared && !privateTarget;
  }
  const targetPath = path.resolve(projectRoot, to.file);
  const targetWithoutExt = targetPath.slice(0, -path.extname(targetPath).length);
  return source.codeLines.some((line, index) => {
    if (!/^\s*import\b/.test(line) || !new RegExp(exactName(name)).test(line)) return false;
    const literal = /\bfrom\s*["']([^"']+)["']/.exec(source.lines[index] ?? "");
    if (!literal || !literal[1]!.startsWith(".")) return false;
    const resolved = path.resolve(projectRoot, path.dirname(from.file), literal[1]!);
    return resolved === targetPath || resolved === targetWithoutExt;
  }) && /\bexport\b/.test(target.codeLines[to.line - 1] ?? "");
}

function verifyRouteRegistration(projectRoot: string, from: PathPoint, to: PathPoint,
  source: SourceFile, target: SourceFile, destination: Definition, carrier: string): HopVerification | undefined {
  const extension = path.extname(from.file).toLowerCase();
  if (![".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"].includes(extension)) return undefined;
  const code = source.codeLines[from.line - 1]!;
  const raw = source.lines[from.line - 1]!;
  const route = /^\s*(?:app|router|server|fastify)\s*\.\s*(get|post|put|patch|delete|all)\s*\(/.exec(code);
  if (!route) return undefined;
  const codedArgs = callArguments(code, route[1]!);
  const rawArgs = callArguments(raw, route[1]!);
  if (!codedArgs || !rawArgs || codedArgs.length !== 2 || rawArgs.length !== 2 ||
      !/^["']\//.test(rawArgs[0] ?? "") || codedArgs[1] !== destination.name) {
    return { status: "unknown", reason: "路由注册的处理函数或中间件顺序无法确认" };
  }
  if (!crossFileResolved(projectRoot, from, to, source, target, destination.name, code)) {
    return { status: "unknown", reason: "路由处理函数缺少可核对的导入关系" };
  }
  const received = destination.params[0];
  if (!received || carrier.trim() !== received) {
    return { status: "unknown", reason: "传递值未对应处理函数接收的请求参数" };
  }
  const use = new RegExp(`\\b[A-Za-z_$][\\w$.]*\\s*\\([^)]*${exactName(received)}[^)]*\\)`);
  const match = use.exec(destination.body);
  if (!match || hasGuardBefore(destination.body, match.index) || hasConditionalSuffix(destination.body, match.index)) {
    return { status: "unknown", reason: "处理函数未直接使用请求参数，或使用前有未核实的守卫" };
  }
  return { status: "supported", reason: `路由直接注册 ${destination.name}，请求参数 ${received} 在处理函数中使用`, received };
}

function verifyLaravelRouteRegistration(projectRoot: string, from: PathPoint, to: PathPoint,
  source: SourceFile, destination: Definition, carrier: string): HopVerification | undefined {
  if (source.language !== "php" || !/(?:^|\/)routes\/[^/]+\.php$/.test(from.file)) return undefined;
  const raw = source.lines[from.line - 1] ?? "";
  if (!/^\s*Route::(?:get|post|put|patch|delete|any|match)\s*\(/.test(source.codeLines[from.line - 1] ?? "")) return undefined;
  const match = /^\s*Route::(?:get|post|put|patch|delete|any)\s*\(\s*['"]\/?[^'"]+['"]\s*,\s*\[\s*([A-Za-z_]\w*)::class\s*,\s*['"]([A-Za-z_]\w*)['"]\s*\]\s*\)\s*(?:->middleware\(\s*['"]guest['"]\s*\))?\s*;\s*$/.exec(raw);
  if (!match || match[2] !== destination.name) return { status: "unknown", reason: "Laravel 路由处理函数或中间件链无法直接确认" };
  const imports = source.lines.flatMap((line) => {
    const parsed = /^\s*use\s+([\\\w]+)\s*;/.exec(line);
    return parsed ? [parsed[1]!] : [];
  });
  const qualified = imports.find((item) => item.endsWith(`\\${match[1]}`));
  if (!qualified) return { status: "unknown", reason: "路由未显式导入目标控制器" };
  if (path.resolve(projectRoot, qualified.replace(/^App\\/, "app/").replaceAll("\\", "/") + ".php") !==
      path.resolve(projectRoot, to.file)) return { status: "unknown", reason: "控制器导入路径与目标文件不一致" };
  const received = destination.params[0];
  if (!received || carrier.trim() !== received) return { status: "unknown", reason: "路由传递值未对应控制器请求参数" };
  if (phpHasUnresolvedMiddleware(source, from.line - 1)) {
    return { status: "unknown", reason: "路由附近存在未核实的中间件或认证条件" };
  }
  return { status: "supported", reason: `Laravel 路由引用 ${match[1]}::${destination.name}；认证与请求数据仍需分别核验`, received };
}

/** Only a direct call with a parameter carried into the callee body is supported. */
export function verifyDirectCallHop(projectRoot: string, from: PathPoint, to: PathPoint, carrier: string): HopVerification {
  const source = readSource(projectRoot, from);
  const target = readSource(projectRoot, to);
  if (!source || !target || source.language !== target.language) {
    return { status: "unknown", reason: "源码不可读、语言不支持或跨语言调用需要其他验证" };
  }
  const adapter = adapterFor(source.language);
  if (adapter) return adapter.call(projectRoot, source, target, from, to, carrier);
  const destination = definitionAt(target, to.line - 1);
  if (!destination) return { status: "unknown", reason: "下一跳不是可识别的函数定义" };
  const laravel = verifyLaravelRouteRegistration(projectRoot, from, to, source, destination, carrier);
  if (laravel) return laravel;
  const route = verifyRouteRegistration(projectRoot, from, to, source, target, destination, carrier);
  if (route) return route;
  const origin = enclosingDefinition(source, from.line - 1);
  if (!origin) return { status: "unknown", reason: "调用点不在可识别的函数体内" };
  const line = source.codeLines[from.line - 1]!;
  const callSite = origin.endLine === from.line - 1 && definitionAt(source, from.line - 1)
    ? line.slice(origin.headerEnd) : line;
  const argumentsAtCall = callArguments(callSite, destination.name);
  if (!argumentsAtCall) return { status: "unknown", reason: `调用点未直接调用 ${destination.name}` };
  if (!crossFileResolved(projectRoot, from, to, source, target, destination.name, callSite)) {
    return { status: "unknown", reason: "跨文件调用缺少可核对的导入或声明关系" };
  }
  const onLine = new RegExp(`${exactName(destination.name)}\\s*\\(`).exec(callSite);
  const bodyLines = origin.body.split("\n");
  const offset = from.line - 1 - origin.startLine;
  const prefix = [...bodyLines.slice(0, offset), bodyLines[offset]?.slice(0, onLine?.index ?? 0) ?? ""].join("\n");
  if (!onLine || hasGuardBefore(prefix, prefix.length) || hasConditionalSuffix(callSite, onLine.index)) {
    return { status: "unknown", reason: "调用前存在未核实的分支或认证守卫" };
  }
  const exactCarrier = carrier.trim();
  if (!IDENTIFIER.test(exactCarrier) || !origin.params.includes(exactCarrier.split(".")[0]!)) {
    return { status: "unknown", reason: "传递值未对应调用方的可定位参数" };
  }
  const position = argumentsAtCall.findIndex((argument) => argument === exactCarrier);
  if (position < 0 || !destination.params[position]) {
    return { status: "unknown", reason: "调用实参与声明的传递值不一致" };
  }
  const received = destination.params[position]!;
  const use = new RegExp(`\\b[A-Za-z_$][\\w$.]*\\s*\\([^)]*${exactName(received)}[^)]*\\)`);
  const useAt = use.exec(destination.body);
  if (!useAt) {
    return { status: "unknown", reason: "接收方函数体未在调用中使用该参数" };
  }
  if (hasGuardBefore(destination.body, useAt.index) || hasConditionalSuffix(destination.body, useAt.index)) {
    return { status: "unknown", reason: "接收方使用参数前存在未核实的分支或认证守卫" };
  }
  return { status: "supported", reason: `直接调用 ${destination.name}，${exactCarrier} 传入参数 ${received} 并在接收方使用`, received };
}

/** A narrow same-function assignment/use check. It deliberately rejects intervening guards or rewrites. */
export function verifyLocalFlowHop(projectRoot: string, from: PathPoint, to: PathPoint, carrier: string): HopVerification {
  const adapter = adapterFor(languageForFile(from.file)?.verifier ?? "none");
  if (adapter) {
    const source = readSource(projectRoot, from);
    const target = readSource(projectRoot, to);
    return source && target && source.language === target.language
      ? adapter.flow(source, from, to, carrier)
      : { status: "unknown", reason: "源码不可读或跨语言数据流需要其他验证" };
  }
  if (from.file !== to.file || from.line >= to.line || !IDENTIFIER.test(carrier) || carrier.includes(".")) {
    return { status: "unknown", reason: "同函数数据流要求同文件、顺序行号和单一变量名" };
  }
  const source = readSource(projectRoot, from);
  const target = readSource(projectRoot, to);
  if (!source || !target) return { status: "unknown", reason: "源码不可读或语言不支持" };
  const origin = enclosingDefinition(source, from.line - 1);
  const destination = enclosingDefinition(source, to.line - 1);
  if (!origin || !destination || origin.startLine !== destination.startLine) {
    return { status: "unknown", reason: "两端不在同一个可识别函数体内" };
  }
  const name = exactName(carrier);
  const assignment = new RegExp(`(?:^|[;\\s])(?:const|let|var)?\\s*${name}\\s*=(?!=)`);
  const first = source.codeLines[from.line - 1]!;
  const last = source.codeLines[to.line - 1]!;
  const parameterOrigin = definitionAt(source, from.line - 1)?.params.includes(carrier) === true;
  if ((!assignment.test(first) && !parameterOrigin) || !new RegExp(name).test(last)) {
    return { status: "unknown", reason: "起点未接收或赋值给传递变量，或终点未使用同一变量" };
  }
  const between = source.codeLines.slice(from.line, to.line - 1).join("\n");
  if (assignment.test(between) || GUARD.test(between)) {
    return { status: "unknown", reason: "两端之间存在变量重写或未核实的分支守卫" };
  }
  return { status: "supported", reason: `同函数内 ${carrier} 从${parameterOrigin ? "参数" : "赋值点"}传到使用点`, received: carrier };
}

/** A bounded failed-auth branch whose session reaches an unconditional privilege grant. */
export function verifyAuthBypassFlowHop(projectRoot: string, from: PathPoint, to: PathPoint,
  carrier: string, transfer?: TransferDescriptor): HopVerification {
  if (from.file !== to.file || from.line >= to.line || transfer?.product !== "auth-state" ||
      transfer.object !== carrier || transfer.consumption !== "privilege-grant") {
    return { status: "unknown", reason: "认证状态交接缺少会话对象与权限授予方式" };
  }
  const source = readSource(projectRoot, from);
  const target = readSource(projectRoot, to);
  const origin = source && definitionAt(source, from.line - 1);
  const destination = target && enclosingDefinition(target, to.line - 1);
  if (!source || !target || source.language !== "python" || target.language !== "python" ||
      !origin || !destination || origin.startLine !== destination.startLine ||
      !flaskSessionBound(source, origin, carrier)) {
    return { status: "unknown", reason: "认证状态路径未绑定同一处理函数内的 Flask 会话" };
  }
  const effect = verifyTerminalImpact(projectRoot, to, "auth-bypass", carrier);
  return effect.status === "supported"
    ? { status: "supported", reason: `失败认证分支仍将 ${carrier} 送入无条件权限授予`, received: carrier }
    : effect;
}

function phpTopLevelSessionStart(source: SourceFile, beforeLine: number): number | undefined {
  if (source.language !== "php" || source.codeLines.some((line) =>
    /\b(?:session_name|session_id|session_regenerate_id|session_destroy|session_save_path|session_abort|session_reset|session_unset|session_write_close)\s*\(|\bunset\s*\(\s*\$_SESSION\b|\bini_set\s*\(|\$_SESSION\s*=/.test(line))) return undefined;
  const starts = source.codeLines.flatMap((line, index) =>
    index < beforeLine && /^\s*session_start\s*\(\s*\)\s*;\s*$/.test(line) ? [index] : []);
  if (starts.length !== 1) return undefined;
  const index = starts[0]!;
  const before = source.codeLines.slice(0, index).join("\n");
  const depth = [...before].reduce((sum, char) => sum + (char === "{" ? 1 : char === "}" ? -1 : 0), 0);
  return depth === 0 && !PHP_CONTROL_BEFORE.test(before) &&
    !/\b(?:return|exit|die|goto)\s*(?:\(|;|\b)/.test(before) ? index : undefined;
}

/** Bind one literal PHP session key across files; same client session and HTTP reachability remain separate premises. */
export function verifyPhpSessionValueHop(projectRoot: string, from: PathPoint, to: PathPoint,
  carrier: string, transfer?: TransferDescriptor): HopVerification {
  if (from.file === to.file || !/\.php$/i.test(from.file) || !/\.php$/i.test(to.file) ||
      !/^\$[A-Za-z_]\w*$/.test(carrier) || transfer?.product !== "php-session-value" ||
      transfer.consumption !== "session-read" || !/^[A-Za-z_]\w*$/.test(transfer.object) ||
      transfer.trigger?.file !== to.file) {
    return { status: "unknown", reason: "PHP 跨请求会话交接需要不同文件、字面 session key、产物及读取触发点" };
  }
  const source = readSource(projectRoot, from);
  const target = readSource(projectRoot, to);
  if (!source || !target || source.language !== "php" || target.language !== "php") {
    return { status: "unknown", reason: "PHP 会话写入或读取源码不可核验" };
  }
  const writer = enclosingDefinition(source, from.line - 1);
  const reader = enclosingDefinition(target, to.line - 1);
  const write = /^\s*\$_SESSION\s*\[\s*(["'])([A-Za-z_]\w*)\1\s*\]\s*=\s*(\$[A-Za-z_]\w*)\s*;\s*$/.exec(source.lines[from.line - 1] ?? "");
  const read = /^\s*(\$[A-Za-z_]\w*)\s*=\s*\$_SESSION\s*\[\s*(["'])([A-Za-z_]\w*)\2\s*\]\s*;\s*$/.exec(target.lines[to.line - 1] ?? "");
  if (!writer || !reader || !writer.params.includes(carrier) || !write || !read ||
      write[2] !== transfer.object || read[3] !== transfer.object || write[3] !== carrier ||
      !/^\s*\$_SESSION\s*\[/.test(source.codeLines[from.line - 1] ?? "") ||
      !/^\s*\$[A-Za-z_]\w*\s*=\s*\$_SESSION\s*\[/.test(target.codeLines[to.line - 1] ?? "")) {
    return { status: "unknown", reason: "PHP 会话 key、写入参数或读取赋值未能精确对应" };
  }
  const writerStart = phpTopLevelSessionStart(source, writer.startLine);
  const readerStart = phpTopLevelSessionStart(target, reader.startLine);
  if (writerStart === undefined || readerStart === undefined || transfer.trigger.line !== readerStart + 1 ||
      source.lines.filter((line, index) => index !== from.line - 1 &&
        /\$_SESSION\s*\[\s*(["'])([A-Za-z_]\w*)\1\s*\]\s*=/.exec(line)?.[2] === transfer.object &&
        /\$_SESSION\s*\[/.test(source.codeLines[index] ?? "")).length > 0 ||
      target.lines.some((line, index) =>
        /\$_SESSION\s*\[\s*(["'])([A-Za-z_]\w*)\1\s*\]\s*=/.exec(line)?.[2] === transfer.object &&
        /\$_SESSION\s*\[/.test(target.codeLines[index] ?? "")) ||
      hasGuardBefore(sourcePrefix(source, writer, from, 0), Number.MAX_SAFE_INTEGER) ||
      hasGuardBefore(sourcePrefix(target, reader, to, 0), Number.MAX_SAFE_INTEGER) ||
      hasPriorExit(source, writer.startLine, from, 0) || hasPriorExit(target, reader.startLine, to, 0)) {
    return { status: "unknown", reason: "PHP 会话启动、同 key 重写、写读顺序或前置守卫未证实" };
  }
  return { status: "supported", reason: `两端均启动 PHP session，${carrier} 写入 $_SESSION['${transfer.object}'] 并由下一请求读为 ${read[1]}；必须另证同一 session ID、入口认证及最终效果`, received: read[1] };
}

/** Bind an intermediate effect's returned value to the next hop. Each producer form is explicit. */
export function verifyProducedValueHop(projectRoot: string, from: PathPoint, to: PathPoint,
  impact: string, received: string, carrier: string, transfer?: TransferDescriptor): HopVerification {
  if (from.file !== to.file || from.line >= to.line || !transfer || transfer.object !== carrier ||
      transfer.consumption !== "argument" || !/^[A-Za-z_]\w*$/.test(received) ||
      !/^[A-Za-z_]\w*$/.test(carrier)) return { status: "unknown", reason: "返回值交接缺少可绑定的产物变量与消费方式" };
  const source = readSource(projectRoot, from);
  if (!source || source.language !== "python") return { status: "unknown", reason: "该语言的返回值产物规则尚未实现" };
  const raw = source.lines[from.line - 1] ?? "";
  const code = source.codeLines[from.line - 1] ?? "";
  const assignment = new RegExp(`^\\s*${exactName(carrier)}\\s*=\\s*(.*?)\\s*$`).exec(raw);
  if (!assignment || !new RegExp(`^\\s*${exactName(carrier)}\\s*=`).test(code)) {
    return { status: "unknown", reason: "中间能力没有赋值给声明的产物变量" };
  }
  const expression = assignment[1]!;
  const input = exactName(received);
  const scope = enclosingDefinition(source, from.line - 1);
  if (!scope || (impact === "ssrf" && (scope.params.includes("requests") ||
      source.codeLines.slice(scope.startLine, from.line - 1).some((line) =>
        /(?:^|[;\s])requests\s*(?:=|\.get\s*=|\.post\s*=)/.test(line))))) {
    return { status: "unknown", reason: "产物来源模块在函数内被覆盖或函数边界不可识别" };
  }
  const producer = impact === "ssrf" && transfer.product === "response-body"
    ? new RegExp(`^requests\\.(?:get|post)\\(\\s*${input}\\s*\\)\\.text$`)
    : impact === "deserialization" && transfer.product === "deserialized-object"
      ? new RegExp(`^pickle\\.loads\\(\\s*${input}\\s*\\)$`)
      : undefined;
  if (!producer || !producer.test(expression) ||
      (impact === "ssrf" && !source.lines.some((line) => /^\s*import\s+requests\s*$/.test(line)))) {
    return { status: "unknown", reason: `未核实 ${impact} 操作直接产生 ${transfer.product}` };
  }
  if (verifyTerminalImpact(projectRoot, from, impact, received).status !== "supported") {
    return { status: "unknown", reason: "产物来源的中间能力效果未证实" };
  }
  const flow = verifyLocalFlowHop(projectRoot, from, to, carrier);
  return flow.status === "supported"
    ? { status: "supported", reason: `${impact} 的 ${transfer.product} 赋给 ${carrier} 并传到下一跳`, received: carrier }
    : flow;
}

const SCRIPT_SOURCE = /\.(?:js|mjs|cjs|ts|mts|cts)$/i;
const SIMPLE_NAME = /^[A-Za-z_$][\w$]*$/;
const UNKNOWN_HOP = (reason: string): HopVerification => ({ status: "unknown", reason });
const FILE_MUTATION = /\b(?:writeFile(?:Sync)?|appendFile(?:Sync)?|copyFile(?:Sync)?|rename(?:Sync)?|truncate(?:Sync)?|rm(?:Sync)?|unlink(?:Sync)?|createWriteStream|openSync)\b/;

function globalNodeProcess(source: SourceFile): boolean {
  return !source.codeLines.some((line) => /\b(?:const|let|var)\s+process\b|\bfunction\s+\w+\s*\([^)]*\bprocess\b/.test(line));
}

function sourcePrefix(source: SourceFile, scope: Definition, point: PathPoint, offset: number): string {
  return source.codeLines.slice(scope.startLine, point.line - 1).join("\n") + "\n" +
    (source.codeLines[point.line - 1] ?? "").slice(0, offset);
}

function callbackUnshadowed(source: SourceFile, scope: Definition, point: PathPoint, name: string): boolean {
  if (scope.params.includes(name)) return false;
  const prefix = sourcePrefix(source, scope, point, 0);
  return !new RegExp(`(?:^|[;\\s])(?:const|let|var)\\s+${exactName(name)}\\b`).test(prefix) &&
    !new RegExp(`(?:^|[;\\s])${exactName(name)}\\s*=(?!=)`).test(prefix);
}

function directNamedJsImport(projectRoot: string, from: PathPoint, to: PathPoint,
  source: SourceFile, target: SourceFile, name: string, startLine: number): boolean {
  if (from.file === to.file) return true;
  if (!/^\s*export\s+function\s+/.test(target.codeLines[startLine] ?? "")) return false;
  return source.codeLines.some((line, index) => {
    if (!/^\s*import\b/.test(line)) return false;
    const imported = /^\s*import\s*\{\s*([A-Za-z_$][\w$]*)\s*\}\s*from\s*["']([^"']+)["']\s*;?\s*$/.exec(source.lines[index] ?? "");
    if (!imported || imported[1] !== name || !imported[2]!.startsWith(".")) return false;
    const resolved = path.resolve(projectRoot, path.dirname(from.file), imported[2]!);
    const targetPath = path.resolve(projectRoot, to.file);
    return resolved === targetPath || resolved === targetPath.slice(0, -path.extname(targetPath).length);
  });
}

/** A bounded file handoff: synchronous write, identical literal path, actual read and proven order. */
export function verifyStoredFileHop(projectRoot: string, from: PathPoint, to: PathPoint,
  carrier: string, transfer?: TransferDescriptor): HopVerification {
  if (!SCRIPT_SOURCE.test(from.file) || !SCRIPT_SOURCE.test(to.file) || !SIMPLE_NAME.test(carrier) ||
      transfer?.product !== "file-content" || transfer.consumption !== "file-read" || !transfer.object) {
    return UNKNOWN_HOP("文件交接需要 JS/TS、精确路径、产物与消费方式");
  }
  const source = readSource(projectRoot, from);
  const target = readSource(projectRoot, to);
  if (!source || !target || !nodeFsBound(source) || !nodeFsBound(target)) {
    return UNKNOWN_HOP("文件交接源码或 Node fs 绑定不可核验");
  }
  const writer = enclosingDefinition(source, from.line - 1);
  const reader = enclosingDefinition(target, to.line - 1);
  if (!writer || !reader) return UNKNOWN_HOP("写入和读取函数不可定位");
  const writeRaw = source.lines[from.line - 1] ?? "";
  const readRaw = target.lines[to.line - 1] ?? "";
  const write = /\bfs\.writeFileSync\s*\(\s*(["'])([^"']+)\1\s*,\s*([A-Za-z_$][\w$]*)\s*\)/.exec(writeRaw);
  const read = /\b(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*fs\.readFileSync\s*\(\s*(["'])([^"']+)\2\s*,\s*(["'])utf8\4\s*\)/.exec(readRaw);
  if (!write || !read || write[2] !== transfer.object || read[3] !== transfer.object || write[3] !== carrier ||
      !/^fs\.writeFileSync\s*\(/.test((source.codeLines[from.line - 1] ?? "").slice(write.index)) ||
      !/^(?:const|let)\s+[A-Za-z_$][\w$]*\s*=\s*fs\.readFileSync\s*\(/.test(
        (target.codeLines[to.line - 1] ?? "").slice(read.index))) {
    return UNKNOWN_HOP("写入值、持久化路径或实际读取操作未能对应");
  }
  if (hasGuardBefore(sourcePrefix(source, writer, from, write.index), Number.MAX_SAFE_INTEGER) ||
      hasGuardBefore(sourcePrefix(target, reader, to, read.index), Number.MAX_SAFE_INTEGER) ||
      hasPriorExit(source, writer.startLine, from, write.index) ||
      hasPriorExit(target, reader.startLine, to, read.index)) {
    return UNKNOWN_HOP("文件写入或读取前有未核实的守卫");
  }
  if (from.file === to.file && writer.startLine === reader.startLine) {
    const between = source.codeLines.slice(from.line, to.line - 1).join("\n");
    if (transfer.trigger || from.line >= to.line ||
        /\b(?:return|throw|break|continue|await)\b/.test(between) || FILE_MUTATION.test(between)) {
      return UNKNOWN_HOP("同次调用中的写入到读取顺序未证实");
    }
    return { status: "supported", reason: `${carrier} 写入 ${transfer.object} 后在同一函数内读为 ${read[1]}`, received: read[1] };
  }
  const trigger = transfer.trigger;
  if (!trigger || trigger.file !== from.file || trigger.line <= from.line || trigger.line > writer.endLine ||
      !SIMPLE_NAME.test(reader.name)) return UNKNOWN_HOP("跨函数文件消费缺少写入后的明确触发点");
  const scheduleRaw = source.lines[trigger.line - 1] ?? "";
  const scheduleCode = source.codeLines[trigger.line - 1] ?? "";
  const between = source.codeLines.slice(from.line, trigger.line - 1).join("\n");
  // Cross-file scheduling is accepted only for a direct named import/export. A matching
  // function name elsewhere in the repository is not evidence of this callback binding.
  const importedReader = directNamedJsImport(projectRoot, from, to, source, target, reader.name, reader.startLine);
  if (!globalNodeProcess(source) || !callbackUnshadowed(source, writer, trigger, reader.name) ||
      !importedReader ||
      !new RegExp(`^\\s*process\\.nextTick\\s*\\(\\s*${exactName(reader.name)}\\s*\\)\\s*;?\\s*$`).test(scheduleRaw) ||
      !/^\s*process\.nextTick\s*\(/.test(scheduleCode) ||
      target.codeLines.filter((line) => new RegExp(`\\bfunction\\s+${exactName(reader.name)}\\s*\\(`).test(line)).length !== 1 ||
      /\b(?:if|switch|while|for|return|throw|await)\b/.test(between) || FILE_MUTATION.test(between)) {
    return UNKNOWN_HOP("写入后触发的消费者函数或顺序未证实");
  }
  return { status: "supported", reason: `${carrier} 同步写入 ${transfer.object}，随后 nextTick 调用${from.file === to.file ? "" : "导入的"}读取函数 ${reader.name}`, received: read[1] };
}

/** A concrete later-event handoff through Node's nextTick callback argument. */
export function verifyDeferredCallHop(projectRoot: string, from: PathPoint, to: PathPoint,
  carrier: string, transfer?: TransferDescriptor): HopVerification {
  if (!SCRIPT_SOURCE.test(from.file) || !SCRIPT_SOURCE.test(to.file) || !SIMPLE_NAME.test(carrier) ||
      transfer?.product !== "callback-argument" || transfer.consumption !== "handler-parameter") {
    return UNKNOWN_HOP("事件交接需要可定位的回调参数和消费者");
  }
  const source = readSource(projectRoot, from);
  const target = readSource(projectRoot, to);
  if (!source || !target) return UNKNOWN_HOP("事件交接源码不可读");
  const caller = enclosingDefinition(source, from.line - 1);
  const callee = definitionAt(target, to.line - 1);
  if (!caller || !callee || !caller.params.includes(carrier) || callee.name !== transfer.object || !callee.params[0]) {
    return UNKNOWN_HOP("回调函数或传递参数未绑定");
  }
  const raw = source.lines[from.line - 1] ?? "";
  const code = source.codeLines[from.line - 1] ?? "";
  const call = new RegExp(`^\\s*process\\.nextTick\\s*\\(\\s*${exactName(callee.name)}\\s*,\\s*${exactName(carrier)}\\s*\\)\\s*;?\\s*$`).exec(raw);
  if (!globalNodeProcess(source) || !callbackUnshadowed(source, caller, from, callee.name) ||
      !directNamedJsImport(projectRoot, from, to, source, target, callee.name, callee.startLine) ||
      !call || !/^\s*process\.nextTick\s*\(/.test(code) ||
      target.codeLines.filter((line) => new RegExp(`\\bfunction\\s+${exactName(callee.name)}\\s*\\(`).test(line)).length !== 1 ||
      hasGuardBefore(sourcePrefix(source, caller, from, 0), Number.MAX_SAFE_INTEGER) ||
      hasPriorExit(source, caller.startLine, from, 0)) {
    return UNKNOWN_HOP("nextTick 调度或调用前守卫未证实");
  }
  return { status: "supported", reason: `${carrier} 经 nextTick 交给${from.file === to.file ? "" : "导入的"} ${callee.name} 的参数 ${callee.params[0]}`, received: callee.params[0] };
}

/** Check known terminal capabilities against the actual callee body and received parameter. */
export function verifyTerminalImpact(projectRoot: string, point: PathPoint, impact: string, received: string): HopVerification {
  const source = readSource(projectRoot, point);
  const adapter = source && adapterFor(source.language);
  if (source && adapter) return adapter.terminal(source, point, impact, received, projectRoot);
  const definition = source && definitionAt(source, point.line - 1);
  const enclosing = source && (definition ?? enclosingDefinition(source, point.line - 1));
  if (!source || !enclosing || (definition && !definition.params.includes(received))) {
    return { status: "unknown", reason: "终点函数或接收参数不可识别" };
  }
  if (impact === "auth-bypass") {
    if (source.language !== "python" || !flaskSessionBound(source, enclosing, received) || point.line < 4) {
      return { status: "unknown", reason: "认证绕过效果需要可定位的 Flask 会话和失败分支" };
    }
    const guard = source.lines[point.line - 3] ?? "";
    const skipped = source.lines[point.line - 2] ?? "";
    const granted = source.lines[point.line - 1] ?? "";
    const guardMatch = new RegExp(`^(\\s*)if\\s+not\\s+${exactName(received)}\\.get\\(\\s*["']authenticated["']\\s*\\)\\s*:\\s*$`).exec(guard);
    const grantMatch = new RegExp(`^(\\s*)${exactName(received)}\\[\\s*["']is_admin["']\\s*\\]\\s*=\\s*True\\s*$`).exec(granted);
    const skippedIndent = /^\s*/.exec(skipped)?.[0].length ?? 0;
    if (!guardMatch || !grantMatch || guardMatch[1] !== grantMatch[1] ||
        !/^\s*pass\s*$/.test(skipped) || skippedIndent <= guardMatch[1]!.length ||
        source.codeLines.slice(enclosing.startLine + 1, point.line - 3).some((line) => line.trim()) ||
        !new RegExp(`^\\s*if\\s+not\\s+${exactName(received)}\\.get\\(`).test(source.codeLines[point.line - 3] ?? "") ||
        !new RegExp(`^\\s*${exactName(received)}\\s*\\[`).test(source.codeLines[point.line - 1] ?? "")) {
      return { status: "unknown", reason: "未证明认证失败后仍无条件授予管理权限" };
    }
    return { status: "supported", reason: `${received} 的认证失败分支只执行 pass，随后无条件设置 is_admin=True` };
  }
  if (hasEffectRule(impact)) {
    const effect = matchEffect(source, point, impact, received);
    if (!effect) return { status: "unknown", reason: `终点未显示 ${received} 进入已执行的 ${impact} 操作` };
    const prefix = source.codeLines.slice(enclosing.startLine, point.line - 1).join("\n") + "\n" +
      (source.codeLines[point.line - 1] ?? "").slice(0, effect.at);
    if (hasGuardBefore(prefix, prefix.length) || hasPriorExit(source, enclosing.startLine, point, effect.at) ||
        hasConditionalSuffix(source.codeLines[point.line - 1] ?? "", effect.at)) {
      return { status: "unknown", reason: "终点操作前存在未核实的守卫" };
    }
    return { status: "supported", reason: effect.reason };
  }
  const rce = "(?:(?<![\\w.])(?:system|popen|exec|eval|spawn|execFile|shell_exec|passthru|proc_open|ProcessBuilder|runInNewContext)|(?:os\\.system|child_process\\.(?:exec|spawn|execFile)|subprocess\\.(?:run|Popen|call)|vm\\.runInNewContext))";
  const ssrf = "(?:fetch|http_get|urlopen|curl_exec|openConnection|requests\\.(?:get|post|request)|axios\\.(?:get|post|request)|http\\.(?:Get|Post)|client\\.Do)";
  const pattern = impact === "ssrf" ? ssrf : impact === "rce" || impact.startsWith("rce-") ? rce : undefined;
  if (!pattern) return { status: "unknown", reason: `该目标类型尚无独立终点规则：${impact}` };
  const sink = new RegExp(`\\b${pattern}\\s*\\([^)]*${exactName(received)}[^)]*\\)`, "i");
  const body = definition?.body ?? source.codeLines[point.line - 1]!;
  if (!sink.test(body)) {
    return { status: "unknown", reason: `终点未显示 ${received} 进入 ${impact} 类操作` };
  }
  const at = sink.exec(body)!.index;
  const prefix = definition?.body ?? source.codeLines.slice(enclosing.startLine, point.line - 1).join("\n");
  if (hasGuardBefore(prefix, definition ? at : prefix.length) ||
      (!definition && hasGuardBefore(body, at)) || hasConditionalSuffix(body, at)) {
    return { status: "unknown", reason: "目标操作前存在未核实的分支或认证守卫" };
  }
  return { status: "supported", reason: `${received} 进入 ${impact} 类操作` };
}
