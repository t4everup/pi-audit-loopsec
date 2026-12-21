/** Bounded Kotlin, Ruby and Rust checks. Unknown is required for unresolved binding or guards. */
import * as path from "node:path";
import type { HopVerification, PathPoint, SourceFile } from "./pathVerifier.js";
import type { VerificationAdapter } from "./structuredAdapters.js";
import { hasEffectRule, hasPriorExit, matchEffect } from "./terminalEffects.js";
import { kotlinHttp4kCall, kotlinHttp4kEntry, kotlinHttp4kFlow, kotlinHttp4kTerminal,
  rubyClassCall, rubyRailsRouteCall, rubyRailsRouteEntry, rubyRailsTerminal, rustShellTerminal } from "./languagePaths.js";

type Language = "kotlin" | "ruby" | "rust";
interface Scope { name: string; params: string[]; start: number; end: number; kind: "function" | "route" }
const NAME = /^[A-Za-z_]\w*$/;
const GUARD = /\b(?:if|elsif|unless|case|when|match|switch|for|while|loop|catch|rescue|authorize|authenticate|requireAuth|hasRole)\b|&&|\|\||\?/i;
const UNKNOWN = (reason: string): HopVerification => ({ status: "unknown", reason });
const escape = (value: string): string => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const exact = (value: string): string => `(?<![\w$])${escape(value)}(?![\w$])`;
const sameFile = (root: string, from: PathPoint, to: PathPoint): boolean =>
  path.resolve(root, from.file) === path.resolve(root, to.file);
const unguarded = (source: SourceFile, scope: Scope, point: PathPoint, offset: number): boolean => {
  const prefix = source.codeLines.slice(scope.start, point.line - 1).join("\n") + "\n" +
    (source.codeLines[point.line - 1] ?? "").slice(0, offset);
  return !GUARD.test(prefix) && !/\b(?:before|middleware|authorize|authenticate)\b/i.test(prefix);
};

function braceScopeAt(source: SourceFile, index: number, language: "kotlin" | "rust"): Scope | undefined {
  const line = source.codeLines[index] ?? "";
  const header = language === "kotlin"
    ? /^\s*(?:(?:private|public|internal|suspend|override)\s+)*fun\s+([A-Za-z_]\w*)\s*\(([^()]*)\)[^{]*\{/.exec(line)
    : /^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)\s*\(([^()]*)\)[^{]*\{/.exec(line);
  if (!header || !header[0].endsWith("{")) return undefined;
  const params = header[2]!.trim() ? header[2]!.split(",").map((item) =>
    /^\s*(?:mut\s+)?([A-Za-z_]\w*)\s*:/.exec(item)?.[1] ?? "") : [];
  if (params.includes("")) return undefined;
  let depth = 1;
  for (let cursor = index; cursor < Math.min(source.codeLines.length, index + 300); cursor++) {
    const code = cursor === index ? source.codeLines[cursor]!.slice(header[0].length) : source.codeLines[cursor]!;
    for (const char of code) {
      if (char === "{") depth++;
      else if (char === "}") depth--;
      if (depth === 0) return { name: header[1]!, params, start: index, end: cursor, kind: "function" };
    }
  }
  return undefined;
}

function rubyScopeAt(source: SourceFile, index: number): Scope | undefined {
  const line = source.codeLines[index] ?? "";
  const method = /^\s*def\s+([A-Za-z_]\w*)\s*\(([^()]*)\)\s*$/.exec(line);
  const route = /^\s*(?:get|post|put|patch|delete)\s+\s*do\s*$/.test(line) &&
    /^\s*(?:get|post|put|patch|delete)\s+['"]\/[^'"]*['"]\s+do\s*$/.test(source.lines[index] ?? "");
  if (!method && !route) return undefined;
  const params = method?.[2]?.trim() ? method[2].split(",").map((item) => item.trim()) : [];
  if (params.some((item) => !NAME.test(item))) return undefined;
  let depth = 1;
  for (let cursor = index + 1; cursor < Math.min(source.codeLines.length, index + 300); cursor++) {
    const code = source.codeLines[cursor]!.trim();
    if (/^(?:def|class|module|if|unless|case|begin|while|until|for)\b/.test(code) || /\bdo\s*(?:\|[^|]*\|)?\s*$/.test(code)) depth++;
    if (/^end\b/.test(code)) depth--;
    if (depth === 0) return { name: method?.[1] ?? "<route>", params, start: index, end: cursor,
      kind: method ? "function" : "route" };
  }
  return undefined;
}

function rubyTopLevelAt(source: SourceFile, index: number): boolean {
  let depth = 0;
  for (const code of source.codeLines.slice(0, index)) {
    const line = code.trim();
    if (/^(?:def|class|module|if|unless|case|begin|while|until|for)\b/.test(line) ||
        /\bdo\s*(?:\|[^|]*\|)?\s*$/.test(line)) depth++;
    if (/^end\b/.test(line)) depth--;
    if (depth < 0) return false;
  }
  return depth === 0;
}

function scopeAt(source: SourceFile, index: number, language: Language): Scope | undefined {
  return language === "ruby" ? rubyScopeAt(source, index) : braceScopeAt(source, index, language);
}

function enclosing(source: SourceFile, index: number, language: Language): Scope | undefined {
  for (let cursor = index; cursor >= Math.max(0, index - 300); cursor--) {
    const scope = scopeAt(source, cursor, language);
    if (scope && scope.end >= index) return scope;
  }
  return undefined;
}

function directArgs(line: string, name: string): string[] | undefined {
  const match = new RegExp(String.raw`${exact(name)}\s*\(([^()]*)\)`).exec(line);
  return match?.[1]?.trim() ? match[1].split(",").map((item) => item.trim()) : match ? [] : undefined;
}

function uniqueFunction(source: SourceFile, name: string, language: Language): boolean {
  return source.codeLines.filter((line) => language === "ruby"
    ? new RegExp(String.raw`^\s*def\s+${exact(name)}\s*\(`).test(line)
    : new RegExp(String.raw`^\s*(?:(?:private|public|internal|suspend|override|pub|async)\s+)*${language === "kotlin" ? "fun" : "fn"}\s+${exact(name)}\s*\(`).test(line)).length === 1;
}

function basicCall(root: string, source: SourceFile, target: SourceFile, from: PathPoint, to: PathPoint,
  carrier: string, language: Language): HopVerification {
  if (!sameFile(root, from, to)) return UNKNOWN(`${language} 跨文件绑定需要专项核验`);
  if ((language === "kotlin" && source.codeLines.filter((line) => /\bclass\s+[A-Za-z_]\w*/.test(line)).length !== 1) ||
      (language === "ruby" && source.codeLines.some((line) => /^\s*(?:class|module)\b/.test(line))) ||
      (language === "rust" && source.codeLines.some((line) => /^\s*(?:mod|impl|trait)\b/.test(line)))) {
    return UNKNOWN("函数所属类或模块未能唯一确定");
  }
  const destination = scopeAt(target, to.line - 1, language);
  const origin = enclosing(source, from.line - 1, language);
  if (!destination || destination.kind !== "function" || !origin || !uniqueFunction(target, destination.name, language)) {
    return UNKNOWN("调用方或唯一目标函数不可定位");
  }
  const line = source.codeLines[from.line - 1] ?? "";
  const args = directArgs(line, destination.name);
  if (!args || /(?:\.|::)\s*$/.test(line.slice(0, line.indexOf(destination.name)))) {
    return UNKNOWN("调用点未直接绑定目标函数");
  }
  const permittedCarrier = language === "ruby" && origin.kind === "route" && /^params\[:[A-Za-z_]\w*\]$/.test(carrier);
  if (!permittedCarrier && (!NAME.test(carrier) || !origin.params.includes(carrier))) {
    return UNKNOWN("传递值不是调用方的可定位参数");
  }
  const position = args.findIndex((item) => item === carrier);
  const received = destination.params[position];
  if (position < 0 || !received) return UNKNOWN("调用实参与接收参数不匹配");
  const at = line.indexOf(destination.name);
  if (at < 0 || !unguarded(source, origin, from, at) ||
      (language === "ruby" && /\)\s*(?:if|unless)\b/.test(line.slice(at)))) return UNKNOWN("调用前有未核实的守卫");
  const beforeCall = source.codeLines.slice(origin.start + 1, from.line - 1).join("\n") + "\n" + line.slice(0, at);
  if (new RegExp(String.raw`(?:^|[;\s])(?:val\s+|var\s+|let\s+(?:mut\s+)?)?${exact(carrier)}\s*=(?!=)`).test(beforeCall)) {
    return UNKNOWN("调用方参数在调用前被重写");
  }
  const body = target.codeLines.slice(destination.start + 1, destination.end + 1).join("\n");
  const use = new RegExp(String.raw`\b[A-Za-z_]\w*(?:(?:\.|::)[A-Za-z_]\w*)*\s*\([^)]*${exact(received)}[^)]*\)`);
  const usedAt = use.exec(body)?.index;
  if (usedAt === undefined || GUARD.test(body.slice(0, usedAt))) return UNKNOWN("接收值未直接使用或使用前有未核实的守卫");
  return { status: "supported", reason: `${language} 直接调用 ${destination.name}，${carrier} 进入 ${received}`, received };
}

function basicFlow(source: SourceFile, from: PathPoint, to: PathPoint, carrier: string, language: Language): HopVerification {
  if (from.file !== to.file || from.line >= to.line || !NAME.test(carrier)) return UNKNOWN("局部数据流要求同文件顺序行与单一变量名");
  const start = enclosing(source, from.line - 1, language);
  const end = enclosing(source, to.line - 1, language);
  if (!start || !end || start.start !== end.start) return UNKNOWN("数据流两端不在同一函数或路由块内");
  const first = source.codeLines[from.line - 1] ?? "";
  const last = source.codeLines[to.line - 1] ?? "";
  const assignment = language === "kotlin"
    ? new RegExp(String.raw`(?:^|[;\s])(?:val|var)\s+${exact(carrier)}\s*=(?!=)`)
    : language === "rust" ? new RegExp(String.raw`(?:^|[;\s])let\s+(?:mut\s+)?${exact(carrier)}\s*=(?!=)`)
      : new RegExp(String.raw`(?:^|[;\s])${exact(carrier)}\s*=(?!=)`);
  const parameter = start.start === from.line - 1 && start.params.includes(carrier);
  if ((!parameter && !assignment.test(first)) || !new RegExp(exact(carrier)).test(last)) return UNKNOWN("起点赋值或终点使用未证实");
  if (!parameter) {
    const rhs = first.slice(first.indexOf("=") + 1).trim().replace(/;\s*$/, "");
    const requestParam = language === "ruby" && start.kind === "route" && /^params\[:[A-Za-z_]\w*\]$/.test(rhs);
    if (!start.params.includes(rhs) && !requestParam) return UNKNOWN("赋值来源不是可定位的请求参数或函数参数");
  }
  const between = source.codeLines.slice(from.line, to.line - 1).join("\n");
  const rewrite = new RegExp(String.raw`(?:^|[;\s])(?:val\s+|var\s+|let\s+(?:mut\s+)?)?${exact(carrier)}\s*=(?!=)`);
  if (rewrite.test(between) || GUARD.test(between)) return UNKNOWN("变量被重写或存在未核实的守卫");
  return { status: "supported", reason: `${language} 同作用域变量 ${carrier} 传到使用点`, received: carrier };
}

function terminal(source: SourceFile, point: PathPoint, impact: string, received: string, language: Language): HopVerification {
  if (!NAME.test(received)) return UNKNOWN("终点接收值必须是单一变量");
  if (language === "kotlin") {
    const structural = kotlinHttp4kTerminal(source, point, impact, received);
    if (structural) return structural;
  }
  if (language === "rust" && (impact === "rce" || impact.startsWith("rce-"))) {
    const structural = rustShellTerminal(source, point, received);
    if (structural) return structural;
  }
  const scope = enclosing(source, point.line - 1, language);
  if (!scope) return UNKNOWN("终点不在可识别函数或路由块内");
  if (language === "kotlin" && /@(?:PreAuthorize|Secured|RolesAllowed|DenyAll|RequiresPermission)\b/.test(
    source.codeLines.slice(Math.max(0, scope.start - 5), scope.start).join("\n"))) return UNKNOWN("终点方法有未核实的权限注解");
  if (hasEffectRule(impact)) {
    const effect = matchEffect(source, point, impact, received);
    return effect && unguarded(source, scope, point, effect.at) &&
      !hasPriorExit(source, scope.start, point, effect.at)
      ? { status: "supported", reason: effect.reason } : UNKNOWN(`未确认 ${received} 进入 ${impact} 的 ${language} 实际操作`);
  }
  const code = source.codeLines[point.line - 1] ?? "";
  const name = exact(received);
  const rce = language === "kotlin"
    ? new RegExp(String.raw`java\.lang\.Runtime\.getRuntime\(\)\.exec\(\s*${name}\s*\)|java\.lang\.ProcessBuilder\(\s*${name}\s*\)\.start\(\)`)
    : language === "rust" ? new RegExp(String.raw`std::process::Command::new\(\s*${name}\s*\)\.(?:status|output|spawn)\(\)`)
      : new RegExp(String.raw`Kernel\.system\(\s*${name}\s*\)`);
  const ssrf = language === "kotlin"
    ? new RegExp(String.raw`java\.net\.URL\(\s*${name}\s*\)\.openConnection\(\)\.(?:connect|getInputStream)\(\)`)
    : language === "rust" ? new RegExp(String.raw`reqwest::get\(\s*${name}\s*\)\.await`)
      : new RegExp(String.raw`Net::HTTP\.get\(\s*URI\.parse\(\s*${name}\s*\)\s*\)`);
  const pattern = impact === "ssrf" ? ssrf : impact === "rce" || impact.startsWith("rce-") ? rce : undefined;
  if (!pattern) return UNKNOWN(`未实现 ${impact} 的 ${language} 终点规则`);
  const found = pattern.exec(code);
  if (!found || !unguarded(source, scope, point, found.index) ||
      (language === "ruby" && /\)\s*(?:if|unless)\b/.test(code.slice(found.index)))) {
    return UNKNOWN(`未确认 ${received} 无守卫地进入 ${impact} 终点`);
  }
  if (language === "ruby" && impact === "ssrf" &&
      (!source.lines.some((line) => /^\s*require\s+['"]net\/http['"]/.test(line)) ||
       !source.lines.some((line) => /^\s*require\s+['"]uri['"]/.test(line)))) return UNKNOWN("Ruby HTTP 和 URI 导入未核实");
  return { status: "supported", reason: `${received} 进入 ${language} 的实际 ${impact} 操作` };
}

/** Bind a module-qualified Axum route to a single local `mod` and Form handler. */
function axumModuleRoute(root: string, source: SourceFile, target: SourceFile,
  from: PathPoint, to: PathPoint, carrier: string): HopVerification | undefined {
  const raw = source.lines[from.line - 1] ?? "";
  const code = source.codeLines[from.line - 1] ?? "";
  if (!/^\s*\.route\s*\(/.test(code)) return undefined;
  const route = /^\s*\.route\s*\(\s*"\/[^"\n]*"\s*,\s*(get|post|put|patch|delete)\s*\(\s*([A-Za-z_]\w*)::([A-Za-z_]\w*)\s*\)\s*\)\s*,?\s*$/.exec(raw);
  if (!route || !/^\s*\.route\s*\(/.test(code) || !NAME.test(carrier)) return UNKNOWN("Axum 路由形态或载体不可绑定");
  const verb = route[1]!;
  const module = route[2]!;
  const handler = route[3]!;
  if (path.resolve(root, to.file) !== path.resolve(root, path.dirname(from.file), `${module}.rs`) ||
      source.codeLines.filter((line) => new RegExp(String.raw`^\s*mod\s+${exact(module)}\s*;\s*$`).test(line)).length !== 1) {
    return UNKNOWN("Axum 处理函数缺少唯一的本地模块声明");
  }
  const prior = source.codeLines.slice(Math.max(0, from.line - 45), from.line - 1);
  const router = prior.findLastIndex((line) => /\blet\s+[A-Za-z_]\w*\s*=\s*Router::new\s*\(\s*\)/.test(line));
  const importAt = source.codeLines.findIndex((line) => /^\s*use\s+axum::\s*\{/.test(line));
  const imported = importAt < 0 ? "" : source.lines.slice(importAt, importAt + 8).join("\n");
  const verbImported = new RegExp(`routing\\s*::\\s*(?:\\{[^}]*\\b${verb}\\b|${verb}\\b)`).test(imported);
  if (router < 0 || !verbImported || !/\bRouter\b/.test(imported) ||
      source.codeLines.some((line) => new RegExp(`^\\s*(?:fn|let|const)\\s+${exact(verb)}\\b`).test(line)) ||
      prior.slice(router + 1).some((line) => line.trim() && !/^\s*\.route\s*\(/.test(line))) {
    return UNKNOWN("Axum 路由链或前置层无法排除额外包装");
  }
  const signature = target.codeLines[to.line - 1] ?? "";
  const form = new RegExp(String.raw`^\s*pub\s+async\s+fn\s+${exact(handler)}\s*\(\s*Form\s*\(\s*${exact(carrier)}\s*\)\s*:\s*Form\s*<\s*[A-Za-z_]\w*\s*>\s*\)[^{]*\{\s*$`);
  if (!form.test(signature) || !target.codeLines.some((line) => /^\s*use\s+axum::extract::Form\s*;\s*$/.test(line)) ||
      target.codeLines.filter((line) => new RegExp(String.raw`^\s*pub\s+async\s+fn\s+${exact(handler)}\s*\(`).test(line)).length !== 1) {
    return UNKNOWN("Axum 处理函数签名或 Form 提取器无法唯一绑定");
  }
  let depth = 1;
  const body: string[] = [];
  for (let index = to.line; index < Math.min(target.codeLines.length, to.line + 80); index++) {
    const line = target.codeLines[index]!;
    for (const char of line) {
      if (char === "{") depth++;
      else if (char === "}") depth--;
    }
    if (depth <= 0) break;
    body.push(line);
  }
  const use = new RegExp(String.raw`${exact(carrier)}\.[A-Za-z_]\w*`).exec(body.join("\n"));
  if (depth !== 0 || !use || GUARD.test(body.join("\n").slice(0, use.index)) ||
      /(?:^|[;{}\n])\s*(?:return|break|continue)\b/.test(body.join("\n").slice(0, use.index))) {
    return UNKNOWN("Form 参数在处理函数中的直接使用或守卫无法确认");
  }
  return { status: "supported", reason: `Axum 路由经 mod ${module} 绑定 ${handler}；Form 参数 ${carrier} 在函数体直接使用`, received: carrier };
}

export const kotlinAdapter: VerificationAdapter = {
  entry(source, point) {
    const structural = kotlinHttp4kEntry(source, point);
    if (structural) return structural;
    const index = point.line - 1;
    const scope = enclosing(source, index, "kotlin");
    const annotations = source.codeLines.slice(Math.max(0, index - 5), index);
    const mapping = annotations.findLastIndex((line) => /@(?:Get|Post|Put|Patch|Delete|Request)Mapping\s*\(/.test(line));
    if (!scope || scope.kind !== "function" ||
        !source.codeLines.some((line) => /@RestController\b/.test(line)) ||
        source.codeLines.filter((line) => /\bclass\s+[A-Za-z_]\w*/.test(line)).length !== 1 ||
        mapping < 0 || annotations.slice(mapping + 1).some((line) => line.trim() && !/^\s*@/.test(line))) {
      return UNKNOWN("Kotlin Spring 入口缺少唯一控制器或直接绑定的映射");
    }
    return { status: "supported", reason: "Kotlin Spring 映射可定位；认证边界需独立核验" };
  },
  call(root, source, target, from, to, carrier) {
    if (sameFile(root, from, to)) {
      const structural = kotlinHttp4kCall(source, target, from, to, carrier);
      if (structural) return structural;
    }
    const route = source.codeLines[from.line - 1] ?? "";
    if (/^\s*@(Get|Post|Put|Patch|Delete|Request)Mapping\s*\(/.test(route)) {
      const destination = scopeAt(target, to.line - 1, "kotlin");
      if (this.entry(source, to).status !== "supported" || !sameFile(root, from, to) || !destination ||
          to.line <= from.line || to.line - from.line > 5 || !destination.params.includes(carrier) ||
          source.codeLines.slice(from.line, to.line - 1).some((line) => line.trim() && !/^\s*@/.test(line))) {
        return UNKNOWN("Kotlin 映射没有直接绑定目标方法和参数");
      }
      return { status: "supported", reason: `Kotlin 映射直接绑定 ${destination.name}`, received: carrier };
    }
    return basicCall(root, source, target, from, to, carrier, "kotlin");
  },
  flow(source, from, to, carrier) {
    return kotlinHttp4kFlow(source, from, to, carrier) ?? basicFlow(source, from, to, carrier, "kotlin");
  },
  terminal(source, point, impact, received) { return terminal(source, point, impact, received, "kotlin"); },
};

export const rubyAdapter: VerificationAdapter = {
  entry(source, point) {
    const rails = rubyRailsRouteEntry(source, point);
    if (rails) return rails;
    const index = point.line - 1;
    if (!rubyScopeAt(source, index) || !rubyTopLevelAt(source, index) ||
        !/^\s*(?:get|post|put|patch|delete)\s+['"]\/[^'"]*['"]\s+do\s*$/.test(source.lines[index] ?? "") ||
        !source.lines.some((line) => /^\s*require\s+['"]sinatra['"]\s*$/.test(line))) {
      return UNKNOWN("Ruby 入口需要简单 Sinatra 路由");
    }
    return { status: "supported", reason: "Ruby Sinatra 直接路由块可定位；认证和部署需独立核验" };
  },
  call(root, source, target, from, to, carrier) {
    const rails = rubyRailsRouteCall(source, target, from, to, carrier);
    if (rails) return rails;
    const classCall = rubyClassCall(root, source, target, from, to, carrier);
    if (classCall) return classCall;
    return basicCall(root, source, target, from, to, carrier, "ruby");
  },
  flow(source, from, to, carrier) {
    if (/^params\[:[A-Za-z_]\w*\]$/.test(carrier) && from.file === to.file && from.line < to.line &&
        this.entry(source, from).status === "supported") {
      const route = rubyScopeAt(source, from.line - 1);
      const line = source.codeLines[to.line - 1] ?? "";
      if (route?.kind === "route" && route.end >= to.line - 1 &&
          new RegExp(exact(carrier)).test(line) && unguarded(source, route, to, line.indexOf(carrier))) {
        return { status: "supported", reason: `Ruby 路由参数 ${carrier} 进入同一处理块`, received: carrier };
      }
      return UNKNOWN("Ruby 路由参数到使用点有未核实的守卫或作用域变化");
    }
    return basicFlow(source, from, to, carrier, "ruby");
  },
  terminal(source, point, impact, received, root) {
    const rails = rubyRailsTerminal(root, source, point, impact, received);
    return rails ?? terminal(source, point, impact, received, "ruby");
  },
};

export const rustAdapter: VerificationAdapter = {
  entry(source, point) {
    const raw = source.lines[point.line - 1] ?? "";
    const code = source.codeLines[point.line - 1] ?? "";
    const scope = enclosing(source, point.line - 1, "rust");
    if (/^\s*\.route\s*\(/.test(code)) {
      const route = /^\s*\.route\s*\(\s*"\/[^"\n]*"\s*,\s*(?:get|post|put|patch|delete)\s*\(\s*(?:[A-Za-z_]\w*::)?[A-Za-z_]\w*\s*\)\s*\)\s*[,;]?\s*$/.test(raw);
      const prior = source.codeLines.slice(Math.max(0, point.line - 46), point.line - 1);
      const router = prior.findLastIndex((line) => /\blet\s+[A-Za-z_]\w*\s*=\s*(?:axum::)?Router::new\s*\(\s*\)/.test(line));
      if (route && scope && router >= 0 && !source.codeLines.some((line) => /#\s*\[\s*cfg\b/.test(line)) &&
          prior.slice(router + 1).every((line) => !line.trim() || /^\s*\.route\s*\(/.test(line))) {
        return { status: "supported", reason: "Axum Router::new 的直接 .route 注册链可定位；layer 与认证仍需独立核验" };
      }
      return UNKNOWN("Rust Axum 链式路由注册无法唯一绑定到 Router::new");
    }
    if (!/\baxum::Router::new\(\)\.route\s*\(/.test(code) ||
        !/\baxum::Router::new\(\)\.route\s*\(\s*"\/[^\"]*"\s*,\s*axum::routing::(?:get|post|put|patch|delete)\([A-Za-z_]\w*\)\s*\)/.test(raw) ||
        !scope || source.codeLines.some((line) => /#\s*\[\s*cfg\b/.test(line)) ||
        !unguarded(source, scope, point, code.indexOf("axum::Router"))) {
      return UNKNOWN("Rust axum 入口需要无条件的直接路由注册");
    }
    return { status: "supported", reason: "Rust axum 直接路由注册可定位；中间件和部署需独立核验" };
  },
  call(root, source, target, from, to, carrier) {
    const moduleRoute = axumModuleRoute(root, source, target, from, to, carrier);
    if (moduleRoute) return moduleRoute;
    const raw = source.lines[from.line - 1] ?? "";
    if (/\baxum::Router::new\(\)\.route\s*\(/.test(source.codeLines[from.line - 1] ?? "")) {
      const handler = /axum::routing::(?:get|post|put|patch|delete)\(([A-Za-z_]\w*)\)/.exec(raw)?.[1];
      const destination = scopeAt(target, to.line - 1, "rust");
      if (this.entry(source, from).status !== "supported" || !sameFile(root, from, to) || !destination ||
          handler !== destination.name || !destination.params.includes(carrier) || !uniqueFunction(target, handler, "rust")) {
        return UNKNOWN("Rust 路由处理函数或参数未直接绑定");
      }
      return { status: "supported", reason: `Rust axum 路由直接引用 ${handler}`, received: carrier };
    }
    return basicCall(root, source, target, from, to, carrier, "rust");
  },
  flow(source, from, to, carrier) { return basicFlow(source, from, to, carrier, "rust"); },
  terminal(source, point, impact, received) { return terminal(source, point, impact, received, "rust"); },
};
