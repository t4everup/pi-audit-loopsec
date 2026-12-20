/** Narrow, source-checked adapters. A syntax match is never a proof of an indirect edge. */
import * as path from "node:path";
import type { HopVerification, PathPoint, SourceFile } from "./pathVerifier.js";
import { kotlinAdapter, rubyAdapter, rustAdapter } from "./additionalAdapters.js";
import { hasEffectRule, hasPriorExit, matchEffect } from "./terminalEffects.js";

export interface VerificationAdapter {
  entry(source: SourceFile, point: PathPoint): HopVerification;
  call(projectRoot: string, source: SourceFile, target: SourceFile,
    from: PathPoint, to: PathPoint, carrier: string): HopVerification;
  flow(source: SourceFile, from: PathPoint, to: PathPoint, carrier: string): HopVerification;
  terminal(source: SourceFile, point: PathPoint, impact: string, received: string, projectRoot?: string): HopVerification;
}

interface Definition { name: string; params: string[]; start: number; end: number; body: string }
const NAME = /^[A-Za-z_]\w*$/;
const GUARD = /\b(?:if|switch|for|while|catch)\b|\b(?:authorize|authenticate|isAuthenticated|hasRole)\s*\(|\b(?:PreAuthorize|Secured|RolesAllowed|DenyAll|RequiresPermission)\b|&&|\|\||\?/i;
const JAVA_AUTH_ANNOTATION = /@(?:PreAuthorize|PostAuthorize|Secured|RolesAllowed|DenyAll|RequiresPermission)\b/;
const CSHARP_AUTH_ATTRIBUTE = /\[(?:Authorize|RequiresAuthorization)\b/;
const UNKNOWN = (reason: string): HopVerification => ({ status: "unknown", reason });
const exact = (name: string): string => `(?<![\\w$])${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\w$])`;

function argumentsOf(line: string, name: string): string[] | undefined {
  const match = new RegExp(`${exact(name)}\\s*\\(`).exec(line);
  if (!match) return undefined;
  const result: string[] = [];
  let depth = 1;
  let start = match.index + match[0].length;
  for (let index = start; index < line.length; index++) {
    const char = line[index];
    if (char === "(") depth++;
    else if (char === ")") {
      depth--;
      if (depth === 0) {
        const last = line.slice(start, index).trim();
        if (last) result.push(last);
        return result;
      }
    } else if (char === "," && depth === 1) {
      result.push(line.slice(start, index).trim());
      start = index + 1;
    }
  }
  return undefined;
}

function parameterNames(raw: string, language: "go" | "java" | "csharp"): string[] {
  return raw.split(",").map((part) => {
    const value = part.trim();
    if (language === "go") return /^([A-Za-z_]\w*)\s+(?:\*|\[|[A-Za-z_])/.exec(value)?.[1] ?? "";
    return /([A-Za-z_]\w*)\s*$/.exec(value)?.[1] ?? "";
  });
}

function definitionAt(source: SourceFile, index: number, language: "go" | "java" | "csharp"): Definition | undefined {
  const line = source.codeLines[index];
  if (!line) return undefined;
  const header = language === "go"
    ? /^\s*func\s+([A-Za-z_]\w*)\s*\(([^()]*)\)[^{]*\{/.exec(line)
    : /^\s*(?:(?:public|private|protected|static|final|synchronized|async)\s+)+[\w<>?,.\[\]]+\s+([A-Za-z_]\w*)\s*\(([^()]*)\)\s*(?:throws\s+[\w,.\s]+)?\{/.exec(line);
  if (!header || !header[0].endsWith("{")) return undefined;
  const params = parameterNames(header[2]!, language);
  let depth = 1;
  const body: string[] = [];
  let end = index;
  for (let cursor = index; cursor < Math.min(source.codeLines.length, index + 300); cursor++) {
    const fragment = cursor === index ? source.codeLines[cursor]!.slice(header[0].length) : source.codeLines[cursor]!;
    let cut = fragment.length;
    for (let position = 0; position < fragment.length; position++) {
      if (fragment[position] === "{") depth++;
      if (fragment[position] === "}") depth--;
      if (depth === 0) { cut = position; break; }
    }
    body.push(fragment.slice(0, cut));
    end = cursor;
    if (depth === 0) break;
  }
  return depth === 0 ? { name: header[1]!, params, start: index, end, body: body.join("\n") } : undefined;
}

function enclosing(source: SourceFile, index: number, language: "go" | "java" | "csharp"): Definition | undefined {
  for (let cursor = index; cursor >= Math.max(0, index - 300); cursor--) {
    const definition = definitionAt(source, cursor, language);
    if (definition && definition.end >= index) return definition;
  }
  return undefined;
}

function samePackage(source: SourceFile, target: SourceFile): boolean {
  const declaration = (view: SourceFile) => view.codeLines.find((line) => /^\s*package\s+[A-Za-z_]\w*\s*$/.test(line))?.trim();
  const left = declaration(source);
  return Boolean(left && left === declaration(target));
}

function javaTargetResolved(source: SourceFile, target: SourceFile, to: PathPoint, callSite: string, name: string): boolean {
  const className = path.basename(to.file, ".java");
  if (!NAME.test(className) || target.codeLines.filter((line) => /\bclass\s+[A-Za-z_]\w*/.test(line)).length !== 1 ||
      !target.codeLines.some((line) => new RegExp(`\\bclass\\s+${exact(className)}\\b`).test(line))) return false;
  const packageName = /^\s*package\s+([\w.]+)\s*;/.exec(target.codeLines.find((line) => /^\s*package\b/.test(line)) ?? "")?.[1];
  if (!packageName) return false;
  const imported = source.codeLines.some((line) => line.trim() === `import ${packageName}.${className};`);
  if (!imported) return false;
  const receiver = new RegExp(`\\b([A-Za-z_]\\w*)\\.${exact(name)}\\s*\\(`).exec(callSite)?.[1];
  if (!receiver) return false;
  const declarations = source.codeLines.flatMap((line) => {
    const declared = new RegExp(`\\b([A-Za-z_]\\w*)\\s+${exact(receiver)}\\b`).exec(line);
    return declared ? [declared[1]!] : [];
  });
  return declarations.length === 1 && declarations[0] === className;
}

function callHop(projectRoot: string, source: SourceFile, target: SourceFile,
  from: PathPoint, to: PathPoint, carrier: string, language: "go" | "java" | "csharp"): HopVerification {
  const destination = definitionAt(target, to.line - 1, language);
  if (!destination) return UNKNOWN("目标行不是可识别的函数定义");
  if (language === "java" && JAVA_AUTH_ANNOTATION.test(target.codeLines.slice(Math.max(0, destination.start - 5), destination.start).join("\n"))) {
    return UNKNOWN("接收方方法有未核实的权限注解");
  }
  if (language === "csharp" && CSHARP_AUTH_ATTRIBUTE.test(target.codeLines.slice(Math.max(0, destination.start - 5), destination.start).join("\n"))) {
    return UNKNOWN("接收方方法有未核实的权限特性");
  }
  const origin = enclosing(source, from.line - 1, language);
  if (!origin) return UNKNOWN("调用点不在可识别的函数体内");
  const line = source.codeLines[from.line - 1] ?? "";
  const args = argumentsOf(line, destination.name);
  if (!args) return UNKNOWN(`调用点未直接调用 ${destination.name}`);
  if (language === "go" && source.codeLines.slice(origin.start, from.line - 1).some((item) =>
    new RegExp(`(?:^|[;\\s])(?:var\\s+)?${exact(destination.name)}\\s*(?::=|=(?!=)|\\s)`).test(item))) {
    return UNKNOWN("同名局部函数或变量可能遮蔽目标函数");
  }
  const otherFile = path.resolve(projectRoot, from.file) !== path.resolve(projectRoot, to.file);
  if (otherFile && !(language === "go"
    ? path.dirname(from.file) === path.dirname(to.file) && samePackage(source, target)
    : language === "java" && javaTargetResolved(source, target, to, line, destination.name))) {
    return UNKNOWN("跨文件函数或类绑定关系未证实");
  }
  if (language !== "go" && !otherFile && target.codeLines.filter((item) => /\bclass\s+[A-Za-z_]\w*/.test(item)).length !== 1) {
    return UNKNOWN("同文件有多个类，调用归属未证实");
  }
  if (!NAME.test(carrier) || !origin.params.includes(carrier)) return UNKNOWN("传递值不是调用方的可定位参数");
  const position = args.findIndex((argument) => argument === carrier);
  const received = destination.params[position];
  if (position < 0 || !received) return UNKNOWN("调用实参与接收参数不匹配");
  const prefix = source.codeLines.slice(origin.start, from.line - 1).join("\n") + "\n" + line.slice(0, line.indexOf(destination.name));
  if (GUARD.test(prefix)) return UNKNOWN("调用前有未核实的分支或权限守卫");
  const use = new RegExp(`\\b[A-Za-z_]\\w*(?:\\.[A-Za-z_]\\w*)*\\s*\\([^)]*${exact(received)}[^)]*\\)`);
  const at = use.exec(destination.body)?.index;
  if (at === undefined || GUARD.test(destination.body.slice(0, at))) return UNKNOWN("接收参数未直接使用，或使用前有未核实的守卫");
  return { status: "supported", reason: `${language} 直接调用 ${destination.name}，${carrier} 进入参数 ${received}`, received };
}

function flowHop(source: SourceFile, from: PathPoint, to: PathPoint, carrier: string, language: "go" | "java" | "csharp"): HopVerification {
  if (from.file !== to.file || from.line >= to.line || !NAME.test(carrier)) return UNKNOWN("局部数据流要求同文件、顺序行号和单一变量名");
  const firstDefinition = enclosing(source, from.line - 1, language);
  const lastDefinition = enclosing(source, to.line - 1, language);
  if (!firstDefinition || !lastDefinition || firstDefinition.start !== lastDefinition.start) return UNKNOWN("两端不在同一个可识别函数体内");
  const first = source.codeLines[from.line - 1] ?? "";
  const last = source.codeLines[to.line - 1] ?? "";
  const assignment = language === "go"
    ? new RegExp(`(?:^|[;\\s])${exact(carrier)}\\s*(?::=|=(?!=))`)
    : new RegExp(`(?:^|[;\\s])(?:[\\w<>?,.\\[\\]]+\\s+)?${exact(carrier)}\\s*=(?!=)`);
  const parameterOrigin = firstDefinition.start === from.line - 1 && firstDefinition.params.includes(carrier);
  if ((!assignment.test(first) && !parameterOrigin) || !new RegExp(exact(carrier)).test(last)) return UNKNOWN("起点赋值或终点使用未证实");
  const between = source.codeLines.slice(from.line, to.line - 1).join("\n");
  if (assignment.test(between) || GUARD.test(between)) return UNKNOWN("变量被重写或存在未核实的守卫");
  return { status: "supported", reason: `${language} 同函数变量 ${carrier} 从赋值或参数传到使用点`, received: carrier };
}

function terminalIsUnguarded(source: SourceFile, point: PathPoint, sinkAt: number, language: "go" | "java" | "csharp"): boolean {
  const definition = enclosing(source, point.line - 1, language);
  if (!definition) return false;
  if (language === "java" && JAVA_AUTH_ANNOTATION.test(source.codeLines.slice(Math.max(0, definition.start - 5), definition.start).join("\n"))) return false;
  if (language === "csharp" && CSHARP_AUTH_ATTRIBUTE.test(source.codeLines.slice(Math.max(0, definition.start - 5), definition.start).join("\n"))) return false;
  const prefix = source.codeLines.slice(definition.start, point.line - 1).join("\n") + "\n" +
    (source.codeLines[point.line - 1] ?? "").slice(0, sinkAt);
  return !GUARD.test(prefix) && !hasPriorExit(source, definition.start, point, sinkAt);
}

function goPackageShadowed(source: SourceFile, point: PathPoint, qualifier: string, sinkAt: number): boolean {
  const definition = enclosing(source, point.line - 1, "go");
  if (!definition) return true;
  const prefix = source.codeLines.slice(definition.start, point.line - 1).join("\n") + "\n" +
    (source.codeLines[point.line - 1] ?? "").slice(0, sinkAt);
  return new RegExp(`(?:^|[;\\s])(?:var\\s+)?${exact(qualifier)}\\s*(?::=|=(?!=))`).test(prefix) ||
    definition.params.includes(qualifier);
}

const goAdapter: VerificationAdapter = {
  entry(source, point) {
    const line = source.codeLines[point.line - 1] ?? "";
    const raw = source.lines[point.line - 1] ?? "";
    if (!/^\s*http\.HandleFunc\s*\(/.test(line) || !/^\s*http\.HandleFunc\s*\(\s*"\/[^\"]*"\s*,\s*[A-Za-z_]\w*\s*\)\s*$/.test(raw) ||
        !source.lines.some((item) => /^\s*(?:import\s+)?"net\/http"\s*$/.test(item))) {
      return UNKNOWN("Go 入口需要直接的 http.HandleFunc 注册和 net/http 导入；包装器仍需核验");
    }
    const scope = enclosing(source, point.line - 1, "go");
    if (!scope || GUARD.test(source.codeLines.slice(scope.start, point.line - 1).join("\n"))) {
      return UNKNOWN("Go 路由注册受条件控制，不能证明入口无条件可达");
    }
    return { status: "supported", reason: "Go net/http 直接注册处理函数；全局部署与认证仍需单独核验" };
  },
  call(projectRoot, source, target, from, to, carrier) {
    const line = source.codeLines[from.line - 1] ?? "";
    const raw = source.lines[from.line - 1] ?? "";
    if (/^\s*http\.HandleFunc\s*\(/.test(line)) {
      const entry = this.entry(source, from);
      if (entry.status !== "supported") return entry;
      const handler = /^\s*http\.HandleFunc\s*\(\s*"\/[^\"]*"\s*,\s*([A-Za-z_]\w*)\s*\)\s*$/.exec(raw)?.[1];
      const destination = definitionAt(target, to.line - 1, "go");
      if (!handler || !destination || handler !== destination.name || !destination.params.includes(carrier) ||
          (path.resolve(projectRoot, from.file) !== path.resolve(projectRoot, to.file) &&
            !(path.dirname(from.file) === path.dirname(to.file) && samePackage(source, target)))) {
        return UNKNOWN("Go 路由处理函数、包或请求参数未能直接绑定");
      }
      if (!source.lines.some((item) => /^\s*(?:import\s+)?"net\/http"\s*$/.test(item))) return UNKNOWN("缺少 net/http 导入");
      return { status: "supported", reason: `Go 路由直接引用 ${handler}；认证与参数使用仍需逐跳核验`, received: carrier };
    }
    return callHop(projectRoot, source, target, from, to, carrier, "go");
  },
  flow(source, from, to, carrier) { return flowHop(source, from, to, carrier, "go"); },
  terminal(source, point, impact, received) {
    if (!NAME.test(received)) return UNKNOWN("终点接收值必须是单一变量");
    if (hasEffectRule(impact)) {
      const effect = matchEffect(source, point, impact, received);
      return effect && !goPackageShadowed(source, point, "os", effect.at) &&
        terminalIsUnguarded(source, point, effect.at, "go")
        ? { status: "supported", reason: effect.reason } : UNKNOWN(`未确认 ${received} 进入 ${impact} 的 Go 实际操作`);
    }
    const line = source.codeLines[point.line - 1] ?? "";
    const rce = new RegExp(`\\bexec\\.Command\\s*\\(\\s*${exact(received)}\\s*\\)\\s*\\.\\s*(?:Run|Start|Output|CombinedOutput)\\s*\\(`);
    const ssrf = new RegExp(`\\bhttp\\.Get\\s*\\(\\s*${exact(received)}\\s*\\)`);
    if ((impact === "rce" || impact.startsWith("rce-")) && source.lines.some((item) => /^\s*(?:import\s+)?"os\/exec"\s*$/.test(item)) &&
        rce.test(line) && !goPackageShadowed(source, point, "exec", rce.exec(line)!.index) &&
        terminalIsUnguarded(source, point, rce.exec(line)!.index, "go")) {
      return { status: "supported", reason: `${received} 作为 Go exec.Command 的可执行文件参数并被启动` };
    }
    if (impact === "ssrf" && source.lines.some((item) => /^\s*(?:import\s+)?"net\/http"\s*$/.test(item)) &&
        ssrf.test(line) && !goPackageShadowed(source, point, "http", ssrf.exec(line)!.index) &&
        terminalIsUnguarded(source, point, ssrf.exec(line)!.index, "go")) {
      return { status: "supported", reason: `${received} 进入 Go net/http 出站请求` };
    }
    return UNKNOWN(`未确认 ${received} 进入 ${impact} 的 Go 终点操作`);
  },
};

const javaAdapter: VerificationAdapter = {
  entry(source, point) {
    const index = point.line - 1;
    const nearby = source.codeLines.slice(Math.max(0, index - 5), index + 1);
    const controller = source.codeLines.slice(0, index).some((line) => /@(?:RestController|Controller)\b/.test(line)) &&
      source.codeLines.filter((line) => /\bclass\s+[A-Za-z_]\w*/.test(line)).length === 1;
    if (!controller) return UNKNOWN("Java 映射未绑定到可识别的控制器类");
    const mapping = nearby.findLastIndex((line) => /@(?:Get|Post|Put|Patch|Delete|Request)Mapping\s*\(/.test(line));
    if (mapping < 0) return UNKNOWN("Java 入口缺少可定位的映射注解");
    const after = nearby.slice(mapping + 1);
    if (after.some((line, offset) => line.trim() && !/^\s*@/.test(line) &&
        !(offset === after.length - 1 &&
          /^\s*(?:(?:public|private|protected|static|final|synchronized)\s+)+[\w<>?,.\[\]]+\s+[A-Za-z_]\w*\s*\(/.test(line)))) {
      return UNKNOWN("Java 映射未直接绑定可识别的方法");
    }
    return { status: "supported", reason: "Java 控制器映射可定位；认证边界需独立核验" };
  },
  call(projectRoot, source, target, from, to, carrier) {
    const route = source.codeLines[from.line - 1] ?? "";
    if (/^\s*@(?:Get|Post|Put|Patch|Delete|Request)Mapping\s*\(/.test(route)) {
      const entry = this.entry(source, from);
      if (entry.status !== "supported") return entry;
      const destination = definitionAt(target, to.line - 1, "java");
      if (path.resolve(projectRoot, from.file) !== path.resolve(projectRoot, to.file) ||
          !destination || to.line <= from.line || to.line - from.line > 5 ||
          !destination.params.includes(carrier) ||
          source.codeLines.slice(from.line, to.line - 1).some((line) => line.trim() && !/^\s*@/.test(line)) ||
          JAVA_AUTH_ANNOTATION.test(source.codeLines.slice(from.line - 1, to.line).join("\n"))) {
        return UNKNOWN("Java 映射注解未直接绑定目标方法或请求参数");
      }
      return { status: "supported", reason: `Java 映射注解直接绑定 ${destination.name}；请求绑定仍需逐跳核验`, received: carrier };
    }
    return callHop(projectRoot, source, target, from, to, carrier, "java");
  },
  flow(source, from, to, carrier) { return flowHop(source, from, to, carrier, "java"); },
  terminal(source, point, impact, received) {
    if (!NAME.test(received)) return UNKNOWN("终点接收值必须是单一变量");
    if (hasEffectRule(impact)) {
      const effect = matchEffect(source, point, impact, received);
      return effect && terminalIsUnguarded(source, point, effect.at, "java")
        ? { status: "supported", reason: effect.reason } : UNKNOWN(`未确认 ${received} 进入 ${impact} 的 Java 实际操作`);
    }
    const line = source.codeLines[point.line - 1] ?? "";
    const rce = new RegExp(`java\\.lang\\.Runtime\\.getRuntime\\(\\)\\.exec\\s*\\(\\s*${exact(received)}\\s*\\)`);
    const ssrf = new RegExp(`new\\s+java\\.net\\.URL\\s*\\(\\s*${exact(received)}\\s*\\)\\.openConnection\\s*\\(\\s*\\)\\s*\\.\\s*(?:connect|getInputStream)\\s*\\(`);
    if ((impact === "rce" || impact.startsWith("rce-")) &&
        rce.test(line) && terminalIsUnguarded(source, point, rce.exec(line)!.index, "java")) {
      return { status: "supported", reason: `${received} 进入 Java Runtime.exec` };
    }
    if (impact === "ssrf" && ssrf.test(line) && terminalIsUnguarded(source, point, ssrf.exec(line)!.index, "java")) {
      return { status: "supported", reason: `${received} 进入 Java URL.openConnection` };
    }
    return UNKNOWN(`未确认 ${received} 进入 ${impact} 的 Java 终点操作`);
  },
};

const csharpAdapter: VerificationAdapter = {
  entry(source, point) {
    const raw = source.lines[point.line - 1] ?? "";
    const code = source.codeLines[point.line - 1] ?? "";
    if (!/^\s*app\.Map(?:Get|Post|Put|Patch|Delete)\s*\(/.test(code) ||
        !/^\s*app\.Map(?:Get|Post|Put|Patch|Delete)\s*\(\s*"\/[^\"]*"\s*,\s*[A-Za-z_]\w*\s*\)\.AllowAnonymous\(\)\s*;\s*$/.test(raw) ||
        !source.codeLines.some((line) => /\bWebApplication\.CreateBuilder\s*\(/.test(line))) {
      return UNKNOWN("C# 入口需要直接 Map 路由、AllowAnonymous 与 WebApplication 配置；其他策略仍需核验");
    }
    const scope = enclosing(source, point.line - 1, "csharp");
    if (!scope || GUARD.test(source.codeLines.slice(scope.start, point.line - 1).join("\n"))) {
      return UNKNOWN("C# 路由注册受条件控制，不能证明入口无条件可达");
    }
    return { status: "supported", reason: "C# Minimal API 显式匿名路由；全局策略仍需单独核验" };
  },
  call(projectRoot, source, target, from, to, carrier) {
    const code = source.codeLines[from.line - 1] ?? "";
    if (/^\s*app\.Map(?:Get|Post|Put|Patch|Delete)\s*\(/.test(code)) {
      const entry = this.entry(source, from);
      if (entry.status !== "supported") return entry;
      const raw = source.lines[from.line - 1] ?? "";
      const handler = /,\s*([A-Za-z_]\w*)\s*\)\.AllowAnonymous\(\)/.exec(raw)?.[1];
      const destination = definitionAt(target, to.line - 1, "csharp");
      if (!handler || !destination || handler !== destination.name || !destination.params.includes(carrier) ||
          path.resolve(projectRoot, from.file) !== path.resolve(projectRoot, to.file) ||
          CSHARP_AUTH_ATTRIBUTE.test(target.codeLines.slice(Math.max(0, destination.start - 5), destination.start).join("\n"))) {
        return UNKNOWN("C# 路由处理函数或请求参数未能直接绑定");
      }
      return { status: "supported", reason: `C# Minimal API 直接引用 ${handler}；参数使用仍需逐跳核验`, received: carrier };
    }
    return callHop(projectRoot, source, target, from, to, carrier, "csharp");
  },
  flow(source, from, to, carrier) { return flowHop(source, from, to, carrier, "csharp"); },
  terminal(source, point, impact, received) {
    if (!NAME.test(received)) return UNKNOWN("终点接收值必须是单一变量");
    if (hasEffectRule(impact)) {
      const effect = matchEffect(source, point, impact, received);
      return effect && terminalIsUnguarded(source, point, effect.at, "csharp")
        ? { status: "supported", reason: effect.reason } : UNKNOWN(`未确认 ${received} 进入 ${impact} 的 C# 实际操作`);
    }
    const line = source.codeLines[point.line - 1] ?? "";
    const rce = new RegExp(`System\\.Diagnostics\\.Process\\.Start\\s*\\(\\s*${exact(received)}\\s*\\)`);
    const ssrf = new RegExp(`new\\s+System\\.Net\\.Http\\.HttpClient\\s*\\(\\s*\\)\\s*\\.GetAsync\\s*\\(\\s*${exact(received)}\\s*\\)`);
    if ((impact === "rce" || impact.startsWith("rce-")) &&
        rce.test(line) && terminalIsUnguarded(source, point, rce.exec(line)!.index, "csharp")) {
      return { status: "supported", reason: `${received} 进入 C# Process.Start` };
    }
    if (impact === "ssrf" &&
        ssrf.test(line) && terminalIsUnguarded(source, point, ssrf.exec(line)!.index, "csharp")) {
      return { status: "supported", reason: `${received} 进入 C# HttpClient.GetAsync` };
    }
    return UNKNOWN(`未确认 ${received} 进入 ${impact} 的 C# 终点操作`);
  },
};

export function adapterFor(language: string): VerificationAdapter | undefined {
  return language === "go" ? goAdapter : language === "java" ? javaAdapter : language === "csharp" ? csharpAdapter :
    language === "kotlin" ? kotlinAdapter : language === "ruby" ? rubyAdapter : language === "rust" ? rustAdapter : undefined;
}
