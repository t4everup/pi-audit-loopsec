/** AST-backed, bounded bindings for calls that span lines or framework wrappers. */
import * as fs from "node:fs";
import * as path from "node:path";
import type { Node } from "web-tree-sitter";
import type { HopVerification, PathPoint, SourceFile } from "./pathVerifier.js";
import { containsRange, directChild, enclosingNode, nodeStartingAt, syntaxRoot } from "./syntaxGraph.js";

const UNKNOWN = (reason: string): HopVerification => ({ status: "unknown", reason });
const escape = (value: string): string => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const exact = (value: string): string => `(?<![\\w$])${escape(value)}(?![\\w$])`;
const GUARD = /\b(?:if|match|while|for|return|break|continue)\b|&&|\|\|/;

function callArguments(call: Node): Node[] {
  return call.childForFieldName("arguments")?.namedChildren.filter((node): node is Node => node !== null) ?? [];
}

function rustMethod(call: Node, name: string): { base: Node; args: Node[] } | undefined {
  if (call.type !== "call_expression") return undefined;
  const field = call.childForFieldName("function");
  if (field?.type !== "field_expression" || field.childForFieldName("field")?.text !== name) return undefined;
  const base = field.childForFieldName("value");
  return base ? { base, args: callArguments(call) } : undefined;
}

/** Verify the full sh -c builder, including the final process-start call. */
export function rustShellTerminal(source: SourceFile, point: PathPoint, received: string): HopVerification | undefined {
  const root = syntaxRoot(source, "rust");
  if (!root) return UNKNOWN("Rust 语法树解析失败");
  const scope = enclosingNode(root, ["function_item"], point.line);
  const statement = nodeStartingAt(root, "let_declaration", point.line);
  if (!scope || !statement || statement.endIndex > scope.endIndex ||
      !new RegExp(`^\\s*Form\\s*\\(\\s*${exact(received)}\\s*\\)\\s*:`).test(
        scope.childForFieldName("parameters")?.text.replace(/^\(/, "") ?? "") ||
      !source.codeLines.some((line) => /^\s*use\s+std::process::Command\s*;\s*$/.test(line)) ||
      source.codeLines.some((line) => /^\s*(?:struct|enum|type|mod|fn|const|static)\s+Command\b/.test(line))) {
    return undefined;
  }
  const before = source.codeLines.slice(scope.startPosition.row, point.line - 1).join("\n");
  if (GUARD.test(before) || /\b(?:let|const)\s+Command\b/.test(before)) return UNKNOWN("进程构造前的守卫或 Command 绑定未核实");
  const calls = statement.descendantsOfType("call_expression").filter((node): node is Node => node !== null);
  const execution = calls.find((node) => ["output", "status", "spawn"].some((name) => rustMethod(node, name)));
  if (!execution) return undefined;
  const started = ["output", "status", "spawn"].map((name) => rustMethod(execution, name)).find(Boolean);
  const payloadArg = started && rustMethod(started.base, "arg");
  const shellFlag = payloadArg && rustMethod(payloadArg.base, "arg");
  const command = shellFlag?.base;
  if (!started || !payloadArg || !shellFlag || !command ||
      shellFlag.args.length !== 1 || shellFlag.args[0]?.text !== '"-c"' ||
      command.type !== "call_expression" || command.childForFieldName("function")?.text !== "Command::new" ||
      callArguments(command)[0]?.text !== '"sh"' || payloadArg.args.length !== 1) return undefined;
  const payload = payloadArg.args[0]!;
  if (payload.type !== "macro_invocation" || !/^format!\s*\(/.test(payload.text) ||
      !new RegExp(`^format!\\s*\\(\\s*"[^"\\n]*\\{\\}[^"\\n]*"\\s*,\\s*${exact(received)}\\.[A-Za-z_]\\w*\\s*\\)$`).test(payload.text)) {
    return undefined;
  }
  return { status: "supported", reason: `${received} 的字段进入 format!，经 sh -c 与 ${execution.childForFieldName("function")?.childForFieldName("field")?.text} 启动进程` };
}

interface KotlinRoute { lambda: Node; request: string; path: string }

function kotlinRouteAt(source: SourceFile, line: number): KotlinRoute | undefined {
  if (!["bind", "routes"].every((name) => source.lines.some((item) =>
    new RegExp(`^\\s*import\\s+org\\.http4k\\.routing\\.${name}\\s*$`).test(item))) ||
      source.codeLines.some((item) => /^\s*(?:class|object|fun|val|var)\s+(?:routes|bind|Runtime|File)\b/.test(item))) return undefined;
  const root = syntaxRoot(source, "kotlin");
  if (!root) return undefined;
  const lambdas = root.descendantsOfType("lambda_literal").filter((node): node is Node => node !== null &&
    node.startPosition.row + 1 <= line && node.endPosition.row + 1 >= line);
  for (const lambda of lambdas.sort((a, b) => a.endIndex - a.startIndex - (b.endIndex - b.startIndex))) {
    const registration = lambda.parent?.parent?.parent?.parent?.parent;
    if (registration?.type !== "call_expression" || !/^routes\s*\(/.test(registration.text)) continue;
    const header = lambda.parent?.text.slice(0, 150) ?? "";
    const match = /^\s*"([^"\n]+)"\s+bind\s+(?:GET|POST|PUT|PATCH|DELETE)\s+to\s+\{/.exec(header);
    const request = directChild(lambda, "lambda_parameters")?.text.trim();
    if (match && request && /^[A-Za-z_]\w*$/.test(request)) return { lambda, request, path: match[1]! };
  }
  return undefined;
}

function kotlinLocal(route: KotlinRoute, name: string, before: number, expression: RegExp): Node | undefined {
  const declarations = route.lambda.descendantsOfType("property_declaration").filter((node): node is Node =>
    node !== null && node.startPosition.row + 1 < before &&
    new RegExp(`^\\s*val\\s+${exact(name)}\\s*=`).test(node.text));
  return declarations.length === 1 && expression.test(declarations[0]!.text) ? declarations[0] : undefined;
}

function kotlinRequestValue(route: KotlinRoute, name: string, before: number): boolean {
  return Boolean(kotlinLocal(route, name, before,
    new RegExp(`^\\s*val\\s+${exact(name)}\\s*=\\s*${exact(route.request)}\\.query\\s*\\(\\s*"[^"\\n]+"\\s*\\)`)));
}

function kotlinFeasibleBranch(route: KotlinRoute, target: Node, received: string): boolean {
  const ancestors = route.lambda.descendantsOfType("if_expression").filter((node): node is Node =>
    node !== null && containsRange(node, target));
  return ancestors.every((node) => {
    const parts = node.namedChildren.filter((part): part is Node => part !== null);
    const condition = parts[0];
    const bodies = parts.filter((part) => part.type === "control_structure_body");
    if (!condition || bodies.length !== 2 || !containsRange(bodies[1]!, target)) return false;
    const exclusion = new RegExp(`^\\s*${exact(received)}\\s*==\\s*"[^"\\n]+"\\s*$`).test(condition.text) &&
      kotlinRequestValue(route, received, target.startPosition.row + 1);
    const nullChecks = /^\s*([A-Za-z_]\w*)\s*==\s*null\s*\|\|\s*([A-Za-z_]\w*)\s*==\s*null\s*$/.exec(condition.text);
    const present = Boolean(nullChecks && nullChecks[1] !== nullChecks[2] &&
      [nullChecks[1]!, nullChecks[2]!].every((name) => kotlinRequestValue(route, name, target.startPosition.row + 1)));
    return exclusion || present;
  });
}

function kotlinCallAt(route: KotlinRoute, line: number, expression: RegExp): Node | undefined {
  return route.lambda.descendantsOfType("call_expression").find((node): node is Node =>
    node !== null && node.startPosition.row + 1 === line && expression.test(node.text));
}

export function kotlinHttp4kEntry(source: SourceFile, point: PathPoint): HopVerification | undefined {
  const route = kotlinRouteAt(source, point.line);
  if (!route) return undefined;
  if (route.lambda.startPosition.row + 1 === point.line) {
    return { status: "supported", reason: `http4k ${route.path} 路由闭包接收 ${route.request}；认证及部署仍需独立核验`, received: route.request };
  }
  const binding = route.lambda.descendantsOfType("property_declaration").find((node) => node !== null &&
    node.startPosition.row + 1 === point.line &&
    new RegExp(`^\\s*val\\s+[A-Za-z_]\\w*\\s*=\\s*${exact(route.request)}\\.query\\s*\\(\\s*"[^"\\n]+"\\s*\\)`).test(node.text));
  const raw = source.lines[point.line - 1] ?? "";
  const code = source.codeLines[point.line - 1] ?? "";
  if (!binding || !new RegExp(`^\\s*val\\s+[A-Za-z_]\\w*\\s*=\\s*${exact(route.request)}\\.query\\s*\\(\\s*"[^"\\n]+"\\s*\\)\\s*;?\\s*$`).test(raw) ||
      !/^\s*val\s+/.test(code) ||
      GUARD.test(source.codeLines.slice(route.lambda.startPosition.row, point.line - 1).join("\n"))) return undefined;
  return { status: "supported", reason: `http4k ${route.path} 路由内的请求字段在此赋值；认证及部署仍需独立核验` };
}

export function kotlinHttp4kTerminal(source: SourceFile, point: PathPoint,
  impact: string, received: string): HopVerification | undefined {
  const route = kotlinRouteAt(source, point.line);
  if (!route) return undefined;
  const line = point.line;
  if (impact === "rce" || impact.startsWith("rce-")) {
    const call = kotlinCallAt(route, line,
      new RegExp(`^Runtime\\.getRuntime\\(\\)\\.exec\\(\\s*${exact(received)}\\s*\\)$`));
    if (!call || !kotlinRequestValue(route, received, line) || !kotlinFeasibleBranch(route, call, received)) return undefined;
    return { status: "supported", reason: `http4k 请求值 ${received} 在可满足的分支中进入 Runtime.exec` };
  }
  if (impact === "file-write") {
    const call = kotlinCallAt(route, line,
      new RegExp(`^File\\(\\s*[A-Za-z_]\\w*\\s*\\)\\.writeText\\(\\s*${exact(received)}\\s*\\)$`));
    if (!call || !source.lines.some((item) => /^\s*import\s+java\.io\.File\s*$/.test(item)) ||
        !kotlinLocal(route, received, line, /^\s*val\s+[A-Za-z_]\w*\s*=/) ||
        !kotlinFeasibleBranch(route, call, received)) return undefined;
    return { status: "supported", reason: `${received} 经 File.writeText 执行文件写入调用；路径权限仍需核验` };
  }
  if (impact === "sqli") {
    const call = kotlinCallAt(route, line,
      new RegExp(`^stmt\\.execute\\(\\s*${exact(received)}\\s*\\)$`));
    if (!call || !kotlinFeasibleBranch(route, call, received)) return undefined;
    const inner = enclosingNode(route.lambda, ["lambda_literal"], line);
    let enclosingCall: Node | null = inner?.parent ?? null;
    while (enclosingCall && enclosingCall.type !== "call_expression") enclosingCall = enclosingCall.parent;
    if (!inner || (inner.startIndex === route.lambda.startIndex && inner.endIndex === route.lambda.endIndex) ||
        !/^db\.useConnection\s*\{/.test(enclosingCall?.text.slice(0, 80) ?? "") ||
        !inner.descendantsOfType("property_declaration").some((node) => node !== null &&
          /^\s*val\s+stmt\s*=\s*it\.createStatement\s*\(\s*\)/.test(node.text)) ||
        !inner.descendantsOfType("property_declaration").some((node) => node !== null &&
          new RegExp(`^\\s*val\\s+${exact(received)}\\s*=`).test(node.text) &&
          node.descendantsOfType("interpolated_identifier").some((part) => part !== null &&
            kotlinRequestValue(route, part.text, line)))) return undefined;
    return { status: "supported", reason: `请求字段插入 ${received}，stmt.execute 执行原始 SQL；注入性仍需沿路径核验` };
  }
  return undefined;
}

export function kotlinHttp4kCall(source: SourceFile, target: SourceFile,
  from: PathPoint, to: PathPoint, carrier: string): HopVerification | undefined {
  if (from.file !== to.file) return undefined;
  const route = kotlinRouteAt(source, from.line);
  const root = syntaxRoot(target, "kotlin");
  const definition = root && nodeStartingAt(root, "function_declaration", to.line);
  const name = definition?.namedChildren.find((node) => node?.type === "simple_identifier")?.text;
  if (!route || !definition || !name) return undefined;
  const call = kotlinCallAt(route, from.line, new RegExp(`^${exact(name)}\\s*\\(`));
  const suffix = call && directChild(call, "call_suffix");
  const argumentsAtCall = suffix && directChild(suffix, "value_arguments");
  const args = argumentsAtCall?.namedChildren.filter((node): node is Node => node !== null).map((node) => node.text);
  const params = directChild(definition, "function_value_parameters")?.namedChildren
    .filter((node): node is Node => node !== null).map((node) => /^([A-Za-z_]\w*)\s*:/.exec(node.text)?.[1]);
  const position = args?.indexOf(carrier) ?? -1;
  if (!call || position < 0 || !params?.[position] || !kotlinRequestValue(route, carrier, from.line) ||
      !kotlinFeasibleBranch(route, call, carrier) ||
      root!.descendantsOfType("function_declaration").filter((node) => node !== null &&
        node.namedChildren.some((child) => child?.type === "simple_identifier" && child.text === name)).length !== 1) {
    return undefined;
  }
  return { status: "supported", reason: `http4k 路由闭包将 ${carrier} 传给 ${name} 的参数 ${params[position]}`, received: params[position] };
}

export function kotlinHttp4kFlow(source: SourceFile, from: PathPoint,
  to: PathPoint, carrier: string): HopVerification | undefined {
  if (from.file !== to.file || from.line >= to.line) return undefined;
  const route = kotlinRouteAt(source, from.line);
  const destinationRoute = kotlinRouteAt(source, to.line);
  if (!route || !destinationRoute || destinationRoute.lambda.startIndex !== route.lambda.startIndex ||
      destinationRoute.lambda.endIndex !== route.lambda.endIndex) return undefined;
  if (route.lambda.startPosition.row + 1 === from.line && carrier === route.request &&
      route.lambda.descendantsOfType("property_declaration").some((node) => node !== null &&
        node.startPosition.row + 1 === to.line &&
        new RegExp(`=\\s*${exact(carrier)}\\.query\\s*\\(`).test(node.text))) {
    return { status: "supported", reason: `http4k 路由参数 ${carrier} 进入请求字段读取`, received: carrier };
  }
  const origin = route.lambda.descendantsOfType("property_declaration").find((node) => node !== null &&
    node.startPosition.row + 1 === from.line && new RegExp(`^\\s*val\\s+${exact(carrier)}\\s*=`).test(node.text));
  const use = route.lambda.descendantsOfType("call_expression").find((node): node is Node =>
    node !== null && node.startPosition.row + 1 === to.line &&
    new RegExp(exact(carrier)).test(node.text) && kotlinFeasibleBranch(route, node, carrier));
  const between = source.codeLines.slice(from.line, to.line - 1).join("\n");
  if (!origin || !use || new RegExp(`(?:^|[;\\s])(?:val|var)?\\s*${exact(carrier)}\\s*=(?!=)`).test(between)) return undefined;
  return { status: "supported", reason: `http4k 闭包内 ${carrier} 从赋值点传入调用`, received: carrier };
}

function rubyMethod(source: SourceFile, line: number): Node | undefined {
  const root = syntaxRoot(source, "ruby");
  return root && enclosingNode(root, ["method", "singleton_method"], line);
}

function rubyParameter(method: Node, name: string): boolean {
  const parameters = directChild(method, "method_parameters");
  return Boolean(parameters?.namedChildren.some((node) => node !== null &&
    (node.text === name || node.namedChildren.some((child) => child?.text === name))));
}

function rubyCallAt(scope: Node, line: number, expression: RegExp): Node | undefined {
  return scope.descendantsOfType("call").find((node): node is Node =>
    node !== null && node.startPosition.row + 1 === line && expression.test(node.text));
}

function rubyControllerPassesBackup(projectRoot: string, className: string): boolean {
  const folder = path.join(projectRoot, "app", "controllers");
  let routes: string;
  try { routes = fs.readFileSync(path.join(projectRoot, "config", "routes.rb"), "utf8"); }
  catch { return false; }
  let files: string[];
  try { files = fs.readdirSync(folder).filter((name) => name.endsWith(".rb")); } catch { return false; }
  if (files.length > 200) return false;
  return files.some((file) => {
    const absolute = path.join(folder, file);
    let lines: string[];
    try { lines = fs.readFileSync(absolute, "utf8").split(/\r?\n/); } catch { return false; }
    const source: SourceFile = { lines, codeLines: lines, language: "ruby" };
    const root = syntaxRoot(source, "ruby");
    const routeName = file.replace(/_controller\.rb$/, "");
    return Boolean(root?.descendantsOfType("call").some((node) => {
      const saved = node && new RegExp("^" + exact(className) + "\\.save\\s*\\(\\s*([A-Za-z_]\\w*)\\s*,\\s*params\\[").exec(node.text);
      if (!saved || !node) return false;
      const method = enclosingNode(root, ["method"], node.startPosition.row + 1);
      const methodName = method?.namedChildren.find((child) => child?.type === "identifier")?.text;
      const controller = enclosingNode(root, ["class"], node.startPosition.row + 1);
      if (!method || !methodName || !controller ||
          !new RegExp(`^\\s*class\\s+[A-Za-z_]\\w*Controller\\s*<\\s*ApplicationController`, "m").test(controller.text) ||
          !new RegExp(`=>\\s*"${exact(routeName)}#${exact(methodName)}"`).test(routes)) return false;
      return method.descendantsOfType("assignment").some((assignment) => assignment !== null &&
        assignment.startIndex < node.startIndex &&
        new RegExp("^" + exact(saved[1]!) + "\\s*=\\s*params\\[:[a-z_]+\\]\\[:[a-z_]+\\]$").test(assignment.text));
    }));
  });
}

/** A call inside a block is effective only when its local wrapper yields the block. */
function rubyBlockRuns(root: Node, method: Node, effect: Node): boolean {
  let current: Node | null = effect.parent;
  while (current && !(current.type === method.type && current.startIndex === method.startIndex &&
      current.endIndex === method.endIndex)) {
    if (current.type === "block") {
      const wrapper = current.parent;
      const name = wrapper?.type === "call" ? /^([A-Za-z_]\w*)\s*\(/.exec(wrapper.text)?.[1] : undefined;
      if (!name) return false;
      const definitions = root.descendantsOfType("singleton_method").filter((node): node is Node =>
        node !== null && node.namedChildren.some((child) => child?.type === "identifier" && child.text === name));
      if (definitions.length !== 1) return false;
      const body = directChild(definitions[0]!, "body_statement");
      const statements = body?.namedChildren.filter((node): node is Node => node !== null) ?? [];
      const yieldAt = statements.findIndex((node) => node.type === "yield");
      if (yieldAt < 0 || statements.slice(0, yieldAt).some((node) =>
        ["return", "if", "unless", "case", "begin"].includes(node.type))) return false;
    }
    current = current.parent;
  }
  return current?.type === method.type && current.startIndex === method.startIndex && current.endIndex === method.endIndex;
}

/** Resolve a class-method call and the request-controlled condition enabling it. */
export function rubyClassCall(projectRoot: string, source: SourceFile, target: SourceFile,
  from: PathPoint, to: PathPoint, carrier: string): HopVerification | undefined {
  if (from.file !== to.file) return undefined;
  const root = syntaxRoot(source, "ruby");
  const writer = rubyMethod(source, from.line);
  const reader = rubyMethod(target, to.line);
  if (!root || !writer || !reader || writer.type !== "singleton_method" || reader.type !== "singleton_method" ||
      reader.startPosition.row + 1 !== to.line || !rubyParameter(writer, carrier) || !rubyParameter(reader, carrier)) return undefined;
  const classNode = enclosingNode(root, ["class"], from.line);
  if (!classNode || !containsRange(classNode, reader)) return undefined;
  const className = classNode.namedChildren.find((node) => node?.type === "constant")?.text;
  const writerName = writer.namedChildren.find((node) => node?.type === "identifier")?.text;
  const targetName = reader.namedChildren.find((node) => node?.type === "identifier")?.text;
  const call = targetName && rubyCallAt(writer, from.line, new RegExp(`^${exact(targetName)}\\s*\\(`));
  const args = call ? directChild(call, "argument_list")?.namedChildren.filter((node): node is Node => node !== null) : undefined;
  const position = args?.findIndex((node) => node.text === carrier) ?? -1;
  const targetParams = directChild(reader, "method_parameters")?.namedChildren.filter((node): node is Node => node !== null);
  const received = targetParams?.[position]?.text;
  const branch = call && enclosingNode(writer, ["if_modifier"], from.line);
  if (!className || writerName !== "save" || !call || position < 0 || received !== carrier || !branch ||
      !new RegExp(`\\bbackup\\s*==\\s*"true"`).test(branch.text) || !rubyParameter(writer, "backup") ||
      !rubyControllerPassesBackup(projectRoot, className)) return undefined;
  return { status: "supported", reason: `${className}.${writer.namedChildren.find((node) => node?.type === "identifier")?.text} 在请求可控 backup=true 时调用 ${targetName}(${carrier})`, received };
}

export function rubyRailsRouteEntry(source: SourceFile, point: PathPoint): HopVerification | undefined {
  if (!/(?:^|\/)config\/routes\.rb$/.test(point.file)) return undefined;
  const root = syntaxRoot(source, "ruby");
  const call = root && nodeStartingAt(root, "call", point.line);
  if (!call || !/^\s*(?:get|post|put|patch|delete)\s+"[^"\n]+"\s*=>\s*"[a-z_]+#[a-z_]+"\s*$/.test(call.text)) return undefined;
  let parent = call.parent;
  while (parent && parent.type !== "program" &&
      !(parent.type === "call" && /^\s*[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*\.routes\.draw\s+do\b/.test(parent.text))) {
    parent = parent.parent;
  }
  if (parent?.type !== "call") return undefined;
  return { status: "supported", reason: "Rails 路由注册可定位；过滤器与部署仍需独立核验", received: "params" };
}

export function rubyRailsRouteCall(source: SourceFile, target: SourceFile,
  from: PathPoint, to: PathPoint, carrier: string): HopVerification | undefined {
  if (carrier !== "params" || rubyRailsRouteEntry(source, from)?.status !== "supported") return undefined;
  const raw = source.lines[from.line - 1] ?? "";
  const mapping = /"([a-z_]+)#([a-z_]+)"\s*$/.exec(raw);
  const expectedClass = mapping?.[1]?.split("_").map((part) => part[0]?.toUpperCase() + part.slice(1)).join("") + "Controller";
  const root = syntaxRoot(target, "ruby");
  const method = root && nodeStartingAt(root, "method", to.line);
  const classNode = root && enclosingNode(root, ["class"], to.line);
  if (!mapping || !method || !classNode ||
      !target.lines.some((line) => new RegExp(`^\\s*class\\s+${exact(expectedClass)}\\s*<\\s*ApplicationController\\s*$`).test(line)) ||
      !to.file.endsWith(`/app/controllers/${mapping[1]}_controller.rb`) &&
        !to.file.endsWith(`app/controllers/${mapping[1]}_controller.rb`) ||
      method.namedChildren.find((node) => node?.type === "identifier")?.text !== mapping[2] ||
      !method.descendantsOfType("element_reference").some((node) => node !== null && /^params\[:[a-z_]+\]$/.test(node.text))) return undefined;
  return { status: "supported", reason: `Rails 路由绑定 ${expectedClass}#${mapping[2]}，处理方法读取 params`, received: "params" };
}

export function rubyRailsTerminal(projectRoot: string | undefined, source: SourceFile,
  point: PathPoint, impact: string, received: string): HopVerification | undefined {
  const root = syntaxRoot(source, "ruby");
  const method = rubyMethod(source, point.line);
  if (!root || !method) return undefined;
  if (source.codeLines.some((line) => /^\s*(?:class|module)\s+(?:Marshal|File)\b|^\s*(?:Marshal|File)\s*=/.test(line))) return undefined;
  if (impact === "deserialization" && received === "params" && method.type === "method") {
    const call = rubyCallAt(method, point.line, /^Marshal\.load\s*\(\s*Base64\.decode64\s*\(\s*params\[:[a-z_]+\]\s*\)\s*\)$/);
    const guard = call && enclosingNode(method, ["unless_modifier"], point.line);
    if (call && guard && /unless\s+params\[:[a-z_]+\]\.nil\?\s*$/.test(guard.text) &&
        !source.codeLines.some((line) => /^\s*Marshal\s*=/.test(line))) {
      return { status: "supported", reason: "请求参数经 Base64.decode64 后进入 Marshal.load；对象链仍需核验" };
    }
  }
  if (impact === "file-write" && method.type === "singleton_method" && rubyParameter(method, received)) {
    const write = rubyCallAt(method, point.line,
      new RegExp(`^([A-Za-z_]\\w*)\\.write\\s+${exact(received)}\\.read$`));
    const handle = write && /^([A-Za-z_]\w*)\.write/.exec(write.text)?.[1];
    const opened = handle && method.descendantsOfType("assignment").find((node) => node !== null &&
      node.startPosition.row + 1 < point.line &&
      new RegExp(`^${exact(handle)}\\s*=\\s*File\\.open\\s*\\(\\s*[A-Za-z_]\\w*\\s*,\\s*"wb\\+"\\s*\\)$`).test(node.text));
    if (write && opened && !source.codeLines.slice(opened.startPosition.row + 1, point.line - 1)
      .some((line) => new RegExp(`(?:^|[;\\s])${exact(handle!)}\\s*=(?!=)`).test(line))) {
      return { status: "supported", reason: `File.open 的写句柄 ${handle} 调用 write，消费 ${received}.read` };
    }
  }
  if ((impact === "rce" || impact.startsWith("rce-")) && projectRoot && method.type === "singleton_method" &&
      rubyParameter(method, received)) {
    const system = rubyCallAt(method, point.line, /^system\s*\(/);
    const guard = system && enclosingNode(method, ["if"], point.line);
    const classNode = enclosingNode(root, ["class"], point.line);
    const writer = classNode?.descendantsOfType("singleton_method").find((node) => node !== null &&
      node.namedChildren.find((child) => child?.type === "identifier")?.text === "save");
    const backupCall = writer?.descendantsOfType("call").find((node): node is Node =>
      node !== null && /^make_backup\s*\(/.test(node.text));
    const callLine = backupCall?.startPosition.row;
    const backupArgs = backupCall && directChild(backupCall, "argument_list")?.namedChildren
      .filter((node): node is Node => node !== null).map((node) => node.text);
    const methodParams = directChild(method, "method_parameters")?.namedChildren
      .filter((node): node is Node => node !== null).map((node) => node.text);
    const pathParam = methodParams?.[2];
    const writeCall = writer?.descendantsOfType("call").find((node): node is Node => node !== null &&
      new RegExp("^[A-Za-z_]\\w*\\.write\\s+" + exact(received) + "\\.read$").test(node.text));
    if (system && new RegExp(`#\\{${exact(received)}\\.original_filename\\}`).test(system.text) &&
        pathParam && /^[A-Za-z_]\w*$/.test(pathParam) &&
        guard && new RegExp("^if\\s+File\\.exist\\?\\(" + exact(pathParam) + "\\)").test(guard.text) &&
        writer && callLine !== undefined && backupArgs?.[2] === pathParam &&
        classNode && rubyBlockRuns(classNode, method, system) &&
        !classNode.descendantsOfType("singleton_method").some((node) => node !== null &&
          node.namedChildren.some((child) => child?.type === "identifier" && child.text === "system")) &&
        writer.descendantsOfType("call").some((node) => node !== null &&
          new RegExp("^File\\.open\\(" + exact(pathParam) + ', "wb\\+"\\)$').test(node.text)) &&
        writeCall && backupCall && writeCall.startIndex < backupCall.startIndex &&
        rubyRailsTerminal(projectRoot, source, { file: point.file, line: writeCall.startPosition.row + 1 },
          "file-write", received)?.status === "supported" &&
        rubyClassCall(projectRoot, source, source, { file: point.file, line: callLine + 1 },
          { file: point.file, line: method.startPosition.row + 1 }, received)?.status === "supported") {
      return { status: "supported", reason: `已写入文件满足存在性检查，${received}.original_filename 插值进入 system；执行受 backup=true 条件约束` };
    }
  }
  return undefined;
}
