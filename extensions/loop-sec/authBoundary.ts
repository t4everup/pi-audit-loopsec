/** Narrow, project-scoped check for an anonymous HTTP entry. Route registration is checked separately. */
import * as fs from "node:fs";
import * as path from "node:path";
import { walkProject, splitLines } from "./executor.js";
import { loadSettings } from "./settings.js";
import { codeOnly, verifyStaticPublicEntry, type HopVerification, type PathPoint } from "./pathVerifier.js";
import { languageForFile } from "./languageRegistry.js";

type CheckedLanguage = "java" | "kotlin" | "ruby" | "rust" | "brace" | "python";
const CHECKED = new Set<CheckedLanguage>(["java", "kotlin", "ruby", "rust", "brace", "python"]);
const UNKNOWN = (reason: string): HopVerification => ({ status: "unknown", reason });

/** Only these adapters currently have an independently checked project-level anonymous-entry rule. */
export function hasAnonymousEntryCheck(file: string): boolean {
  return CHECKED.has(languageForFile(file)?.verifier as CheckedLanguage);
}

interface ProjectSource { file: string; lines: string[]; code: string[] }

function languageSources(projectRoot: string, language: CheckedLanguage): ProjectSource[] | undefined {
  const walked = walkProject(projectRoot, undefined, loadSettings(projectRoot).settings);
  if (walked.truncated || walked.unreadableDirectories.length > 0 ||
      walked.skippedOversized.some((file) => {
        const family = languageForFile(file)?.verifier;
        return (language === "java" || language === "kotlin")
          ? family === "java" || family === "kotlin" : family === language;
      })) return undefined;
  const result: ProjectSource[] = [];
  for (const file of walked.files) {
    const support = languageForFile(file);
    if (language === "java" || language === "kotlin") {
      if (support?.verifier !== "java" && support?.verifier !== "kotlin") continue;
    } else if (support?.verifier !== language) continue;
    try {
      const lines = splitLines(fs.readFileSync(file, "utf8"));
      result.push({ file: path.relative(projectRoot, file), lines, code: codeOnly(lines, support!.mask) });
    } catch { return undefined; }
  }
  return result;
}

function routePath(projectRoot: string, point: PathPoint): string | undefined {
  try {
    const file = fs.readFileSync(path.resolve(projectRoot, point.file), "utf8");
    const lines = splitLines(file);
    const index = point.line - 1;
    const classIndex = lines.findIndex((line) => /\bclass\s+[A-Za-z_]\w*/.test(line));
    if (classIndex < 0 || lines.slice(0, classIndex).some((line) => /@RequestMapping\s*\(/.test(line))) return undefined;
    const candidates = lines.slice(Math.max(0, index - 5), index);
    const mapping = candidates.findLast((line) => /@(?:Get|Post|Put|Patch|Delete|Request)Mapping\s*\(/.test(line));
    return /^\s*@(Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*"(\/[^\"]*)"\s*\)\s*$/.exec(mapping ?? "")?.[2];
  } catch { return undefined; }
}

function springAnonymous(projectRoot: string, point: PathPoint, language: "java" | "kotlin"): HopVerification {
  const route = routePath(projectRoot, point);
  if (!route) return UNKNOWN("Spring 映射路径不是可静态绑定的字面量");
  const sources = languageSources(projectRoot, language);
  if (!sources) return UNKNOWN("Spring 安全配置扫描未完成");
  const controller = sources.find((source) => path.resolve(projectRoot, source.file) === path.resolve(projectRoot, point.file));
  if (!controller || controller.code.some((line) => /@(?:PreAuthorize|PostAuthorize|Secured|RolesAllowed|DenyAll|RequiresPermission)\b/.test(line))) {
    return UNKNOWN("Spring 控制器存在未核验的方法或类级权限注解");
  }
  const declaration = /\bSecurityFilterChain\s+[A-Za-z_]\w*\s*\([^)]*HttpSecurity[^)]*\)|\bfun\s+[A-Za-z_]\w*\s*\([^)]*HttpSecurity[^)]*\)\s*:\s*SecurityFilterChain\b/;
  const configurations = sources.filter((source) => source.code.some((line) => declaration.test(line)));
  if (configurations.length !== 1 || configurations[0]!.code.filter((line) => declaration.test(line)).length !== 1) {
    return UNKNOWN("Spring HTTP 安全过滤链不是可唯一定位的配置");
  }
  if (sources.some((source) => source.code.some((line) =>
    /\b(?:addFilterBefore|addFilterAfter|addFilterAt|OncePerRequestFilter|FilterRegistrationBean|WebSecurityConfigurerAdapter|securityMatcher|securityMatchers|WebSecurityCustomizer)\b/.test(line)))) {
    return UNKNOWN("Spring 项目存在未核验的自定义过滤器");
  }
  const config = configurations[0]!;
  const declarationIndex = config.code.findIndex((line) => declaration.test(line));
  const nearby = config.code.slice(Math.max(0, declarationIndex - 3), declarationIndex);
  const beanIndex = nearby.findLastIndex((line) => /^\s*@Bean\b/.test(line));
  if (beanIndex < 0 || nearby.slice(beanIndex + 1).some((line) => line.trim() && !/^\s*@/.test(line))) {
    return UNKNOWN("Spring SecurityFilterChain 未显示为已注册的 Bean");
  }
  const permitIndex = config.lines.findIndex((line, index) => {
    const raw = line.trim();
    const code = config.code[index] ?? "";
    return language === "java"
      ? /^\.?requestMatchers\s*\(\s*"(\/[^\"]*)"\s*\)\.permitAll\s*\(\s*\)/.exec(raw)?.[1] === route &&
        /\brequestMatchers\s*\(/.test(code) && /\.permitAll\s*\(/.test(code)
      : /^authorize\s*\(\s*"(\/[^\"]*)"\s*,\s*permitAll\s*\)/.exec(raw)?.[1] === route &&
        /\bauthorize\s*\(/.test(code) && /\bpermitAll\b/.test(code);
  });
  if (permitIndex <= declarationIndex) return UNKNOWN(`Spring HTTP 安全配置没有 ${route} 的明确匿名放行规则`);
  let depth = 0;
  for (let index = declarationIndex; index < permitIndex; index++) {
    for (const char of config.code[index]!) {
      if (char === "{") depth++;
      else if (char === "}") depth--;
    }
    if (depth <= 0) return UNKNOWN("Spring 放行规则不在 SecurityFilterChain 方法体中");
  }
  const before = config.lines.slice(0, permitIndex).join("\n");
  const earlierPatterns = [...before.matchAll(/(?:requestMatchers|authorize)\s*\(\s*"(\/[^\"]*)"/g)].map((match) => match[1]!);
  const shadowsRoute = (pattern: string): boolean => pattern === route || pattern === "/**" ||
    (pattern.endsWith("/**") && route.startsWith(pattern.slice(0, -3)));
  if (/\banyRequest\s*\(\s*\)\s*\.\s*(?:authenticated|denyAll|hasRole|hasAuthority)\s*\(/.test(before) ||
      /\bauthorize\s*\(\s*anyRequest\s*,\s*(?:authenticated|denyAll)\s*\)/.test(before) ||
      earlierPatterns.some(shadowsRoute)) {
    return UNKNOWN("Spring 匿名放行规则前存在更宽的认证或拒绝匹配");
  }
  return { status: "supported", reason: `Spring 请求级规则明确放行 ${route}，且未发现其他安全过滤链或自定义过滤器` };
}

function http4kAnonymous(projectRoot: string, point: PathPoint): HopVerification {
  const sources = languageSources(projectRoot, "kotlin");
  if (!sources) return UNKNOWN("http4k 项目级装配扫描未完成");
  const production = sources.filter((source) => !/(?:^|\/)(?:test|tests|spec)\//.test(source.file));
  if (production.length !== 1 || path.resolve(projectRoot, production[0]!.file) !== path.resolve(projectRoot, point.file)) {
    return UNKNOWN("http4k 路由可能受其他源码文件的过滤器或服务器装配影响");
  }
  const source = production[0]!;
  const raw = source.lines.join("\n");
  const code = source.code.join("\n");
  const routeIndex = source.lines.findLastIndex((line, index) => index <= point.line - 1 &&
    /^\s*["'][^"']+["']\s+bind\s+(?:GET|POST|PUT|PATCH|DELETE)\s+to\s*\{/.test(line));
  const line = source.lines[routeIndex] ?? "";
  const routeFunction = /^\s*fun\s+([A-Za-z_]\w*)\s*\([^)]*\)\s*:\s*HttpHandler\s*\{/.exec(
    source.lines.slice(0, point.line - 1).findLast((item) => /^\s*fun\s+\w+\s*\([^)]*\)\s*:\s*HttpHandler\s*\{/.test(item)) ?? "");
  if (!/^\s*["'][^"']+["']\s+bind\s+(?:GET|POST|PUT|PATCH|DELETE)\s+to\s*\{/.test(line) ||
      !/^\s*import\s+org\.http4k\.routing\.(?:bind|routes)\s*$/m.test(raw) || !routeFunction ||
      !new RegExp(`\\b${routeFunction[1]}\\s*\\([^)]*\\)\\s*\\.asServer\\s*\\(`).test(code) ||
      /\b(?:Filter|ServerFilters|RequestContext|SecurityFilter|Middleware)\b|\.then\s*\(/.test(code)) {
    return UNKNOWN("http4k 直接路由到服务器的无过滤器装配无法唯一确认");
  }
  let depth = 0;
  let closed = false;
  const body: string[] = [];
  let lastBodyIndex = routeIndex;
  for (let index = routeIndex; index < source.code.length; index++) {
    const part = source.code[index]!;
    body.push(part);
    lastBodyIndex = index;
    for (const char of part.slice(index === routeIndex ? part.indexOf("{") : 0)) {
      if (char === "{") depth++;
      else if (char === "}" && --depth === 0) { closed = true; break; }
    }
    if (closed) break;
  }
  if (!closed || point.line - 1 > lastBodyIndex ||
      /\b(?:auth|authenticate|authorize|session|token|password|credential|currentUser|admin)\b/i.test(body.join("\n"))) {
    return UNKNOWN("http4k 路由闭包存在未核验的认证逻辑或结构不完整");
  }
  return { status: "supported", reason: "单文件 http4k routes 直接交给 asServer，路由闭包无识别到的认证检查或全局过滤器" };
}

function axumProjectAnonymous(projectRoot: string, point: PathPoint): HopVerification {
  const sources = languageSources(projectRoot, "rust");
  if (!sources) return UNKNOWN("Axum 项目级 layer 扫描未完成");
  const main = sources.find((source) => path.resolve(projectRoot, source.file) === path.resolve(projectRoot, point.file));
  if (!main || !/(?:^|\/)src\/main\.rs$/.test(main.file) ||
      !/^\s*\.route\s*\(\s*["']\/[^"']+["']/.test(main.lines[point.line - 1] ?? "")) {
    return UNKNOWN("Axum 路由不在可静态绑定的 main.rs 注册链中");
  }
  const code = main.code.join("\n");
  const created = /\blet\s+app\s*=\s*(?:axum::)?Router::new\s*\(\s*\)/g;
  const served = /\baxum::serve\s*\(\s*[A-Za-z_]\w*\s*,\s*app\s*\)/g;
  const mainDeclaration = /\b(?:async\s+)?fn\s+main\s*\([^)]*\)\s*\{/g;
  const mainStart = mainDeclaration.exec(code);
  let mainEnd = -1;
  if (mainStart) {
    let depth = 0;
    for (let index = mainStart.index + mainStart[0].length - 1; index < code.length; index++) {
      if (code[index] === "{") depth++;
      else if (code[index] === "}" && --depth === 0) { mainEnd = index; break; }
    }
  }
  const first = created.exec(code);
  const use = served.exec(code);
  const at = main.code.slice(0, point.line - 1).join("\n").length;
  if (!mainStart || mainDeclaration.exec(code) || mainEnd < 0 || !first || created.exec(code) ||
      !use || served.exec(code) || first.index <= mainStart.index || use.index >= mainEnd ||
      first.index >= at || use.index <= at ||
      sources.some((source) => source.code.some((line) =>
        /\.\s*(?:layer|route_layer|nest|merge)\s*\(|\b(?:middleware::from_fn|ServiceBuilder)\b|#\s*\[\s*cfg\b/.test(line)))) {
    return UNKNOWN("Axum 存在未核验的 layer、嵌套路由或动态装配");
  }
  return { status: "supported", reason: "main.rs 的单一 Router::new 路由链直接交给 axum::serve，未发现 layer 或嵌套装配" };
}

function railsAnonymous(projectRoot: string, point: PathPoint): HopVerification {
  const sources = languageSources(projectRoot, "ruby");
  if (!sources) return UNKNOWN("Rails 项目级 callback 扫描未完成");
  const routes = sources.find((source) => source.file === "config/routes.rb");
  const mapping = /^\s*(?:get|post|put|patch|delete)\s+["'][^"']+["']\s*=>\s*["']([a-z_]+)#([a-z_]+)["']\s*$/.exec(
    routes?.lines[point.line - 1] ?? "");
  if (!routes || !mapping || /\b(?:authenticate|constraints|scope)\b/.test(routes.code.join("\n"))) {
    return UNKNOWN("Rails 路由映射或路由级认证包装无法唯一确认");
  }
  const controller = sources.find((source) => source.file === `app/controllers/${mapping[1]}_controller.rb`);
  const application = sources.find((source) => source.file === "app/controllers/application_controller.rb");
  const expectedClass = mapping[1]!.split("_").map((part) => part[0]?.toUpperCase() + part.slice(1)).join("") + "Controller";
  if (!controller || !application ||
      !new RegExp(`\\bclass\\s+${expectedClass}\\s*<\\s*ApplicationController\\b`).test(controller.code.join("\n")) ||
      !/\bclass\s+ApplicationController\s*<\s*ActionController::Base\b/.test(application.code.join("\n")) ||
      !new RegExp(`\\bdef\\s+${mapping[2]}\\b`).test(controller.code.join("\n")) ||
      sources.some((source) => source.code.some((line) => /\bconfig\.middleware\.|\bRack::Auth\b/.test(line)))) {
    return UNKNOWN("Rails 控制器继承、动作或 Rack 中间件无法独立确认");
  }
  const callbackLines = [application, controller].flatMap((source) => source.lines.flatMap((line, index) =>
    /\b(?:before_action|around_action|prepend_before_action|before_filter|around_filter)\b/.test(source.code[index] ?? "")
      ? [line] : []));
  const callbackNames = callbackLines.map((line) => [...line.matchAll(/:([A-Za-z_]\w*)/g)].map((match) => match[1]!));
  const callbacks = callbackNames.flat();
  const skipped = new Set(controller.lines.flatMap((line, index) =>
    /^\s*skip_before_action\b/.test(controller.code[index] ?? "") && !/\b(?:only|except|if|unless)\s*:/.test(line)
      ? [...line.matchAll(/:([A-Za-z_]\w*)/g)].map((match) => match[1]!) : []));
  const remaining = callbacks.filter((name) => !skipped.has(name));
  if ([application, controller].some((source) => source.code.some((line) => /\b(?:around_action|around_filter)\b/.test(line))) ||
      callbackNames.some((names) => names.length === 0) || remaining.length > 0 ||
      [application, controller].some((source) => source.code.some((line) =>
    /^\s*(?:include|extend|prepend|rescue_from)\b/.test(line)))) {
    return UNKNOWN(`Rails 路由仍有未核验的回调或模块：${remaining.join(", ") || "动态包装"}`);
  }
  return { status: "supported", reason: "Rails 路由绑定的控制器动作已定位，继承回调全部明确跳过且无识别到的 Rack 包装" };
}

function singleFileAnonymous(projectRoot: string, point: PathPoint, language: "ruby" | "rust"): HopVerification {
  const sources = languageSources(projectRoot, language);
  if (!sources) return UNKNOWN(`${language} 项目级过滤器扫描未完成`);
  if (sources.length !== 1 || path.resolve(projectRoot, sources[0]!.file) !== path.resolve(projectRoot, point.file)) {
    return UNKNOWN(`${language} 路由可能受其他源码文件的过滤器或路由装配影响`);
  }
  const code = sources[0]!.code.join("\n");
  if (language === "ruby" && /(?:^|\n)\s*(?:before|use|register|configure|require_relative|load)\b|\bRack::Auth\b/.test(code)) {
    return UNKNOWN("Ruby 项目存在未核验的全局过滤器或动态装载");
  }
  if (language === "rust" && /\.\s*(?:layer|route_layer)\s*\(|\b(?:middleware::from_fn|ServiceBuilder)\b|#\s*\[\s*cfg\b/.test(code)) {
    return UNKNOWN("Rust 项目存在未核验的中间件或编译条件");
  }
  return { status: "supported", reason: `${language} 单文件直接路由未发现项目级认证包装；仅支持这一静态装配形式` };
}

function singleFileExpressAnonymous(projectRoot: string, point: PathPoint): HopVerification {
  const sources = languageSources(projectRoot, "brace");
  if (!sources) return UNKNOWN("JavaScript/TypeScript 项目级中间件扫描未完成");
  const scripts = sources.filter((source) => /\.[cm]?[jt]sx?$/.test(source.file));
  if (scripts.length !== 1 || path.resolve(projectRoot, scripts[0]!.file) !== path.resolve(projectRoot, point.file)) {
    return UNKNOWN("JavaScript/TypeScript 路由可能受其他源码文件的中间件或路由装配影响");
  }
  const source = scripts[0]!;
  const line = source.lines[point.line - 1] ?? "";
  const code = source.code.join("\n");
  const raw = source.lines.join("\n");
  if (!/(?:^|\n)\s*(?:import\s+express\s+from\s*["']express["']|const\s+express\s*=\s*require\s*\(\s*["']express["']\s*\))/m.test(raw) ||
      !/(?:^|\n)\s*const\s+app\s*=\s*express\s*\(\s*\)/.test(code)) {
    return UNKNOWN("Express app 实例无法在单文件中绑定");
  }
  const registration = /^\s*app\.(?:get|post|put|patch|delete)\s*\(\s*["']\/[^"']*["']\s*,\s*([A-Za-z_$][\w$]*)\s*\)\s*;?\s*$/.exec(line);
  if (!registration || !new RegExp(`(?:^|\\n)\\s*(?:async\\s+)?function\\s+${registration[1]}\\s*\\(`).test(code)) {
    return UNKNOWN("Express 路由不是可唯一绑定的单处理函数注册");
  }
  if (/\b(?:app|router)\s*\.\s*(?:use|all|route)\s*\(|\bapp\s*\.\s*(?:get|post|put|patch|delete)\s*=|\b(?:requireAuth|authenticate|authorize|passport|middleware|beforeEach|express\.Router|session|jwt|token|authorization)\b|\breq\s*\.\s*(?:user|isAuthenticated)\b/i.test(code)) {
    return UNKNOWN("Express 项目存在未核验的认证中间件或路由装配");
  }
  return { status: "supported", reason: "单文件 Express app 路由无中间件注册且仅有一个处理函数" };
}

function pythonAnonymous(projectRoot: string, point: PathPoint): HopVerification {
  const sources = languageSources(projectRoot, "python");
  if (!sources) return UNKNOWN("Python 项目级认证包装扫描未完成");
  const route = sources.find((source) => path.resolve(projectRoot, source.file) === path.resolve(projectRoot, point.file));
  const pointIndex = point.line - 1;
  const handlerIndex = route?.code.findLastIndex((line, index) =>
    index <= pointIndex && /^\s*(?:async\s+)?def\s+\w+\s*\(/.test(line)) ?? -1;
  const handlerIndent = /^\s*/.exec(route?.code[handlerIndex] ?? "")?.[0].length ?? 0;
  if (!route || handlerIndex < 0 || route.code.slice(handlerIndex + 1, pointIndex + 1).some((line) =>
    line.trim() && (/^\s*/.exec(line)?.[0].length ?? 0) <= handlerIndent)) {
    return UNKNOWN("Python 路由处理函数无法唯一定位");
  }
  const preceding = route.lines.slice(Math.max(0, handlerIndex - 4), handlerIndex)
    .filter((line) => line.trim() && !/^\s*#/.test(line));
  const decorators = preceding.filter((line) => /^\s*@/.test(line));
  if (decorators.length !== 1 || preceding.at(-1) !== decorators[0] ||
      !/^\s*@\s*(?:app|router|blueprint)\s*\.\s*(?:route|get|post|put|patch|delete)\s*\(/.test(decorators[0]!)) {
    return UNKNOWN("Python 路由存在额外装饰器或没有直接路由装饰器");
  }
  const appBindings = route.code.filter((line) => /^\s*app\s*=/.test(line));
  const flaskImports = route.lines.flatMap((line, index) => {
    const names = /^\s*from\s+flask\s+import\s+([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*$/.exec(line)?.[1];
    return names?.split(",").map((item) => item.trim()).includes("Flask") &&
      /^\s*from\s+flask\s+import\s+/.test(route.code[index] ?? "") ? [index] : [];
  });
  const flaskImportAt = flaskImports[0] ?? -1;
  const appBindingAt = route.code.findIndex((line) => /^\s*app\s*=/.test(line));
  if (!/^\s*@\s*app\s*\.\s*(?:route|get|post|put|patch|delete)\s*\(/.test(decorators[0]!) ||
      flaskImports.length !== 1 ||
      flaskImportAt >= appBindingAt || appBindingAt >= handlerIndex ||
      appBindings.length !== 1 || !/^\s*app\s*=\s*Flask\s*\(/.test(appBindings[0]!) ||
      route.code.some((line) => /^\s*(?:Flask\s*=|def\s+Flask\b|class\s+Flask\b)/.test(line))) {
    return UNKNOWN("Python app 路由缺少同文件的 Flask 实例绑定；其他框架装配仍需独立核验");
  }
  if (sources.some((source) => source.code.some((line) =>
    /\b(?:before_request|middleware|add_middleware|wsgi_app|login_required|permission_required|authentication_classes|permission_classes|LoginRequiredMixin|AuthenticationMiddleware)\b/i.test(line)))) {
    return UNKNOWN("Python 项目存在未核验的全局或路由级认证机制");
  }
  return { status: "supported", reason: "Python 直接路由装饰器无其他包装，项目源码未发现认证中间件" };
}

/** A supported route alone is not evidence that an unauthenticated request can reach it. */
export function verifyStaticAnonymousEntry(projectRoot: string, point: PathPoint): HopVerification {
  const language = languageForFile(point.file)?.verifier;
  if (!hasAnonymousEntryCheck(point.file)) return UNKNOWN("该语言尚无独立的项目级认证边界规则");
  const entry = verifyStaticPublicEntry(projectRoot, point);
  if (entry.status !== "supported") return entry;
  if (language === "java") return springAnonymous(projectRoot, point, language);
  if (language === "kotlin") return routePath(projectRoot, point)
    ? springAnonymous(projectRoot, point, language) : http4kAnonymous(projectRoot, point);
  if (language === "rust") return /(?:^|\/)src\/main\.rs$/.test(point.file)
    ? axumProjectAnonymous(projectRoot, point) : singleFileAnonymous(projectRoot, point, language);
  if (language === "ruby") return /(?:^|\/)config\/routes\.rb$/.test(point.file)
    ? railsAnonymous(projectRoot, point) : singleFileAnonymous(projectRoot, point, language);
  if (language === "brace" && /\.[cm]?[jt]sx?$/.test(point.file)) return singleFileExpressAnonymous(projectRoot, point);
  if (language === "python") return pythonAnonymous(projectRoot, point);
  return UNKNOWN("无法定位语言专项认证规则");
}
