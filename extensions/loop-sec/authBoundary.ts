/** Narrow, project-scoped check for an anonymous HTTP entry. Route registration is checked separately. */
import * as fs from "node:fs";
import * as path from "node:path";
import { walkProject, splitLines } from "./executor.js";
import { loadSettings } from "./settings.js";
import { codeOnly, verifyStaticPublicEntry, type HopVerification, type PathPoint } from "./pathVerifier.js";
import { languageForFile } from "./languageRegistry.js";

type CheckedLanguage = "java" | "kotlin" | "ruby" | "rust";
const CHECKED = new Set<CheckedLanguage>(["java", "kotlin", "ruby", "rust"]);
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

/** A supported route alone is not evidence that an unauthenticated request can reach it. */
export function verifyStaticAnonymousEntry(projectRoot: string, point: PathPoint): HopVerification {
  const language = languageForFile(point.file)?.verifier;
  if (!hasAnonymousEntryCheck(point.file)) return UNKNOWN("该语言尚无独立的项目级认证边界规则");
  const entry = verifyStaticPublicEntry(projectRoot, point);
  if (entry.status !== "supported") return entry;
  if (language === "java" || language === "kotlin") return springAnonymous(projectRoot, point, language);
  if (language === "ruby" || language === "rust") return singleFileAnonymous(projectRoot, point, language);
  return UNKNOWN("无法定位语言专项认证规则");
}
