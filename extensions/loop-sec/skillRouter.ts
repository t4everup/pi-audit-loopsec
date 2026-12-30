/** On-demand routing and provenance for the operator's Pi audit skills. */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { createHash } from "node:crypto";

import { secStateDir, nowIso } from "./store.js";
import type { TargetManifest } from "./targetManifest.js";

export function piSkillsDir(): string {
  const root = process.env.PI_CODING_AGENT_DIR ?? path.join(os.homedir(),
    process.env.GOALSEC_HOST === "omp" ? ".omp" : ".pi", "agent");
  return path.join(root, "skills");
}

const CATEGORY: Record<string, RegExp> = {
  injection: /注入|sql|command.injection|cmdi|sqli|ldap|spel|ognl|ssti|template.injection/i,
  file: /文件|上传|下载|路径|读取|写入|file|upload|download|path.traversal/i,
  frontend: /xss|csrf|前端|重定向|redirect|crlf|cors/i,
  serialization: /反序列|序列化|xxe|deserialize|unserialize|gadget/i,
  "auth-config": /认证|授权|越权|权限|配置|auth|idor|privilege|access.control/i,
  framework: /框架|组件|中间件|framework|spring|laravel|thinkphp|shiro|struts/i,
  "exploit-chain": /利用链|组合链|攻击链|chain|rce|接管/i,
};

export function suggestSkillNames(manifest: TargetManifest, topic = ""): string[] {
  const names = new Set<string>();
  const languages = manifest.sourceLanguages;
  const hasJava = Boolean(languages.java || languages.kotlin || manifest.artifacts.some((item) => ["jar", "war", "apk", "class"].includes(item.kind)));
  const hasPhp = Boolean(languages.php);
  if (hasJava) names.add("java-audit-pipeline");
  if (hasPhp) names.add("php-audit-pipeline");
  for (const item of manifest.artifacts) {
    if (["jar", "war", "apk"].includes(item.kind)) names.add("jadx-re-skill");
    if (item.kind === "dotnet") names.add("net-re-skill");
    if (item.kind === "pyc") names.add("pyc-re-skill");
    if (item.kind === "elf" || item.kind === "pe") names.add("binary-exploitation-methodology");
    if (item.kind === "ida") names.add("ida-agent-bridge");
  }
  for (const [category, pattern] of Object.entries(CATEGORY)) {
    if (!pattern.test(topic)) continue;
    if (hasJava) names.add(`java-${category}-audit`.replace("java-exploit-chain-audit", "java-exploit-chain"));
    if (hasPhp) names.add(`php-${category}-audit`.replace("php-exploit-chain-audit", "php-exploit-chain"));
  }
  return [...names].filter((name) => fs.existsSync(path.join(piSkillsDir(), name, "SKILL.md")));
}

export function skillSummary(name: string): string {
  if (!/^[a-z0-9-]+$/.test(name)) return "";
  try {
    const front = fs.readFileSync(path.join(piSkillsDir(), name, "SKILL.md"), "utf8").split("---", 3)[1] ?? "";
    const lines = front.split("\n");
    const index = lines.findIndex((line) => /^description:\s*/.test(line));
    if (index < 0) return "";
    const inline = lines[index]!.replace(/^description:\s*/, "").replace(/^['\"]|['\"]$/g, "").trim();
    return (inline === "|" || inline === ">" ? lines.slice(index + 1).filter((line) => /^\s+\S/.test(line)).slice(0, 2).join(" ").trim() : inline).slice(0, 180);
  } catch { return ""; }
}

export function loadRoutedSkill(projectRoot: string, name: string): { ok: true; file: string; sha256: string; content: string } | { ok: false; error: string } {
  if (!/^[a-z0-9-]+$/.test(name)) return { ok: false, error: "invalid skill name" };
  const file = path.join(piSkillsDir(), name, "SKILL.md");
  try {
    const stat = fs.statSync(file);
    if (!stat.isFile() || stat.size > 120_000) return { ok: false, error: "skill file is missing or too large" };
    const content = fs.readFileSync(file, "utf8");
    const sha256 = createHash("sha256").update(content).digest("hex");
    const log = path.join(secStateDir(projectRoot), "skill-use.jsonl");
    fs.mkdirSync(path.dirname(log), { recursive: true });
    fs.appendFileSync(log, JSON.stringify({ at: nowIso(), name, file, sha256 }) + "\n", "utf8");
    return { ok: true, file, sha256, content };
  } catch { return { ok: false, error: `${name} is unavailable in ${piSkillsDir()}` }; }
}
