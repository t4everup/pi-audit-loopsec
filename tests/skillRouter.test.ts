import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { discoverTarget } from "../extensions/loop-sec/targetManifest.ts";
import { loadRoutedSkill, piSkillsDir, suggestSkillNames } from "../extensions/loop-sec/skillRouter.ts";

test("OMP skill routing selects the OMP agent directory without changing Pi's default", () => {
  const agentDir = process.env.PI_CODING_AGENT_DIR;
  const host = process.env.GOALSEC_HOST;
  delete process.env.PI_CODING_AGENT_DIR;
  process.env.GOALSEC_HOST = "omp";
  assert.equal(piSkillsDir(), path.join(os.homedir(), ".omp", "agent", "skills"));
  delete process.env.GOALSEC_HOST;
  assert.equal(piSkillsDir(), path.join(os.homedir(), ".pi", "agent", "skills"));
  if (agentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
  else process.env.PI_CODING_AGENT_DIR = agentDir;
  if (host === undefined) delete process.env.GOALSEC_HOST;
  else process.env.GOALSEC_HOST = host;
});

test("skill routing loads only a relevant installed skill and records its provenance", () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-skill-project-"));
  const agentDir = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-skill-agent-"));
  process.env.PI_CODING_AGENT_DIR = agentDir;
  for (const name of ["java-audit-pipeline", "java-injection-audit", "php-audit-pipeline"]) {
    const dir = path.join(agentDir, "skills", name);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "SKILL.md"), `# ${name}\n`);
  }
  fs.writeFileSync(path.join(cwd, "App.java"), "class App {}\n");
  const manifest = discoverTarget(cwd);
  assert.deepEqual(suggestSkillNames(manifest, "SQL 注入"), ["java-audit-pipeline", "java-injection-audit"]);
  const loaded = loadRoutedSkill(cwd, "java-injection-audit");
  if (!loaded.ok) return assert.fail(loaded.error);
  assert.match(loaded.content, /java-injection-audit/);
  assert.match(loaded.sha256, /^[0-9a-f]{64}$/);
  assert.equal(fs.readFileSync(path.join(cwd, ".pi-loopsec", "skill-use.jsonl"), "utf8").split("\n").filter(Boolean).length, 1);
  assert.equal(loadRoutedSkill(cwd, "../outside").ok, false);
});
