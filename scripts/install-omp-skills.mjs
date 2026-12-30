#!/usr/bin/env node
/** Copy the current Pi audit skills into OMP without altering the Pi originals. */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

const args = process.argv.slice(2);
const value = (key, fallback) => {
  const index = args.indexOf(key);
  return index >= 0 && args[index + 1] ? path.resolve(args[index + 1]) : fallback;
};
const source = value("--source", path.join(os.homedir(), ".pi", "agent", "skills"));
const destination = value("--dest", path.join(os.homedir(), ".omp", "agent", "skills"));
const dryRun = args.includes("--dry-run");
if (!fs.existsSync(source) || !fs.statSync(source).isDirectory()) throw new Error(`Pi skill source is unavailable: ${source}`);
const candidates = fs.readdirSync(source, { withFileTypes: true })
  .filter((entry) => entry.isDirectory() && fs.existsSync(path.join(source, entry.name, "SKILL.md")))
  .map((entry) => entry.name).sort();
const changes = [];
for (const name of candidates) {
  const target = path.join(destination, name);
  if (fs.existsSync(target)) {
    changes.push({ skill: name, action: "existing; review before replacing" });
    continue;
  }
  changes.push({ skill: name, action: dryRun ? "would copy" : "copied" });
  if (dryRun) continue;
  fs.mkdirSync(destination, { recursive: true });
  fs.cpSync(path.join(source, name), target, { recursive: true, errorOnExist: true, force: false });
  const main = path.join(target, "SKILL.md");
  const current = fs.readFileSync(main, "utf8");
  const relocated = current.replaceAll(source, destination);
  if (relocated !== current) fs.writeFileSync(main, relocated, "utf8");
}
process.stdout.write(JSON.stringify({ source, destination, dryRun, total: candidates.length, changes }) + "\n");
