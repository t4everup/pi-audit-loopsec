import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { capabilityLeads } from "../extensions/loop-sec/capabilityGraph.ts";
import { sourceCandidateInventory } from "../extensions/loop-sec/sourceInventory.ts";

test("RCE exploration includes conditional intermediate capabilities and ranks observed ones", () => {
  const leads = capabilityLeads(["rce-arbitrary", "ssrf"], ["file-write"]);
  const write = leads.find((item) => item.capability === "file-write");
  const upload = leads.find((item) => item.capability === "file-upload");
  assert.ok(write && upload);
  assert.match(write.requires, /loaded|interpreted|executed/);
  assert.ok(write.priority < upload.priority, "an observed intermediate capability receives higher review priority");
});

test("source scan finds a cross-category write point without treating comments as entries", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-capability-"));
  fs.writeFileSync(path.join(root, "routes.js"), [
    "// app.get('/fake', handler);",
    "const decoy = \"fetch(url)\";",
    "app.get('/image', handler);",
    "fetch(url);",
    "fs.createWriteStream(outputPath);",
    "pattern.exec(input);",
  ].join("\n"));
  fs.mkdirSync(path.join(root, "data", "codefixes"), { recursive: true });
  fs.writeFileSync(path.join(root, "data", "codefixes", "example.js"), "app.get('/example', handler); fetch(url);\n");
  const inventory = sourceCandidateInventory(root, ["rce-arbitrary", "ssrf"]);
  assert.equal(inventory.truncated, false);
  assert.equal(inventory.excludedFiles, 1, "shipped code-fix examples are counted but not audited as application routes");
  assert.deepEqual(inventory.candidates.map((item) => `${item.kind}:${item.capability ?? ""}:${item.line}`),
    ["entry::3", "sink::4", "bridge:file-write:5"]);
  assert.match(inventory.candidates[2]!.relation ?? "", /file-write → rce/);
});

test("candidate scan treats migrations and browser requests as low-signal for a server-side RCE chain", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-runtime-"));
  for (const dir of ["server/migration", "src/components", "public"]) fs.mkdirSync(path.join(root, dir), { recursive: true });
  fs.writeFileSync(path.join(root, "server", "outbound.ts"), "fetch(userUrl);\n");
  fs.writeFileSync(path.join(root, "server/migration", "init.ts"), "db.query('CREATE TABLE users');\n");
  fs.writeFileSync(path.join(root, "src/components", "Button.tsx"), "fetch('/api/v1/item');\n");
  fs.writeFileSync(path.join(root, "public", "sw.js"), "fetch(event.request);\n");
  const inventory = sourceCandidateInventory(root, ["rce-arbitrary"], ["ssrf"]);
  assert.deepEqual(inventory.candidates.filter((item) => item.capability === "ssrf")
    .map((item) => [item.file, item.mandatory]),
    [["server/outbound.ts", true], ["src/components/Button.tsx", false]]);
  assert.equal(inventory.candidates.some((item) => item.capability === "sqli"), false);
});
