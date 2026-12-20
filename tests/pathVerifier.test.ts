import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { verifyDirectCallHop, verifyLocalFlowHop, verifyStaticPublicEntry, verifyTerminalImpact } from "../extensions/loop-sec/pathVerifier.ts";

test("same-function flow only accepts an uninterrupted assignment and terminal use", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-flow-"));
  const file = path.join(root, "handler.js");
  fs.writeFileSync(file, "function handler(input) {\n const cmd = input;\n exec(cmd);\n}\n");
  const from = { file: "handler.js", line: 2 };
  const to = { file: "handler.js", line: 3 };
  assert.equal(verifyLocalFlowHop(root, from, to, "cmd").status, "supported");
  assert.equal(verifyTerminalImpact(root, to, "rce-arbitrary", "cmd").status, "supported");
  fs.writeFileSync(file, "function handler(input) {\n exec(input);\n}\n");
  assert.equal(verifyLocalFlowHop(root, { file: "handler.js", line: 1 }, { file: "handler.js", line: 2 }, "input").status, "supported");
  fs.writeFileSync(file, "function handler(input) {\n const cmd = input;\n if (authorized) return;\n exec(cmd);\n}\n");
  assert.equal(verifyLocalFlowHop(root, from, { file: "handler.js", line: 4 }, "cmd").status, "unknown");
  fs.writeFileSync(file, "function handler(input) {\n let cmd = input;\n cmd = fixed;\n exec(cmd);\n}\n");
  assert.equal(verifyLocalFlowHop(root, from, { file: "handler.js", line: 4 }, "cmd").status, "unknown");
});

test("static public entry must be anchored in a route registration", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-route-"));
  fs.writeFileSync(path.join(root, "routes.ts"), "router.get('/x', async (req) => {\n const path = req.path;\n handle(path);\n});\nfunction unrelated(req) { handle(req.path); }\n");
  assert.equal(verifyStaticPublicEntry(root, { file: "routes.ts", line: 3 }).status, "supported");
  assert.equal(verifyStaticPublicEntry(root, { file: "routes.ts", line: 5 }).status, "unknown");
  fs.writeFileSync(path.join(root, "routes.py"), "@app.route('/x')\ndef route(value):\n    handle(value)\n");
  assert.equal(verifyStaticPublicEntry(root, { file: "routes.py", line: 3 }).status, "supported");
});

test("direct call verifier distinguishes a data handoff from two unrelated code locations", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-hop-"));
  fs.writeFileSync(path.join(root, "route.c"), "void run_cmd(char *); void route(char *input) { run_cmd(input); }\n");
  fs.writeFileSync(path.join(root, "sink.c"), "void run_cmd(char *cmd) { system(cmd); }\n");
  assert.equal(verifyDirectCallHop(root, { file: "route.c", line: 1 }, { file: "sink.c", line: 1 }, "input").status,
    "supported");
  fs.writeFileSync(path.join(root, "route.c"), "void run_cmd(char *); void route(char *input) { audit(input); }\n");
  assert.equal(verifyDirectCallHop(root, { file: "route.c", line: 1 }, { file: "sink.c", line: 1 }, "input").status,
    "unknown", "matching line citations and narrative cannot invent a call");
  fs.writeFileSync(path.join(root, "route.c"), "void run_cmd(char *); void route(char *input) { /* run_cmd(input); */ audit(input); }\n");
  assert.equal(verifyDirectCallHop(root, { file: "route.c", line: 1 }, { file: "sink.c", line: 1 }, "input").status,
    "unknown", "a call mentioned in a comment is not a call");
  fs.writeFileSync(path.join(root, "route.c"), 'void run_cmd(char *); void route(char *input) { log("run_cmd(input)"); }\n');
  assert.equal(verifyDirectCallHop(root, { file: "route.c", line: 1 }, { file: "sink.c", line: 1 }, "input").status,
    "unknown", "a call mentioned in a string is not a call");
  fs.writeFileSync(path.join(root, "route.c"), 'void run_cmd(char *); void route(char *input) { run_cmd("fixed"); }\n');
  assert.equal(verifyDirectCallHop(root, { file: "route.c", line: 1 }, { file: "sink.c", line: 1 }, "input").status,
    "unknown", "a constant argument does not carry attacker input");
  fs.writeFileSync(path.join(root, "route.c"), "void run_cmd(char *); void route(char *input) { run_cmd(input); }\n");
  fs.writeFileSync(path.join(root, "sink.c"), 'void run_cmd(char *cmd) { system("fixed"); }\n');
  assert.equal(verifyDirectCallHop(root, { file: "route.c", line: 1 }, { file: "sink.c", line: 1 }, "input").status,
    "unknown", "the receiving function must use the passed parameter");
  fs.writeFileSync(path.join(root, "sink.c"), "void run_cmd(char *cmd) { system(cmd); }\n");
  fs.writeFileSync(path.join(root, "route.c"), "void run_cmd(char *); void route(char *input) { if (authorized()) run_cmd(input); }\n");
  assert.equal(verifyDirectCallHop(root, { file: "route.c", line: 1 }, { file: "sink.c", line: 1 }, "input").status,
    "unknown", "an authentication guard requires separate proof");
  fs.writeFileSync(path.join(root, "route.c"), "void run_cmd(char *); void route(char *input) { authorized() && run_cmd(input); }\n");
  assert.equal(verifyDirectCallHop(root, { file: "route.c", line: 1 }, { file: "sink.c", line: 1 }, "input").status,
    "unknown", "a short-circuit condition is not an unconditional handoff");
  fs.writeFileSync(path.join(root, "route.c"), "void run_cmd(char *);\nvoid route(char *input) {\n if (authorized()) return;\n run_cmd(input);\n}\n");
  assert.equal(verifyDirectCallHop(root, { file: "route.c", line: 4 }, { file: "sink.c", line: 1 }, "input").status,
    "unknown", "a preceding guard on another line must not be ignored");
  fs.writeFileSync(path.join(root, "route.c"), "void run_cmd(char *);\nvoid route(char *input) {\n run_cmd(input);\n}\n");
  assert.equal(verifyDirectCallHop(root, { file: "route.c", line: 3 }, { file: "sink.c", line: 1 }, "input").status,
    "supported", "a direct call on a later line is still recognized");
  fs.writeFileSync(path.join(root, "route.c"), "void run_cmd(char *); void route(char *input) { run_cmd(input); }\n");
  fs.writeFileSync(path.join(root, "sink.c"), "void run_cmd(char *cmd) { if (enabled) system(cmd); }\n");
  assert.equal(verifyDirectCallHop(root, { file: "route.c", line: 1 }, { file: "sink.c", line: 1 }, "input").status,
    "unknown", "a guard before the sink also needs proof");
});

test("direct call verifier follows a Python route argument into the target function", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-hop-"));
  fs.writeFileSync(path.join(root, "route.py"), "from sink import handle\ndef route(value):\n    handle(value)\n");
  fs.writeFileSync(path.join(root, "sink.py"), "def handle(value): exec(value)\n");
  assert.equal(verifyDirectCallHop(root, { file: "route.py", line: 3 }, { file: "sink.py", line: 1 }, "value").status,
    "supported");
  fs.writeFileSync(path.join(root, "route.py"), "from other import handle\ndef route(value):\n    handle(value)\n");
  assert.equal(verifyDirectCallHop(root, { file: "route.py", line: 3 }, { file: "sink.py", line: 1 }, "value").status,
    "unknown", "the import must resolve to the claimed target module");
  fs.mkdirSync(path.join(root, "other"));
  fs.writeFileSync(path.join(root, "other", "sink.py"), "def handle(value): exec(value)\n");
  fs.writeFileSync(path.join(root, "route.py"), "from sink import handle\ndef route(value):\n    handle(value)\n");
  assert.equal(verifyDirectCallHop(root, { file: "route.py", line: 3 }, { file: "other/sink.py", line: 1 }, "value").status,
    "unknown", "same-named modules in different directories cannot be conflated");
  fs.writeFileSync(path.join(root, "route.py"), "from other.sink import handle\ndef route(value):\n    handle(value)\n");
  assert.equal(verifyDirectCallHop(root, { file: "route.py", line: 3 }, { file: "other/sink.py", line: 1 }, "value").status,
    "supported", "the full module path resolves to the cited target");
  fs.writeFileSync(path.join(root, "route.py"), "from other.sink import handle\ndef route(value):\n    handle(value) if authorized else None\n");
  assert.equal(verifyDirectCallHop(root, { file: "route.py", line: 3 }, { file: "other/sink.py", line: 1 }, "value").status,
    "unknown", "a Python conditional expression needs separate reachability proof");
});

test("route registration verifier resolves a handler but leaves middleware gated", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-hop-"));
  fs.writeFileSync(path.join(root, "routes.ts"), 'import { handler } from "./handler";\napp.get("/run", handler);\n');
  fs.writeFileSync(path.join(root, "handler.ts"), "export function handler(req) { fetch(req.url); }\n");
  assert.equal(verifyDirectCallHop(root, { file: "routes.ts", line: 2 }, { file: "handler.ts", line: 1 }, "req").status,
    "supported");
  fs.writeFileSync(path.join(root, "routes.ts"), 'import { handler } from "./handler";\napp.get("/run", requireAuth, handler);\n');
  assert.equal(verifyDirectCallHop(root, { file: "routes.ts", line: 2 }, { file: "handler.ts", line: 1 }, "req").status,
    "unknown", "the middleware must be assessed before this entry path is accepted");
});
