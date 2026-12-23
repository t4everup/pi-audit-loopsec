import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { verifyDeferredCallHop, verifyDirectCallHop, verifyFileReadDisclosure, verifyLocalFlowHop, verifyStaticAttackerInput, verifyStaticPublicEntry, verifyStoredFileHop, verifyTerminalImpact } from "../extensions/loop-sec/pathVerifier.ts";

test("a deferred callback argument binds to an exported function in another file", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-cross-file-callback-"));
  const caller = path.join(root, "caller.ts");
  fs.writeFileSync(caller, 'import { consume } from "./consumer";\nexport function handle(input) {\n process.nextTick(consume, input);\n}\n');
  fs.writeFileSync(path.join(root, "consumer.ts"), "export function consume(value) {\n eval(value);\n}\n");
  const from = { file: "caller.ts", line: 3 };
  const to = { file: "consumer.ts", line: 1 };
  const transfer = { product: "callback-argument", object: "consume", consumption: "handler-parameter" };
  assert.equal(verifyDeferredCallHop(root, from, to, "input", transfer).status, "supported");
  fs.writeFileSync(caller, fs.readFileSync(caller, "utf8").replace('from "./consumer"', 'from "./other"'));
  assert.equal(verifyDeferredCallHop(root, from, to, "input", transfer).status, "unknown");
});

test("a file write reaches an imported later reader only through an exact callback and artifact", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-cross-file-storage-"));
  const writer = path.join(root, "writer.ts");
  const reader = path.join(root, "reader.ts");
  fs.writeFileSync(writer, 'import * as fs from "node:fs";\nimport { consume } from "./reader";\nexport function handle(input) {\n fs.writeFileSync("/tmp/audit-payload", input);\n process.nextTick(consume);\n}\n');
  fs.writeFileSync(reader, 'import * as fs from "node:fs";\nexport function consume() {\n const code = fs.readFileSync("/tmp/audit-payload", "utf8");\n eval(code);\n}\n');
  const from = { file: "writer.ts", line: 4 };
  const to = { file: "reader.ts", line: 3 };
  const transfer = { product: "file-content", object: "/tmp/audit-payload", consumption: "file-read",
    trigger: { file: "writer.ts", line: 5 } };
  assert.equal(verifyStoredFileHop(root, from, to, "input", transfer).status, "supported");
  assert.equal(verifyStoredFileHop(root, from, to, "input", { ...transfer, object: "/tmp/other" }).status, "unknown");
  fs.writeFileSync(writer, fs.readFileSync(writer, "utf8").replace('from "./reader"', 'from "./other"'));
  assert.equal(verifyStoredFileHop(root, from, to, "input", transfer).status, "unknown", "a same-name import from another module cannot bind the reader");
  fs.writeFileSync(writer, fs.readFileSync(writer, "utf8").replace('from "./other"', 'from "./reader"').replace("process.nextTick(consume)", "process.nextTick(other)"));
  assert.equal(verifyStoredFileHop(root, from, to, "input", transfer).status, "unknown", "the actual scheduler must call the reader");
});

test("attacker input needs a framework or browser source rather than an arbitrary parameter", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-input-origin-"));
  fs.writeFileSync(path.join(root, "api.py"),
    'from flask import Flask, request\n\napp = Flask(__name__)\n@app.get("/read")\ndef read():\n    path = request.args.get("path")\n    return open(path, "r").read()\n');
  assert.equal(verifyStaticAttackerInput(root, { file: "api.py", line: 6 }, "path").status, "supported");
  assert.equal(verifyStaticPublicEntry(root, { file: "api.py", line: 7 }).status, "supported",
    "a statement deeper in the decorated handler still belongs to its route");
  fs.writeFileSync(path.join(root, "api.py"), fs.readFileSync(path.join(root, "api.py"), "utf8").replace('get("path")', 'get("path", "")'));
  assert.equal(verifyStaticAttackerInput(root, { file: "api.py", line: 6 }, "path").status, "supported",
    "a literal default does not remove attacker control of a supplied field");
  assert.equal(verifyFileReadDisclosure(root, { file: "api.py", line: 7 }).status, "supported");
  fs.writeFileSync(path.join(root, "api.py"), fs.readFileSync(path.join(root, "api.py"), "utf8")
    .replace('    return open(path, "r").read()', '    a = 1\n    b = 2\n    c = 3\n    return open(path, "r").read()'));
  assert.equal(verifyStaticPublicEntry(root, { file: "api.py", line: 10 }).status, "supported",
    "route binding follows the handler body beyond a three-line window");
  fs.writeFileSync(path.join(root, "api.py"), 'def read(path):\n    return open(path, "r").read()\n');
  assert.equal(verifyStaticAttackerInput(root, { file: "api.py", line: 1 }, "path").status, "unknown");
  assert.equal(verifyFileReadDisclosure(root, { file: "api.py", line: 2 }).status, "unknown");
  fs.writeFileSync(path.join(root, "api.py"),
    'from flask import Flask\napp = Flask(__name__)\n@app.get("/read")\ndef read(path):\n    return open(path, "r").read()\n');
  assert.equal(verifyStaticAttackerInput(root, { file: "api.py", line: 4 }, "path").status, "unknown",
    "a handler parameter must be bound by the route path");
  fs.writeFileSync(path.join(root, "api.py"),
    'from flask import Flask\napp = Flask(__name__)\n@app.get("/read/<path>")\ndef read(path):\n    return open(path, "r").read()\n');
  assert.equal(verifyStaticAttackerInput(root, { file: "api.py", line: 4 }, "path").status, "supported");
  fs.writeFileSync(path.join(root, "api.py"),
    'from flask import Flask\napp = Flask(__name__)\n@app.get("/read/<path>")\ndef other(path): return path\ndef read(path):\n    return open(path, "r").read()\n');
  assert.equal(verifyStaticAttackerInput(root, { file: "api.py", line: 5 }, "path").status, "unknown",
    "a previous function's decorator cannot register the next function");
  assert.equal(verifyStaticPublicEntry(root, { file: "api.py", line: 6 }).status, "unknown",
    "a later undecorated function cannot borrow a prior route");
  assert.equal(verifyFileReadDisclosure(root, { file: "api.py", line: 6 }).status, "unknown");
  fs.writeFileSync(path.join(root, "view.js"),
    'function show() {\n const input = location.hash.slice(1);\n document.body.innerHTML = input;\n}\nwindow.addEventListener("hashchange", show);\n');
  assert.equal(verifyStaticAttackerInput(root, { file: "view.js", line: 2 }, "input").status, "supported");
  fs.writeFileSync(path.join(root, "view.js"),
    'function show() {\n const input = location.hash.slice(1);\n document.body.innerHTML = input;\n}\nfunction never() { window.addEventListener("hashchange", show); }\n');
  assert.equal(verifyStaticAttackerInput(root, { file: "view.js", line: 2 }, "input").status, "unknown");
  fs.writeFileSync(path.join(root, "view.js"), "function show(input) { document.body.innerHTML = input; }\n");
  assert.equal(verifyStaticAttackerInput(root, { file: "view.js", line: 1 }, "input").status, "unknown");
});

test("same-function flow only accepts an uninterrupted assignment and terminal use", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-flow-"));
  const file = path.join(root, "handler.js");
  fs.writeFileSync(file, "function handler(input) {\n const cmd = input;\n exec(cmd);\n}\n");
  const from = { file: "handler.js", line: 2 };
  const to = { file: "handler.js", line: 3 };
  assert.equal(verifyLocalFlowHop(root, from, to, "cmd").status, "supported");
  assert.equal(verifyTerminalImpact(root, to, "rce-arbitrary", "cmd").status, "supported");
  assert.equal(verifyTerminalImpact(root, to, "file-read", "cmd").status, "unknown",
    "an impact without a terminal rule cannot be silently certified");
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

test("PHP Laravel route and local flow are checked, while middleware and unrelated controllers stay unknown", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-php-"));
  fs.mkdirSync(path.join(root, "routes"));
  fs.mkdirSync(path.join(root, "app/Http/Controllers"), { recursive: true });
  const routes = path.join(root, "routes/web.php");
  const controller = path.join(root, "app/Http/Controllers/SetupController.php");
  fs.writeFileSync(routes, `<?php\nuse App\\Http\\Controllers\\SetupController;\nRoute::post('/setup', [SetupController::class, 'doSetup']);\n`);
  fs.writeFileSync(controller, `<?php\nclass SetupController {\n public function doSetup($request) {\n  $cmd = $request;\n  proc_open($cmd, [], $pipes);\n }\n}\n`);
  assert.equal(verifyStaticPublicEntry(root, { file: "routes/web.php", line: 3 }).status, "supported");
  const routeHop = verifyDirectCallHop(root, { file: "routes/web.php", line: 3 },
    { file: "app/Http/Controllers/SetupController.php", line: 3 }, "$request");
  assert.equal(routeHop.status, "supported", routeHop.reason);
  assert.equal(verifyLocalFlowHop(root, { file: "app/Http/Controllers/SetupController.php", line: 4 },
    { file: "app/Http/Controllers/SetupController.php", line: 5 }, "$cmd").status, "supported");
  assert.equal(verifyTerminalImpact(root, { file: "app/Http/Controllers/SetupController.php", line: 5 },
    "rce-arbitrary", "$cmd").status, "supported");
  fs.writeFileSync(routes, `<?php\nuse App\\Http\\Controllers\\SetupController;\nRoute::post('setup', [SetupController::class, 'doSetup'])->middleware('guest');\n`);
  fs.writeFileSync(controller, `<?php\nclass SetupController {\n public function doSetup(StoreSetupRequest $request)\n {\n  $cmd = $request;\n  proc_open($cmd, [], $pipes);\n }\n}\n`);
  assert.equal(verifyStaticPublicEntry(root, { file: "routes/web.php", line: 3 }).status, "supported");
  assert.equal(verifyDirectCallHop(root, { file: "routes/web.php", line: 3 },
    { file: "app/Http/Controllers/SetupController.php", line: 3 }, "$request").status, "supported");
  assert.equal(verifyLocalFlowHop(root, { file: "app/Http/Controllers/SetupController.php", line: 5 },
    { file: "app/Http/Controllers/SetupController.php", line: 6 }, "$cmd").status, "supported");
  fs.writeFileSync(routes, `<?php\nuse App\\Http\\Controllers\\OtherController;\nRoute::post('/setup', [SetupController::class, 'doSetup']);\n`);
  assert.equal(verifyDirectCallHop(root, { file: "routes/web.php", line: 3 },
    { file: "app/Http/Controllers/SetupController.php", line: 3 }, "$request").status, "unknown");
  fs.writeFileSync(routes, `<?php\nuse App\\Http\\Controllers\\SetupController;\nRoute::post('/setup', [SetupController::class, 'doSetup'])->middleware('auth');\n`);
  assert.equal(verifyStaticPublicEntry(root, { file: "routes/web.php", line: 3 }).status, "unknown");
  assert.equal(verifyDirectCallHop(root, { file: "routes/web.php", line: 3 },
    { file: "app/Http/Controllers/SetupController.php", line: 3 }, "$request").status, "unknown");
});
