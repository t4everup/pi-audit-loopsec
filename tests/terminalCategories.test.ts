import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { verifyAuthBypassFlowHop, verifyTerminalImpact } from "../extensions/loop-sec/pathVerifier.ts";
import { sourceCandidateInventory } from "../extensions/loop-sec/sourceInventory.ts";

function fixture(file: string, body: string): { root: string; write: (text: string) => void } {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-terminal-"));
  const write = (text: string) => fs.writeFileSync(path.join(root, file), text);
  write(body);
  return { root, write };
}

test("file-read requires an actual read of the received path", () => {
  const file = "reader.js";
  const { root, write } = fixture(file,
    'import * as fs from "node:fs";\nfunction read(path) {\n return fs.readFileSync(path, "utf8");\n}\n');
  const point = { file, line: 3 };
  assert.equal(verifyTerminalImpact(root, point, "file-read", "path").status, "supported");
  write('import * as fs from "node:fs";\nfunction read(path) {\n const bytes = fs.readFileSync(path, "utf8");\n}\n');
  assert.equal(verifyTerminalImpact(root, point, "file-read", "path").status, "unknown",
    "reading and discarding bytes does not prove disclosure");
  write('import * as fs from "node:fs";\nfunction read(path) {\n const fd = fs.openSync(path, "r");\n}\n');
  assert.equal(verifyTerminalImpact(root, point, "file-read", "path").status, "unknown",
    "opening a descriptor alone does not show bytes were read");
  write('import * as fs from "node:fs";\nfunction read(path) {\n const bytes = fs.readFileSync("/fixed", "utf8");\n}\n');
  assert.equal(verifyTerminalImpact(root, point, "file-read", "path").status, "unknown");
  write('import * as fs from "node:fs";\nfunction read(path, fs) {\n return fs.readFileSync(path, "utf8");\n}\n');
  assert.equal(verifyTerminalImpact(root, point, "file-read", "path").status, "unknown");
  fs.writeFileSync(path.join(root, "reader.py"), 'def read(path):\n    return open(path, "r").read()\n');
  assert.equal(verifyTerminalImpact(root, { file: "reader.py", line: 2 }, "file-read", "path").status, "supported");
  fs.writeFileSync(path.join(root, "reader.py"), 'def read(path):\n    bytes = open(path, "r").read()\n');
  assert.equal(verifyTerminalImpact(root, { file: "reader.py", line: 2 }, "file-read", "path").status, "unknown");
});

test("XSS effect needs direct unescaped DOM markup assignment", () => {
  const file = "view.js";
  const { root, write } = fixture(file, "function show(input) {\n document.body.innerHTML = input;\n}\n");
  const point = { file, line: 2 };
  assert.equal(verifyTerminalImpact(root, point, "xss", "input").status, "supported");
  write("function show(input) {\n document.body.textContent = input;\n}\n");
  assert.equal(verifyTerminalImpact(root, point, "xss", "input").status, "unknown");
  write("function show(input) {\n document.body.innerHTML = sanitize(input);\n}\n");
  assert.equal(verifyTerminalImpact(root, point, "xss", "input").status, "unknown");
  write("function show(input) {\n document.body.innerHTML = input.replaceAll('<', '&lt;');\n}\n");
  assert.equal(verifyTerminalImpact(root, point, "xss", "input").status, "unknown",
    "a transformed expression cannot be mistaken for direct input assignment");
  write("function show(input, document) {\n document.body.innerHTML = input;\n}\n");
  assert.equal(verifyTerminalImpact(root, point, "xss", "input").status, "unknown");
});

test("browser-only source still contributes XSS review candidates", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-browser-xss-"));
  fs.mkdirSync(path.join(root, "public"));
  fs.writeFileSync(path.join(root, "public/view.js"), "function show(input) { document.body.innerHTML = input; }\n");
  const inventory = sourceCandidateInventory(root, ["xss"]);
  assert.ok(inventory.candidates.some((item) => item.kind === "sink" && item.file === "public/view.js"));
});

test("XXE effect requires parsing with external entities and network enabled", () => {
  const file = "xml.py";
  const line = "    etree.fromstring(data, parser=etree.XMLParser(resolve_entities=True, load_dtd=True, no_network=False))";
  const { root, write } = fixture(file, `from lxml import etree\ndef parse(data):\n${line}\n`);
  const point = { file, line: 3 };
  assert.equal(verifyTerminalImpact(root, point, "xxe", "data").status, "supported");
  assert.ok(sourceCandidateInventory(root, ["xxe"]).candidates.some((item) => item.kind === "sink" && item.line === 3));
  write(`from lxml import etree\ndef parse(data):\n${line.replace("resolve_entities=True", "resolve_entities=False")}\n`);
  assert.equal(verifyTerminalImpact(root, point, "xxe", "data").status, "unknown");
  write("from lxml import etree\ndef parse(data):\n    parser = etree.XMLParser(resolve_entities=True, load_dtd=True, no_network=False)\n");
  assert.equal(verifyTerminalImpact(root, point, "xxe", "data").status, "unknown",
    "constructing a permissive parser is not an XML parse");
  write(`from lxml import etree\ndef parse(data, etree):\n${line}\n`);
  assert.equal(verifyTerminalImpact(root, point, "xxe", "data").status, "unknown");
});

test("auth bypass requires a failed check that still grants admin state", () => {
  const file = "auth.py";
  const body = 'from flask import session\ndef elevate():\n    if not session.get("authenticated"):\n        pass\n    session["is_admin"] = True\n';
  const { root, write } = fixture(file, body);
  const point = { file, line: 5 };
  const transfer = { product: "auth-state", object: "session", consumption: "privilege-grant" };
  assert.equal(verifyTerminalImpact(root, point, "auth-bypass", "session").status, "supported");
  assert.equal(verifyAuthBypassFlowHop(root, { file, line: 2 }, point, "session", transfer).status, "supported");
  assert.ok(sourceCandidateInventory(root, ["auth-bypass"]).candidates.some((item) => item.kind === "sink" && item.line === 5));
  write(body.replace("        pass", "        return"));
  assert.equal(verifyTerminalImpact(root, point, "auth-bypass", "session").status, "unknown");
  write(body.replace('session["is_admin"] = True', 'session["is_admin"] = False'));
  assert.equal(verifyTerminalImpact(root, point, "auth-bypass", "session").status, "unknown");
  write(body.replace("def elevate():", "def elevate(session):"));
  assert.equal(verifyTerminalImpact(root, point, "auth-bypass", "session").status, "unknown",
    "a function parameter named session is not evidence of Flask's server-side session");
  write(body.replace("from flask import session\n", "from flask import session\nsession = {}\n"));
  assert.equal(verifyTerminalImpact(root, { file, line: 6 }, "auth-bypass", "session").status, "unknown",
    "a global rebinding of session cannot stand in for Flask's session object");
});

test("unsupported runtime source is reported separately from auxiliary shell scripts", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-unknown-source-"));
  fs.mkdirSync(path.join(root, "vagrant"));
  fs.mkdirSync(path.join(root, "cgi-bin"));
  fs.writeFileSync(path.join(root, "vagrant/bootstrap.sh"), "#!/bin/sh\necho setup\n");
  fs.writeFileSync(path.join(root, "cgi-bin/handler.sh"), "#!/bin/sh\necho request\n");
  const inventory = sourceCandidateInventory(root, ["rce-arbitrary"]);
  assert.equal(inventory.unsupportedSourceFiles, 1);
  assert.deepEqual(inventory.unsupportedSourceSamples, ["cgi-bin/handler.sh"]);
});
