import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { verifyDeferredCallHop, verifyDirectCallHop, verifyLocalFlowHop, verifyStoredFileHop, verifyTerminalImpact } from "../extensions/loop-sec/pathVerifier.ts";
import { sourceCandidateInventory } from "../extensions/loop-sec/sourceInventory.ts";

function source(file: string, lines: string[]): { root: string; write: () => void } {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-chain-"));
  const write = () => fs.writeFileSync(path.join(root, file), lines.join("\n") + "\n");
  write();
  return { root, write };
}

test("a synchronous file artifact can connect a controlled write to a later execution in one function", () => {
  const lines = ['import * as fs from "node:fs";', "function run(input) {",
    ' fs.writeFileSync("/tmp/loopsec-payload", input);',
    ' const code = fs.readFileSync("/tmp/loopsec-payload", "utf8");',
    " eval(code);", "}"];
  const { root, write } = source("app.ts", lines);
  const transfer = { product: "file-content", object: "/tmp/loopsec-payload", consumption: "file-read" };
  const stored = verifyStoredFileHop(root, { file: "app.ts", line: 3 }, { file: "app.ts", line: 4 }, "input", transfer);
  assert.equal(stored.status, "supported");
  assert.equal(stored.received, "code");
  assert.equal(verifyLocalFlowHop(root, { file: "app.ts", line: 4 }, { file: "app.ts", line: 5 }, "code").status, "supported");
  assert.equal(verifyTerminalImpact(root, { file: "app.ts", line: 5 }, "rce-arbitrary", "code").status, "supported");
  lines[3] = ' const code = fs.readFileSync("/tmp/other", "utf8");';
  write();
  assert.equal(verifyStoredFileHop(root, { file: "app.ts", line: 3 }, { file: "app.ts", line: 4 }, "input", transfer).status, "unknown");
  lines[3] = ' const code = fs.readFileSync("/tmp/loopsec-payload", "utf8");';
  lines[2] = ' fs.writeFileSync("/tmp/loopsec-payload", "fixed");';
  write();
  assert.equal(verifyStoredFileHop(root, { file: "app.ts", line: 3 }, { file: "app.ts", line: 4 }, "input", transfer).status, "unknown");
});

test("a cross-function file handoff needs a located post-write trigger", () => {
  const lines = ['import * as fs from "node:fs";', "function run(input) {",
    ' fs.writeFileSync("/tmp/loopsec-payload", input);', " process.nextTick(consume);", "}",
    "function consume() {", ' const code = fs.readFileSync("/tmp/loopsec-payload", "utf8");',
    " eval(code);", "}"];
  const { root, write } = source("app.ts", lines);
  const transfer = { product: "file-content", object: "/tmp/loopsec-payload", consumption: "file-read",
    trigger: { file: "app.ts", line: 4 } };
  assert.equal(verifyStoredFileHop(root, { file: "app.ts", line: 3 }, { file: "app.ts", line: 7 }, "input", transfer).status, "supported");
  assert.equal(verifyStoredFileHop(root, { file: "app.ts", line: 3 }, { file: "app.ts", line: 7 }, "input",
    { ...transfer, trigger: undefined }).status, "unknown");
  lines[3] = " process.nextTick(other);";
  write();
  assert.equal(verifyStoredFileHop(root, { file: "app.ts", line: 3 }, { file: "app.ts", line: 7 }, "input", transfer).status, "unknown");
  lines[1] = "function run(input, consume) {";
  lines[3] = " process.nextTick(consume);";
  write();
  assert.equal(verifyStoredFileHop(root, { file: "app.ts", line: 3 }, { file: "app.ts", line: 7 }, "input", transfer).status, "unknown");
});

test("a nextTick edge carries an argument into the callback parameter", () => {
  const { root } = source("app.js", ["function run(input) {", " process.nextTick(handle, input);", "}",
    "function handle(code) {", " eval(code);", "}"]);
  const transfer = { product: "callback-argument", object: "handle", consumption: "handler-parameter" };
  const result = verifyDeferredCallHop(root, { file: "app.js", line: 2 }, { file: "app.js", line: 4 }, "input", transfer);
  assert.equal(result.status, "supported");
  assert.equal(result.received, "code");
  assert.equal(verifyDeferredCallHop(root, { file: "app.js", line: 2 }, { file: "app.js", line: 4 }, "input",
    { ...transfer, object: "other" }).status, "unknown");
  const shadowed = source("shadow.js", ["function run(input, handle) {", " process.nextTick(handle, input);", "}",
    "function handle(code) {", " eval(code);", "}"]);
  assert.equal(verifyDeferredCallHop(shadowed.root, { file: "shadow.js", line: 2 },
    { file: "shadow.js", line: 4 }, "input", transfer).status, "unknown");
});

test("effect rules distinguish actual file writes, deserialization and SQL execution", () => {
  const js = source("app.js", ['const fs = require("node:fs");', "function save(data) {",
    ' fs.writeFileSync("/tmp/a", data);', "}"]);
  assert.equal(verifyTerminalImpact(js.root, { file: "app.js", line: 3 }, "file-write", "data").status, "supported");
  const py = source("app.py", ["import pickle", "def load(data):", "    return pickle.loads(data)"]);
  assert.equal(verifyTerminalImpact(py.root, { file: "app.py", line: 3 }, "deserialization", "data").status, "supported");
  const php = source("app.php", ["<?php", "function run($query) {", " mysqli_query($db, $query);", "}"]);
  assert.equal(verifyTerminalImpact(php.root, { file: "app.php", line: 3 }, "sqli", "$query").status, "supported");
  const ruby = source("app.rb", ["def load(data)", " Marshal.load(data)", "end"]);
  assert.equal(verifyTerminalImpact(ruby.root, { file: "app.rb", line: 2 }, "deserialization", "data").status, "supported");
  const rust = source("app.rs", ["fn save(data: String) {", ' std::fs::write("/tmp/a", data);', "}"]);
  assert.equal(verifyTerminalImpact(rust.root, { file: "app.rs", line: 2 }, "file-write", "data").status, "supported");
  const kotlin = source("app.kt", ["class Audit {", " fun save(data: ByteArray) {",
    '  java.nio.file.Files.write(java.nio.file.Path.of("/tmp/a"), data)', " }", "}"]);
  assert.equal(verifyTerminalImpact(kotlin.root, { file: "app.kt", line: 3 }, "file-write", "data").status, "supported");
  kotlin.write();
});

test("query builders and data-only parsers do not claim an executed SQL or unsafe deserializer", () => {
  const rust = source("app.rs", ["async fn query(sql: String) {", " sqlx::query(sql);", "}"]);
  assert.equal(verifyTerminalImpact(rust.root, { file: "app.rs", line: 2 }, "sqli", "sql").status, "unknown");
  const js = source("app.js", ["function parse(data) {", " JSON.parse(data);", "}"]);
  assert.equal(verifyTerminalImpact(js.root, { file: "app.js", line: 2 }, "deserialization", "data").status, "unknown");
  const py = source("app.py", ["import pickle", "def load(data):", "    return pickle.loads('fixed')"]);
  assert.equal(verifyTerminalImpact(py.root, { file: "app.py", line: 3 }, "deserialization", "data").status, "unknown");
});

test("a quoted backslash does not mask later Kotlin source candidates", () => {
  const kotlin = source("app.kt", ["fun parse(name: String) {", " val safe = name.contains('\\\\')", "}",
    "fun run(cmd: String) {", " Runtime.getRuntime().exec(cmd)", "}"]);
  const inventory = sourceCandidateInventory(kotlin.root, ["rce-arbitrary"]);
  assert.equal(inventory.candidates.some((item) => item.file === "app.kt" && item.line === 5 && item.kind === "sink"), true);
});

test("a comment cannot borrow a later call's syntax marker on the same line", () => {
  const js = source("app.js", ['const fs = require("node:fs");', "function save(data) {",
    ' // fs.writeFileSync("/tmp/a", data); fs.writeFileSync("/tmp/a", data);', "}"]);
  assert.equal(verifyTerminalImpact(js.root, { file: "app.js", line: 3 }, "file-write", "data").status, "unknown");
});

test("dead code and shadowed fs cannot prove an actual file effect", () => {
  const dead = source("dead.js", ['const fs = require("node:fs");', "function save(data) {", " return;",
    ' fs.writeFileSync("/tmp/a", data);', "}"]);
  assert.equal(verifyTerminalImpact(dead.root, { file: "dead.js", line: 4 }, "file-write", "data").status, "unknown");
  const shadowed = source("shadow.js", ['const fs = require("node:fs");', "function save(fs, data) {",
    ' fs.writeFileSync("/tmp/a", data);', "}"]);
  assert.equal(verifyTerminalImpact(shadowed.root, { file: "shadow.js", line: 3 }, "file-write", "data").status, "unknown");
  const directReturn = source("return.js", ['const fs = require("node:fs");', "function save(data) {",
    ' return fs.writeFileSync("/tmp/a", data);', "}"]);
  assert.equal(verifyTerminalImpact(directReturn.root, { file: "return.js", line: 3 }, "file-write", "data").status, "supported");
});

test("a cursor-like method needs a bound SQLite cursor", () => {
  const fake = source("fake.py", ["import sqlite3", "def run(query):", "    cursor = FakeCursor()",
    "    cursor.execute(query)"]);
  assert.equal(verifyTerminalImpact(fake.root, { file: "fake.py", line: 4 }, "sqli", "query").status, "unknown");
  const actual = source("actual.py", ["import sqlite3", "def run(query):",
    '    conn = sqlite3.connect(":memory:")', "    cursor = conn.cursor()", "    cursor.execute(query)"]);
  assert.equal(verifyTerminalImpact(actual.root, { file: "actual.py", line: 5 }, "sqli", "query").status, "supported");
});

test("imported module names shadowed by parameters cannot establish effects", () => {
  const python = source("shadow.py", ["import pickle", "def load(pickle, data):", "    return pickle.loads(data)"]);
  assert.equal(verifyTerminalImpact(python.root, { file: "shadow.py", line: 3 }, "deserialization", "data").status, "unknown");
  const go = source("shadow.go", ["package main", 'import "os"',
    "func save(os FakeFS, data []byte) {", ' os.WriteFile("/tmp/a", data, 0600)', "}"]);
  assert.equal(verifyTerminalImpact(go.root, { file: "shadow.go", line: 4 }, "file-write", "data").status, "unknown");
  const actualGo = source("actual.go", ["package main", 'import "os"',
    "func save(data []byte) {", ' os.WriteFile("/tmp/a", data, 0600)', "}"]);
  assert.equal(verifyTerminalImpact(actualGo.root, { file: "actual.go", line: 4 }, "file-write", "data").status, "supported");
});

test("another file mutation between write and read prevents a storage-edge verdict", () => {
  const { root } = source("app.js", ['const fs = require("node:fs");', "function run(input) {",
    ' fs.writeFileSync("/tmp/a", input);', ' fs.copyFileSync("/tmp/b", "/tmp/a");',
    ' const code = fs.readFileSync("/tmp/a", "utf8");', " eval(code);", "}"]);
  assert.equal(verifyStoredFileHop(root, { file: "app.js", line: 3 }, { file: "app.js", line: 5 }, "input",
    { product: "file-content", object: "/tmp/a", consumption: "file-read" }).status, "unknown");
});

test("an Axum module route binds only its declared handler and rejects an added layer", () => {
  const lines = ["mod cmdi;", "mod fixed;", "use axum::{routing::post, Router};", "async fn main() {",
    " let app = Router::new()", ' .route("/ping", post(cmdi::ping))', " ;", "}"];
  const app = source("main.rs", lines);
  fs.writeFileSync(path.join(app.root, "cmdi.rs"), ["use axum::extract::Form;",
    "pub async fn ping(Form(params): Form<PingParameters>) -> String {", " params.host", "}"].join("\n"));
  fs.writeFileSync(path.join(app.root, "fixed.rs"), ["use axum::extract::Form;",
    "pub async fn ping(Form(params): Form<PingParameters>) -> String {", " params.host", "}"].join("\n"));
  const from = { file: "main.rs", line: 6 };
  assert.equal(verifyDirectCallHop(app.root, from, { file: "cmdi.rs", line: 2 }, "params").status, "supported");
  assert.equal(verifyDirectCallHop(app.root, from, { file: "fixed.rs", line: 2 }, "params").status, "unknown");
  lines.splice(5, 0, " .layer(auth_layer())");
  app.write();
  assert.equal(verifyDirectCallHop(app.root, { file: "main.rs", line: 7 },
    { file: "cmdi.rs", line: 2 }, "params").status, "unknown");
  lines.splice(5, 1);
  lines[2] = "use axum::{Router};";
  app.write();
  assert.equal(verifyDirectCallHop(app.root, from, { file: "cmdi.rs", line: 2 }, "params").status, "unknown");
});
