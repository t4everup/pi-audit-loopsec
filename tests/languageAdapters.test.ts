import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { languageForFile } from "../extensions/loop-sec/languageRegistry.ts";
import { verifyDirectCallHop, verifyLocalFlowHop, verifyStaticPublicEntry, verifyTerminalImpact } from "../extensions/loop-sec/pathVerifier.ts";
import { sourceCandidateInventory } from "../extensions/loop-sec/sourceInventory.ts";

test("Go adapter resolves a direct net/http handler and same-package call, but rejects middleware and a guard", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-go-"));
  const route = [
    "package main", "import (", ' "net/http"', ' "os/exec"', ")",
    "func handler(w http.ResponseWriter, r *http.Request) {", " consume(r.URL.Path)", "}",
    "func consume(input string) {", " run(input)", "}",
    'func main() { http.HandleFunc("/run", handler) }',
  ];
  const sink = ["package main", "import (", ' "net/http"', ' "os/exec"', ")",
    "func run(cmd string) {", " exec.Command(cmd).Run()", "}"];
  fs.writeFileSync(path.join(root, "route.go"), route.join("\n") + "\n");
  fs.writeFileSync(path.join(root, "sink.go"), sink.join("\n") + "\n");
  assert.equal(verifyStaticPublicEntry(root, { file: "route.go", line: 12 }).status, "unknown",
    "a route call embedded inside a function statement needs its own locatable registration line");
  route[11] = "func main() {";
  route.push(' http.HandleFunc("/run", handler)', "}");
  fs.writeFileSync(path.join(root, "route.go"), route.join("\n") + "\n");
  assert.equal(verifyStaticPublicEntry(root, { file: "route.go", line: 13 }).status, "supported");
  assert.equal(verifyDirectCallHop(root, { file: "route.go", line: 13 }, { file: "route.go", line: 6 }, "r").status, "supported");
  assert.equal(verifyDirectCallHop(root, { file: "route.go", line: 10 }, { file: "sink.go", line: 6 }, "input").status, "supported");
  fs.mkdirSync(path.join(root, "other"));
  fs.writeFileSync(path.join(root, "other/sink.go"), sink.join("\n") + "\n");
  assert.equal(verifyDirectCallHop(root, { file: "route.go", line: 10 }, { file: "other/sink.go", line: 6 }, "input").status, "unknown",
    "same package name in a different Go directory is not the same package");
  assert.equal(verifyTerminalImpact(root, { file: "sink.go", line: 7 }, "rce-arbitrary", "cmd").status, "supported");
  route[11] = "func main() { if allowed {";
  route.splice(13, 0, " }");
  fs.writeFileSync(path.join(root, "route.go"), route.join("\n") + "\n");
  assert.equal(verifyStaticPublicEntry(root, { file: "route.go", line: 13 }).status, "unknown",
    "conditional route registration is not a proven entry");
  route[11] = "func main() {";
  route.splice(13, 1);
  sink[6] = " exec.Command(cmd)";
  fs.writeFileSync(path.join(root, "sink.go"), sink.join("\n") + "\n");
  assert.equal(verifyTerminalImpact(root, { file: "sink.go", line: 7 }, "rce-arbitrary", "cmd").status, "unknown",
    "constructing a Go command does not execute it");
  sink[6] = " exec.Command(cmd).Run()";
  fs.writeFileSync(path.join(root, "sink.go"), sink.join("\n") + "\n");
  route[12] = ' http.HandleFunc("/run", auth(handler))';
  fs.writeFileSync(path.join(root, "route.go"), route.join("\n") + "\n");
  assert.equal(verifyStaticPublicEntry(root, { file: "route.go", line: 13 }).status, "unknown");
  assert.equal(verifyDirectCallHop(root, { file: "route.go", line: 13 }, { file: "route.go", line: 6 }, "r").status, "unknown");
  sink[6] = " if allowed { exec.Command(cmd).Run() }";
  fs.writeFileSync(path.join(root, "sink.go"), sink.join("\n") + "\n");
  assert.equal(verifyTerminalImpact(root, { file: "sink.go", line: 7 }, "rce-arbitrary", "cmd").status, "unknown");
  sink[6] = " exec := fake; exec.Command(cmd).Run()";
  fs.writeFileSync(path.join(root, "sink.go"), sink.join("\n") + "\n");
  assert.equal(verifyTerminalImpact(root, { file: "sink.go", line: 7 }, "rce-arbitrary", "cmd").status, "unknown",
    "a local exec variable may shadow the imported package");
});

test("Go adapter follows a local assignment and requires an actual net/http outbound call", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-go-"));
  const file = path.join(root, "fetch.go");
  fs.writeFileSync(file, ['package main', 'import "net/http"', "func fetch(input string) {",
    " url := input", " http.Get(url)", "}"].join("\n") + "\n");
  assert.equal(verifyLocalFlowHop(root, { file: "fetch.go", line: 4 }, { file: "fetch.go", line: 5 }, "url").status, "supported");
  assert.equal(verifyTerminalImpact(root, { file: "fetch.go", line: 5 }, "ssrf", "url").status, "supported");
  fs.writeFileSync(file, ['package main', 'import "net/http"', "func fetch(input string) {",
    " url := input", " url = safe", " http.Get(url)", "}"].join("\n") + "\n");
  assert.equal(verifyLocalFlowHop(root, { file: "fetch.go", line: 4 }, { file: "fetch.go", line: 6 }, "url").status, "unknown");
});

test("Java adapter recognizes explicit anonymous mapping and typed cross-file calls, but leaves guarded paths unknown", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-java-"));
  const route = ["package demo;", "import demo.ShellService;", "@RestController public class Routes {",
    " private ShellService service;", " @PermitAll", ' @GetMapping("/run")',
    " public void handle(String input) {", "  service.run(input);", " }", "}"];
  const sink = ["package demo;", "public class ShellService {", " public void run(String cmd) {",
    "  java.lang.Runtime.getRuntime().exec(cmd);", " }", "}"];
  fs.writeFileSync(path.join(root, "Routes.java"), route.join("\n") + "\n");
  fs.writeFileSync(path.join(root, "ShellService.java"), sink.join("\n") + "\n");
  assert.equal(verifyStaticPublicEntry(root, { file: "Routes.java", line: 7 }).status, "supported");
  assert.equal(verifyDirectCallHop(root, { file: "Routes.java", line: 6 }, { file: "Routes.java", line: 7 }, "input").status, "supported");
  assert.equal(verifyDirectCallHop(root, { file: "Routes.java", line: 8 }, { file: "ShellService.java", line: 3 }, "input").status, "supported");
  assert.equal(verifyTerminalImpact(root, { file: "ShellService.java", line: 4 }, "rce-arbitrary", "cmd").status, "supported");
  sink[3] = "  new java.net.URL(cmd).openConnection();";
  fs.writeFileSync(path.join(root, "ShellService.java"), sink.join("\n") + "\n");
  assert.equal(verifyTerminalImpact(root, { file: "ShellService.java", line: 4 }, "ssrf", "cmd").status, "unknown",
    "creating a URLConnection alone does not perform network I/O");
  sink[3] = "  new java.net.URL(cmd).openConnection().getInputStream();";
  fs.writeFileSync(path.join(root, "ShellService.java"), sink.join("\n") + "\n");
  assert.equal(verifyTerminalImpact(root, { file: "ShellService.java", line: 4 }, "ssrf", "cmd").status, "supported");
  sink[3] = "  java.lang.Runtime.getRuntime().exec(cmd);";
  fs.writeFileSync(path.join(root, "ShellService.java"), sink.join("\n") + "\n");
  route[4] = " @PreAuthorize(\"hasRole('ADMIN')\")";
  fs.writeFileSync(path.join(root, "Routes.java"), route.join("\n") + "\n");
  assert.equal(verifyStaticPublicEntry(root, { file: "Routes.java", line: 7 }).status, "supported",
    "a protected method still has a route; anonymous reachability is checked separately");
  route[4] = " @PermitAll";
  route[3] = " private OtherService service;";
  fs.writeFileSync(path.join(root, "Routes.java"), route.join("\n") + "\n");
  assert.equal(verifyDirectCallHop(root, { file: "Routes.java", line: 8 }, { file: "ShellService.java", line: 3 }, "input").status, "unknown");
  route[3] = " private ShellService service;";
  fs.writeFileSync(path.join(root, "Routes.java"), route.join("\n") + "\n");
  sink.splice(2, 0, " @PreAuthorize(\"hasRole('ADMIN')\")");
  fs.writeFileSync(path.join(root, "ShellService.java"), sink.join("\n") + "\n");
  assert.equal(verifyDirectCallHop(root, { file: "Routes.java", line: 8 }, { file: "ShellService.java", line: 4 }, "input").status, "unknown");
  assert.equal(verifyTerminalImpact(root, { file: "ShellService.java", line: 5 }, "rce-arbitrary", "cmd").status, "unknown");
  sink.splice(2, 1);
  sink[3] = '  java.lang.Runtime.getRuntime().exec("fixed");';
  fs.writeFileSync(path.join(root, "ShellService.java"), sink.join("\n") + "\n");
  assert.equal(verifyTerminalImpact(root, { file: "ShellService.java", line: 4 }, "rce-arbitrary", "cmd").status, "unknown");
});

test("C# adapter verifies a narrow Minimal API path and rejects authorization wrappers", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-csharp-"));
  const file = path.join(root, "Program.cs");
  const lines = ["using System.Diagnostics;", "using System.Net.Http;", "using Microsoft.AspNetCore.Builder;",
    "public class Program {", " static void Main() {", "  var builder = WebApplication.CreateBuilder();",
    "  var app = builder.Build();", '  app.MapGet("/run", Handler).AllowAnonymous();', " }",
    " public static void Handler(string input) {", "  Run(input);", " }",
    " private static void Run(string cmd) {", "  System.Diagnostics.Process.Start(cmd);", " }", "}"];
  fs.writeFileSync(file, lines.join("\n") + "\n");
  const scan = sourceCandidateInventory(root, ["rce-arbitrary"]);
  assert.ok(scan.candidates.some((item) => item.kind === "entry" && item.file === "Program.cs" && item.line === 8));
  assert.ok(scan.candidates.some((item) => item.kind === "sink" && item.file === "Program.cs" && item.line === 14));
  assert.equal(verifyStaticPublicEntry(root, { file: "Program.cs", line: 8 }).status, "supported");
  assert.equal(verifyDirectCallHop(root, { file: "Program.cs", line: 8 }, { file: "Program.cs", line: 10 }, "input").status, "supported");
  assert.equal(verifyDirectCallHop(root, { file: "Program.cs", line: 11 }, { file: "Program.cs", line: 13 }, "input").status, "supported");
  assert.equal(verifyTerminalImpact(root, { file: "Program.cs", line: 14 }, "rce-arbitrary", "cmd").status, "supported");
  lines[6] = "  var app = builder.Build(); if (enabled) {";
  lines.splice(8, 0, "  }");
  fs.writeFileSync(file, lines.join("\n") + "\n");
  assert.equal(verifyStaticPublicEntry(root, { file: "Program.cs", line: 8 }).status, "unknown");
  lines[6] = "  var app = builder.Build();";
  lines.splice(8, 1);
  lines[7] = '  app.MapGet("/run", Handler).RequireAuthorization();';
  fs.writeFileSync(file, lines.join("\n") + "\n");
  assert.equal(verifyStaticPublicEntry(root, { file: "Program.cs", line: 8 }).status, "unknown");
  lines[7] = '  app.MapGet("/run", Handler).AllowAnonymous();';
  lines[9] = " [Authorize] public static void Handler(string input) {";
  fs.writeFileSync(file, lines.join("\n") + "\n");
  assert.equal(verifyDirectCallHop(root, { file: "Program.cs", line: 8 }, { file: "Program.cs", line: 10 }, "input").status, "unknown");
  lines[9] = " public static void Handler(string input) {";
  lines[13] = '  System.Diagnostics.Process.Start("fixed");';
  fs.writeFileSync(file, lines.join("\n") + "\n");
  assert.equal(verifyTerminalImpact(root, { file: "Program.cs", line: 14 }, "rce-arbitrary", "cmd").status, "unknown");
});

test("C# local URL flow requires an outbound HttpClient call", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-csharp-"));
  const file = path.join(root, "Fetch.cs");
  fs.writeFileSync(file, ["using System.Net.Http;", "public class Fetch {", " public void Run(string input) {",
    "  string url = input;", "  new System.Net.Http.HttpClient().GetAsync(url);", " }", "}"].join("\n") + "\n");
  assert.equal(verifyLocalFlowHop(root, { file: "Fetch.cs", line: 4 }, { file: "Fetch.cs", line: 5 }, "url").status, "supported");
  assert.equal(verifyTerminalImpact(root, { file: "Fetch.cs", line: 5 }, "ssrf", "url").status, "supported");
  fs.writeFileSync(file, ["using System.Net.Http;", "public class Fetch {", " public void Run(string input) {",
    "  string url = input;", "  if (allowed) new System.Net.Http.HttpClient().GetAsync(url);", " }", "}"].join("\n") + "\n");
  assert.equal(verifyTerminalImpact(root, { file: "Fetch.cs", line: 5 }, "ssrf", "url").status, "unknown");
});

test("language coverage distinguishes candidate scanning from implemented hop checks", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-languages-"));
  fs.writeFileSync(path.join(root, "handler.go"), 'package main\n// http.HandleFunc("/fake", handler)\nfunc run(input string) { /* exec.Command(input) */ }\n');
  fs.writeFileSync(path.join(root, "Handler.java"), 'class Handler { String note = "Runtime.getRuntime().exec(input)"; }\n');
  fs.writeFileSync(path.join(root, "Task.kt"), 'class Task { fun run() {} }\n');
  fs.writeFileSync(path.join(root, "Other.scala"), 'object Other { def run(): Unit = {} }\n');
  const inventory = sourceCandidateInventory(root, ["rce-arbitrary"]);
  assert.equal(inventory.candidates.length, 0, "comments and strings do not become candidates");
  assert.deepEqual(inventory.languageCoverage.map((item) => [item.language, item.files, item.checks.length]),
    [["go", 1, 4], ["java", 1, 4], ["kotlin", 1, 4], ["scala", 1, 0]]);
  assert.equal(languageForFile("Task.kt")?.verifier, "kotlin");
  assert.equal(languageForFile("Other.scala")?.verifier, "none");
  assert.equal(verifyTerminalImpact(root, { file: "Task.kt", line: 1 }, "rce-arbitrary", "input").status, "unknown");
});
