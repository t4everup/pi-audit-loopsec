import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { verifyDirectCallHop, verifyLocalFlowHop, verifyStaticPublicEntry, verifyTerminalImpact } from "../extensions/loop-sec/pathVerifier.ts";
import { sourceCandidateInventory } from "../extensions/loop-sec/sourceInventory.ts";
import { verifyStaticAnonymousEntry } from "../extensions/loop-sec/authBoundary.ts";

function fixture(extension: string, lines: string[]): { root: string; file: string; write: () => void } {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-extra-"));
  const file = `Audit.${extension}`;
  const write = () => fs.writeFileSync(path.join(root, file), lines.join("\n") + "\n");
  write();
  return { root, file, write };
}

test("Kotlin Spring mapping follows a direct method call and executed process; guards stay unknown", () => {
  const lines = [
    "@RestController", "class Audit {", " @PermitAll", ' @GetMapping("/run")',
    " fun handle(input: String) {", "  run(input)", " }",
    " fun run(cmd: String) {", "  java.lang.Runtime.getRuntime().exec(cmd)", " }", "}",
  ];
  const { root, file, write } = fixture("kt", lines);
  assert.equal(verifyStaticPublicEntry(root, { file, line: 5 }).status, "supported");
  assert.equal(verifyDirectCallHop(root, { file, line: 4 }, { file, line: 5 }, "input").status, "supported");
  assert.equal(verifyLocalFlowHop(root, { file, line: 5 }, { file, line: 6 }, "input").status, "supported");
  assert.equal(verifyDirectCallHop(root, { file, line: 6 }, { file, line: 8 }, "input").status, "supported");
  assert.equal(verifyLocalFlowHop(root, { file, line: 8 }, { file, line: 9 }, "cmd").status, "supported");
  assert.equal(verifyTerminalImpact(root, { file, line: 9 }, "rce-arbitrary", "cmd").status, "supported");
  assert.ok(sourceCandidateInventory(root, ["rce-arbitrary"]).candidates.some((item) => item.kind === "sink" && item.line === 9));
  lines[2] = " @PreAuthorize(\"hasRole('ADMIN')\")";
  write();
  assert.equal(verifyStaticPublicEntry(root, { file, line: 5 }).status, "supported");
  assert.equal(verifyStaticAnonymousEntry(root, { file, line: 5 }).status, "unknown");
  lines[2] = " @PermitAll";
  lines[8] = "  if (allowed) java.lang.Runtime.getRuntime().exec(cmd)";
  write();
  assert.equal(verifyTerminalImpact(root, { file, line: 9 }, "rce-arbitrary", "cmd").status, "unknown");
});

test("Kotlin local flow reaches a performed URL connection", () => {
  const lines = ["class Audit {", " fun fetch(input: String) {", "  val url = input",
    "  java.net.URL(url).openConnection().getInputStream()", " }", "}"];
  const { root, file, write } = fixture("kt", lines);
  assert.equal(verifyLocalFlowHop(root, { file, line: 3 }, { file, line: 4 }, "url").status, "supported");
  assert.equal(verifyTerminalImpact(root, { file, line: 4 }, "ssrf", "url").status, "supported");
  lines[3] = "  java.net.URL(url).openConnection()";
  write();
  assert.equal(verifyTerminalImpact(root, { file, line: 4 }, "ssrf", "url").status, "unknown");
});

test("Ruby Sinatra route passes a request parameter into a direct system call", () => {
  const lines = ["require 'sinatra'", "get '/run' do", " run(params[:cmd])", "end",
    "def run(cmd)", " Kernel.system(cmd)", "end"];
  const { root, file, write } = fixture("rb", lines);
  assert.equal(verifyStaticPublicEntry(root, { file, line: 2 }).status, "supported");
  assert.equal(verifyLocalFlowHop(root, { file, line: 2 }, { file, line: 3 }, "params[:cmd]").status, "supported");
  assert.equal(verifyDirectCallHop(root, { file, line: 3 }, { file, line: 5 }, "params[:cmd]").status, "supported");
  assert.equal(verifyLocalFlowHop(root, { file, line: 5 }, { file, line: 6 }, "cmd").status, "supported");
  assert.equal(verifyTerminalImpact(root, { file, line: 6 }, "rce-arbitrary", "cmd").status, "supported");
  assert.ok(sourceCandidateInventory(root, ["rce-arbitrary"]).candidates.some((item) => item.kind === "entry" && item.line === 2));
  lines.splice(1, 0, "before do authenticate! end");
  write();
  assert.equal(verifyStaticPublicEntry(root, { file, line: 3 }).status, "supported");
  assert.equal(verifyStaticAnonymousEntry(root, { file, line: 3 }).status, "unknown");
  lines.splice(1, 1);
  lines[5] = " Kernel.system(cmd) if allowed";
  write();
  assert.equal(verifyTerminalImpact(root, { file, line: 6 }, "rce-arbitrary", "cmd").status, "unknown");
  lines[5] = " Kernel.system(cmd)";
  lines.splice(1, 0, "if enabled");
  lines.splice(5, 0, "end");
  write();
  assert.equal(verifyStaticPublicEntry(root, { file, line: 3 }).status, "unknown",
    "a condition around route registration is not an unconditional entry");
});

test("Ruby local assignment reaches a real HTTP request; comments and rewriting do not prove a path", () => {
  const lines = ["require 'net/http'", "require 'uri'", "def fetch(input)", " url = input",
    " Net::HTTP.get(URI.parse(url))", "end"];
  const { root, file, write } = fixture("rb", lines);
  assert.equal(verifyLocalFlowHop(root, { file, line: 4 }, { file, line: 5 }, "url").status, "supported");
  assert.equal(verifyTerminalImpact(root, { file, line: 5 }, "ssrf", "url").status, "supported");
  lines[4] = " # Net::HTTP.get(URI.parse(url))";
  write();
  assert.equal(verifyTerminalImpact(root, { file, line: 5 }, "ssrf", "url").status, "unknown");
  lines.splice(4, 0, " url = safe_url");
  lines[5] = " Net::HTTP.get(URI.parse(url))";
  write();
  assert.equal(verifyLocalFlowHop(root, { file, line: 4 }, { file, line: 6 }, "url").status, "unknown");
});

test("Rust axum registration follows direct calls to a started Command", () => {
  const lines = ["fn app() -> axum::Router {", ' axum::Router::new().route("/run", axum::routing::post(handler))', "}",
    "async fn handler(input: String) {", " run(input);", "}",
    "fn run(cmd: String) {", " std::process::Command::new(cmd).status();", "}"];
  const { root, file, write } = fixture("rs", lines);
  assert.equal(verifyStaticPublicEntry(root, { file, line: 2 }).status, "supported");
  assert.equal(verifyDirectCallHop(root, { file, line: 2 }, { file, line: 4 }, "input").status, "supported");
  assert.equal(verifyLocalFlowHop(root, { file, line: 4 }, { file, line: 5 }, "input").status, "supported");
  assert.equal(verifyDirectCallHop(root, { file, line: 5 }, { file, line: 7 }, "input").status, "supported");
  assert.equal(verifyLocalFlowHop(root, { file, line: 7 }, { file, line: 8 }, "cmd").status, "supported");
  assert.equal(verifyTerminalImpact(root, { file, line: 8 }, "rce-arbitrary", "cmd").status, "supported");
  assert.ok(sourceCandidateInventory(root, ["rce-arbitrary"]).candidates.some((item) => item.kind === "entry" && item.line === 2));
  lines[7] = " std::process::Command::new(cmd);";
  write();
  assert.equal(verifyTerminalImpact(root, { file, line: 8 }, "rce-arbitrary", "cmd").status, "unknown");
  lines[7] = " std::process::Command::new(cmd).status();";
  lines[1] = ' axum::Router::new().route("/run", axum::routing::post(handler)).layer(auth)';
  write();
  assert.equal(verifyStaticPublicEntry(root, { file, line: 2 }).status, "supported");
  assert.equal(verifyStaticAnonymousEntry(root, { file, line: 2 }).status, "unknown");
  lines[1] = ' axum::Router::new().route("/run", axum::routing::post(handler))';
  lines.splice(0, 0, "#[cfg(feature = \"server\")]");
  write();
  assert.equal(verifyStaticPublicEntry(root, { file, line: 3 }).status, "unknown");
});

test("Rust lifetime masking and awaited reqwest request remain recognizable", () => {
  const lines = ["async fn fetch(input: &'static str) {", " let url = input;", " reqwest::get(url).await;", "}"];
  const { root, file, write } = fixture("rs", lines);
  assert.equal(verifyLocalFlowHop(root, { file, line: 2 }, { file, line: 3 }, "url").status, "supported");
  assert.equal(verifyTerminalImpact(root, { file, line: 3 }, "ssrf", "url").status, "supported");
  lines[2] = " reqwest::get(url);";
  write();
  assert.equal(verifyTerminalImpact(root, { file, line: 3 }, "ssrf", "url").status, "unknown");
});
