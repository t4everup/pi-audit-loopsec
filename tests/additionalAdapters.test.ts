import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { verifyDirectCallHop, verifyLocalFlowHop, verifyStaticAttackerInput, verifyStaticPublicEntry, verifyTerminalImpact } from "../extensions/loop-sec/pathVerifier.ts";
import { sourceCandidateInventory } from "../extensions/loop-sec/sourceInventory.ts";
import { verifyStaticAnonymousEntry } from "../extensions/loop-sec/authBoundary.ts";

function fixture(extension: string, lines: string[]): { root: string; file: string; write: () => void } {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-extra-"));
  const file = `Audit.${extension}`;
  const write = () => fs.writeFileSync(path.join(root, file), lines.join("\n") + "\n");
  write();
  return { root, file, write };
}

test("dynamic route registration is a review candidate but not accepted as proven input", () => {
  const { root, file } = fixture("ts", ["function register(method, handler) {",
    ' app[method]("/dynamic", handler);', "}"]);
  assert.ok(sourceCandidateInventory(root, ["rce-arbitrary"]).candidates.some((item) =>
    item.kind === "entry" && item.file === file && item.line === 2));
  assert.equal(verifyStaticAttackerInput(root, { file, line: 2 }, "handler").status, "unknown");
});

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

test("source inventory finds http4k and Rails routes but excludes Rails specs", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-routes-"));
  fs.mkdirSync(path.join(root, "config"));
  fs.mkdirSync(path.join(root, "spec"));
  fs.writeFileSync(path.join(root, "Routes.kt"), 'import org.http4k.routing.bind\nimport org.http4k.routing.routes\nval app = routes(\n "/run" bind GET to { request ->\n  response\n }\n)\n');
  fs.writeFileSync(path.join(root, "config/routes.rb"), "Rails.application.routes.draw do\n post 'run' => 'jobs#run'\nend\n");
  fs.writeFileSync(path.join(root, "spec/routes_spec.rb"), "post '/test' => 'jobs#test'\n");
  const inventory = sourceCandidateInventory(root, ["rce-arbitrary"]);
  assert.ok(inventory.candidates.some((item) => item.kind === "entry" && item.file === "Routes.kt" && item.line === 4));
  assert.ok(inventory.candidates.some((item) => item.kind === "entry" && item.file === "config/routes.rb" && item.line === 2));
  assert.equal(inventory.candidates.some((item) => item.file.startsWith("spec/")), false);
});

test("single-file Express anonymity is rejected when global or route middleware is present", () => {
  const lines = ['import express from "express";', "const app = express();",
    'app.get("/run", handler);', "function handler(req) { eval(req.body); }"];
  const { root, file, write } = fixture("js", lines);
  assert.equal(verifyStaticAnonymousEntry(root, { file, line: 3 }).status, "supported");
  lines.splice(2, 0, "app.use(requireAuth);");
  write();
  assert.equal(verifyStaticAnonymousEntry(root, { file, line: 4 }).status, "unknown");
  lines.splice(2, 1);
  lines[2] = 'app.get("/run", requireAuth, handler);';
  write();
  assert.equal(verifyStaticAnonymousEntry(root, { file, line: 3 }).status, "unknown");
  lines[2] = 'app.get("/run", handler);';
  lines[3] = "function handler(req) { if (!req.user) return; eval(req.body); }";
  write();
  assert.equal(verifyStaticAnonymousEntry(root, { file, line: 3 }).status, "unknown");
});

test("Python anonymous route requires a unique Flask app binding", () => {
  const lines = ["from flask import Flask, request", "app = Flask(__name__)", '@app.route("/run")',
    "def run(value): return value"];
  const { root, file, write } = fixture("py", lines);
  assert.equal(verifyStaticAnonymousEntry(root, { file, line: 4 }).status, "supported");
  lines[1] = "app = OtherApp()";
  write();
  assert.equal(verifyStaticAnonymousEntry(root, { file, line: 4 }).status, "unknown");
  lines[1] = "app = Flask(__name__)";
  lines.splice(2, 0, "app = OtherApp()");
  write();
  assert.equal(verifyStaticAnonymousEntry(root, { file, line: 5 }).status, "unknown");
});

test("Python anonymous check can bind a request-field step inside its route handler", () => {
  const lines = ["from flask import Flask, request", "app = Flask(__name__)",
    '@app.get("/run")', "def run():", '    cmd = request.args.get("cmd", "")', "    return cmd"];
  const { root, file, write } = fixture("py", lines);
  assert.equal(verifyStaticAnonymousEntry(root, { file, line: 5 }).status, "supported");
  lines.push("def other():", "    return 1");
  write();
  assert.equal(verifyStaticAnonymousEntry(root, { file, line: 8 }).status, "unknown",
    "a following function cannot borrow the route decorator");
});

test("single-production-file http4k route is anonymous only with direct server wiring", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-http4k-auth-"));
  const file = "src/main/kotlin/App.kt";
  fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
  const lines = ["import org.http4k.routing.bind", "import org.http4k.routing.routes",
    "fun app(): HttpHandler {", " return routes(", '  "/run" bind GET to { req ->',
    '   Runtime.getRuntime().exec(req.query("cmd"))', "  }", " )", "}",
    "fun main() { app().asServer(SunHttp(8080)).start() }"];
  const write = () => fs.writeFileSync(path.join(root, file), lines.join("\n") + "\n");
  write();
  assert.equal(verifyStaticPublicEntry(root, { file, line: 5 }).status, "supported");
  assert.equal(verifyStaticAnonymousEntry(root, { file, line: 5 }).status, "supported");
  lines[9] = "fun main() { app().then(authFilter).asServer(SunHttp(8080)).start() }";
  write();
  assert.equal(verifyStaticAnonymousEntry(root, { file, line: 5 }).status, "unknown");
});

test("multi-file Axum route is anonymous only when the served Router has no layer", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-axum-auth-"));
  fs.mkdirSync(path.join(root, "src"));
  const file = "src/main.rs";
  const lines = ["mod handler;", "use axum::{routing::post, Router};", "async fn main() {",
    " let app = Router::new()", '  .route("/run", post(handler::run));',
    " let listener = listener();", " axum::serve(listener, app).await;", "}"];
  fs.writeFileSync(path.join(root, "src/handler.rs"), "pub async fn run() {}\n");
  const write = () => fs.writeFileSync(path.join(root, file), lines.join("\n") + "\n");
  write();
  assert.equal(verifyStaticPublicEntry(root, { file, line: 5 }).status, "supported");
  assert.equal(verifyStaticAnonymousEntry(root, { file, line: 5 }).status, "supported");
  lines[4] = '  .route("/run", post(handler::run)).layer(auth);';
  write();
  assert.equal(verifyStaticAnonymousEntry(root, { file, line: 5 }).status, "unknown");
});

test("Rails route anonymity follows inherited and skipped controller callbacks", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-rails-auth-"));
  const write = (file: string, body: string) => {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), body);
  };
  write("config/routes.rb", 'App::Application.routes.draw do\n post "run" => "jobs#run"\nend\n');
  write("app/controllers/application_controller.rb", "class ApplicationController < ActionController::Base\n before_action :authenticated\nend\n");
  const controller = "class JobsController < ApplicationController\n skip_before_action :authenticated\n def run\n  system(params[:cmd])\n end\nend\n";
  write("app/controllers/jobs_controller.rb", controller);
  const point = { file: "config/routes.rb", line: 2 };
  assert.equal(verifyStaticPublicEntry(root, point).status, "supported");
  assert.equal(verifyStaticAnonymousEntry(root, point).status, "supported");
  write("app/controllers/jobs_controller.rb", controller.replace(" skip_before_action :authenticated\n", ""));
  assert.equal(verifyStaticAnonymousEntry(root, point).status, "unknown");
  write("app/controllers/jobs_controller.rb", controller);
  write("app/controllers/application_controller.rb", "class ApplicationController < ActionController::Base\n before_action :authenticated, :check_account\nend\n");
  assert.equal(verifyStaticAnonymousEntry(root, point).status, "unknown");
  write("app/controllers/application_controller.rb", "class ApplicationController < ActionController::Base\n before_action do |request|\n  authenticate(request)\n end\nend\n");
  assert.equal(verifyStaticAnonymousEntry(root, point).status, "unknown");
  write("app/controllers/application_controller.rb", "class ApplicationController < ActionController::Base\n around_action :authenticated\nend\n");
  assert.equal(verifyStaticAnonymousEntry(root, point).status, "unknown");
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
