import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { verifyDirectCallHop, verifyLocalFlowHop, verifyStaticPublicEntry, verifyTerminalImpact } from "../extensions/loop-sec/pathVerifier.ts";

function project(files: Record<string, string>) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-syntax-"));
  const write = (file: string, content: string) => {
    const absolute = path.join(root, file);
    fs.mkdirSync(path.dirname(absolute), { recursive: true });
    fs.writeFileSync(absolute, content);
  };
  for (const [file, content] of Object.entries(files)) write(file, content);
  const point = (file: string, marker: string) => {
    const lines = fs.readFileSync(path.join(root, file), "utf8").split("\n");
    const line = lines.findIndex((item) => item.includes(marker)) + 1;
    assert.ok(line > 0, `missing ${marker}`);
    return { file, line };
  };
  return { root, write, point };
}

test("Rust shell terminal requires the complete process start and request field", () => {
  const file = "src/ping.rs";
  const code = `use axum::extract::Form;
use std::process::Command;
pub async fn ping(Form(params): Form<PingParameters>) -> String {
 let output = Command::new("sh")
  .arg("-c")
  .arg(format!("ping {}", params.host))
  .output()
  .expect("run");
 format!("{:?}", output)
}
`;
  const { root, write, point } = project({ [file]: code });
  const start = point(file, "let output");
  assert.equal(verifyTerminalImpact(root, start, "rce-arbitrary", "params").status, "supported");
  write(file, code.replace('Command::new("sh")', 'Command::new("ping")'));
  assert.equal(verifyTerminalImpact(root, start, "rce-arbitrary", "params").status, "unknown");
  write(file, code.replace(".output()", ".arg(\"fixed\")"));
  assert.equal(verifyTerminalImpact(root, start, "rce-arbitrary", "params").status, "unknown");
  write(file, code.replace("params.host", "fixed.host"));
  assert.equal(verifyTerminalImpact(root, start, "rce-arbitrary", "params").status, "unknown");
  write(file, `${code}\nstruct Command;\n`);
  assert.equal(verifyTerminalImpact(root, start, "rce-arbitrary", "params").status, "unknown");
});

test("Kotlin route closures bind request values, local calls and executed effects", () => {
  const file = "app.kt";
  const code = `import org.http4k.routing.bind
import org.http4k.routing.routes
import org.http4k.core.Method.GET
import java.io.File
fun parseParams(name: String, msg: String) = mapOf("name" to name, "msg" to msg)
fun app(db: Database) = routes(
 "/exec" bind GET to { req ->
  val cmd = req.query("cmd")
  if (cmd == "nop") { "skip" } else {
   Runtime.getRuntime().exec(cmd)
  }
 },
 "/write" bind GET to { req ->
  val name = req.query("name")
  val msg = req.query("msg")
  if (name == null || msg == null) { "skip" } else {
   val parsed = parseParams(name, msg)
   val finalMsg = "message: " + parsed["msg"]
   File(name).writeText(finalMsg)
  }
 },
 "add_user" bind GET to { req ->
  val username = req.query("username")
  val out = db.useConnection {
   val sql = "INSERT INTO users VALUES ('$username')"
   val stmt = it.createStatement()
   stmt.execute(sql)
  }
  out
 }
)
`;
  const { root, write, point } = project({ [file]: code });
  assert.equal(verifyStaticPublicEntry(root, point(file, '"/exec" bind')).status, "supported");
  const kotlinFlow = verifyLocalFlowHop(root, point(file, '"/exec" bind'), point(file, 'val cmd ='), "req");
  assert.equal(kotlinFlow.status, "supported", kotlinFlow.reason);
  assert.equal(verifyTerminalImpact(root, point(file, "Runtime.getRuntime().exec"), "rce-arbitrary", "cmd").status, "supported");
  assert.equal(verifyDirectCallHop(root, point(file, "val parsed ="), point(file, "fun parseParams"), "name").status, "supported");
  assert.equal(verifyTerminalImpact(root, point(file, "writeText"), "file-write", "finalMsg").status, "supported");
  assert.equal(verifyTerminalImpact(root, point(file, "stmt.execute"), "sqli", "sql").status, "supported");
  const renamedKotlin = code.replace(/\bname\b/g, "path").replace(/\bmsg\b/g, "content");
  write(file, renamedKotlin);
  assert.equal(verifyDirectCallHop(root, point(file, "val parsed ="), point(file, "fun parseParams"), "path").status, "supported");
  assert.equal(verifyTerminalImpact(root, point(file, "writeText"), "file-write", "finalMsg").status, "supported",
    "request field names are not fixed to the benchmark sample");
  write(file, code);
  write(file, code.replace("Runtime.getRuntime().exec(cmd)", 'Runtime.getRuntime().exec("fixed")'));
  assert.equal(verifyTerminalImpact(root, point(file, "Runtime.getRuntime().exec"), "rce-arbitrary", "cmd").status, "unknown");
  write(file, code.replace("stmt.execute(sql)", "stmt.executeQuery(sql)"));
  assert.equal(verifyTerminalImpact(root, point(file, "stmt.executeQuery"), "sqli", "sql").status, "unknown");
  write(file, `${code}\nclass Runtime\n`);
  assert.equal(verifyTerminalImpact(root, point(file, "Runtime.getRuntime().exec"), "rce-arbitrary", "cmd").status, "unknown");
  write(file, code.replace("parseParams(name, msg)", "parseParams(fixed, msg)"));
  assert.equal(verifyDirectCallHop(root, point(file, "val parsed ="), point(file, "fun parseParams"), "name").status, "unknown");
});

test("Ruby Rails call and terminal checks follow upload bytes, backup condition and yielding wrapper", () => {
  const routes = `Railsgoat::Application.routes.draw do
 post "upload" => "benefit_forms#upload"
 post "password_resets" => "password_resets#reset_password"
end
`;
  const controller = `class BenefitFormsController < ApplicationController
 def upload
  file = params[:benefits][:upload]
  Benefits.save(file, params[:benefits][:backup])
 end
end
`;
  const reset = `class PasswordResetsController < ApplicationController
 def reset_password
  user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?
 end
end
`;
  const model = `class Benefits < ApplicationRecord
 def self.save(file, backup = false)
  data_path = Rails.root.join("public", "data")
  full_file_name = "#{data_path}/#{file.original_filename}"
  f = File.open(full_file_name, "wb+")
  f.write file.read
  make_backup(file, data_path, full_file_name) if backup == "true"
 end
 def self.make_backup(file, data_path, full_file_name)
  if File.exist?(full_file_name)
   silence_streams(STDERR) { system("cp #{full_file_name} #{file.original_filename}") }
  end
 end
 def self.silence_streams(*streams)
  yield
 end
end
`;
  const files = { "config/routes.rb": routes, "app/controllers/benefit_forms_controller.rb": controller,
    "app/controllers/password_resets_controller.rb": reset, "app/models/benefits.rb": model };
  const { root, write, point } = project(files);
  const uploadRoute = point("config/routes.rb", 'post "upload"');
  const upload = point("app/controllers/benefit_forms_controller.rb", "def upload");
  const saveCall = point("app/models/benefits.rb", "make_backup(file");
  const backup = point("app/models/benefits.rb", "def self.make_backup");
  const system = point("app/models/benefits.rb", "silence_streams(STDERR)");
  assert.equal(verifyStaticPublicEntry(root, uploadRoute).status, "supported");
  assert.equal(verifyDirectCallHop(root, uploadRoute, upload, "params").status, "supported");
  assert.equal(verifyDirectCallHop(root, saveCall, backup, "file").status, "supported");
  assert.equal(verifyTerminalImpact(root, point("app/models/benefits.rb", "File.open"), "file-write", "file").status, "unknown");
  assert.equal(verifyTerminalImpact(root, point("app/models/benefits.rb", "f.write"), "file-write", "file").status, "supported");
  const rubySystem = verifyTerminalImpact(root, system, "rce-arbitrary", "file");
  assert.equal(rubySystem.status, "supported", rubySystem.reason);
  const renamedModel = model.replace(/\bfile\b/g, "upload").replace(/\bfull_file_name\b/g, "target_path").replace(/\bf\b/g, "writer");
  const renamedController = controller.replace(/\bfile\b/g, "upload");
  write("app/models/benefits.rb", renamedModel);
  write("app/controllers/benefit_forms_controller.rb", renamedController);
  assert.equal(verifyDirectCallHop(root, point("app/models/benefits.rb", "make_backup(upload"),
    point("app/models/benefits.rb", "def self.make_backup"), "upload").status, "supported");
  assert.equal(verifyTerminalImpact(root, point("app/models/benefits.rb", "writer.write"), "file-write", "upload").status, "supported");
  assert.equal(verifyTerminalImpact(root, system, "rce-arbitrary", "upload").status, "supported",
    "request and path variable names are not fixed to the benchmark sample");
  write("app/models/benefits.rb", model);
  write("app/controllers/benefit_forms_controller.rb", controller);
  write("app/models/benefits.rb", model.replace("f.write file.read", "other.write file.read"));
  assert.equal(verifyTerminalImpact(root, system, "rce-arbitrary", "file").status, "unknown",
    "a write through an unrelated handle cannot establish the file-to-execution chain");
  write("app/models/benefits.rb", model);
  assert.equal(verifyTerminalImpact(root, point("app/controllers/password_resets_controller.rb", "Marshal.load"),
    "deserialization", "params").status, "supported");
  write("app/models/benefits.rb", model.replace("  yield", "  nil"));
  assert.equal(verifyTerminalImpact(root, system, "rce-arbitrary", "file").status, "unknown");
  write("app/models/benefits.rb", model.replace("make_backup(file, data_path, full_file_name)",
    "make_backup(file, data_path, other_path)"));
  assert.equal(verifyTerminalImpact(root, system, "rce-arbitrary", "file").status, "unknown");
  write("app/models/benefits.rb", model);
  write("app/controllers/benefit_forms_controller.rb", controller.replace("params[:benefits][:backup]", '"false"'));
  assert.equal(verifyDirectCallHop(root, saveCall, backup, "file").status, "unknown");
  write("config/routes.rb", `${routes}post "orphan" => "benefit_forms#upload"\n`);
  assert.equal(verifyStaticPublicEntry(root, point("config/routes.rb", 'post "orphan"')).status, "unknown");
});
