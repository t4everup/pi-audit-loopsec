import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { verifyStaticAnonymousEntry } from "../extensions/loop-sec/authBoundary.ts";
import { verifyStaticAttackerInput, verifyStaticPublicEntry } from "../extensions/loop-sec/pathVerifier.ts";

test("http4k request-field assignment inherits only its own directly served route", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-http4k-input-"));
  const file = "src/main/kotlin/App.kt";
  fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
  const lines = ["import org.http4k.routing.bind", "import org.http4k.routing.routes",
    "fun app(): HttpHandler {", " return routes(", '  "/run" bind GET to { req ->',
    '   val cmd = req.query("cmd")', "   Runtime.getRuntime().exec(cmd)", "  }", " )", "}",
    "fun main() { app().asServer(SunHttp(8080)).start() }"];
  const write = () => fs.writeFileSync(path.join(root, file), lines.join("\n") + "\n");
  write();
  const input = { file, line: 6 };
  assert.equal(verifyStaticPublicEntry(root, input).status, "supported");
  assert.equal(verifyStaticAttackerInput(root, input, "cmd").status, "supported");
  assert.equal(verifyStaticAnonymousEntry(root, input).status, "supported");
  assert.equal(verifyStaticPublicEntry(root, { file, line: 7 }).status, "unknown",
    "an arbitrary later statement cannot borrow route-entry status");
  lines[10] = "fun main() { app().then(authFilter).asServer(SunHttp(8080)).start() }";
  write();
  assert.equal(verifyStaticAnonymousEntry(root, input).status, "unknown");
  lines[10] = "fun main() { app().asServer(SunHttp(8080)).start() }";
  lines[5] = '   if (allowed) val cmd = req.query("cmd")';
  write();
  assert.equal(verifyStaticPublicEntry(root, input).status, "unknown",
    "a guarded query assignment needs a separate feasibility proof");
});
