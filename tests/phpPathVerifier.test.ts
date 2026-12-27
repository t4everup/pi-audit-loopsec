import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { verifyDirectCallHop, verifyPhpSessionValueHop } from "../extensions/loop-sec/pathVerifier.ts";

test("PHP direct call binds a global function through an unconditional literal require_once", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-php-call-"));
  const caller = path.join(root, "route.php");
  const callee = path.join(root, "sink.php");
  const source = "<?php\nrequire_once __DIR__ . '/sink.php';\nfunction route($input) {\n sink($input);\n}\n";
  fs.writeFileSync(caller, source);
  fs.writeFileSync(callee, "<?php\nfunction sink($cmd) { system($cmd); }\n");
  const from = { file: "route.php", line: 4 };
  const to = { file: "sink.php", line: 2 };
  assert.equal(verifyDirectCallHop(root, from, to, "$input").status, "supported");
  fs.writeFileSync(caller, source.replace("'/sink.php'", "'/other.php'"));
  assert.equal(verifyDirectCallHop(root, from, to, "$input").status, "unknown");
  fs.writeFileSync(caller, source.replace("require_once __DIR__ . '/sink.php';", "// require_once __DIR__ . '/sink.php';"));
  assert.equal(verifyDirectCallHop(root, from, to, "$input").status, "unknown");
  fs.writeFileSync(caller, source.replace("require_once __DIR__ . '/sink.php';", "if ($enabled) { require_once __DIR__ . '/sink.php'; }"));
  assert.equal(verifyDirectCallHop(root, from, to, "$input").status, "unknown");
  const braceless = ["if ($enabled)", "if ($skip) $noop = true;\nelseif ($enabled)",
    "for ($i = 0; $i < 1; $i++)", "while ($enabled)"];
  for (const control of braceless) {
    fs.writeFileSync(caller, source.replace("require_once __DIR__ . '/sink.php';",
      `${control}\nrequire_once __DIR__ . '/sink.php';`));
    assert.equal(verifyDirectCallHop(root, { ...from, line: from.line + control.split("\n").length }, to, "$input").status,
      "unknown", `${control} cannot conditionally load the target and still prove a direct call`);
  }
});

test("PHP cross-file method call requires a bound constructed class, not a same-name method", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-php-method-"));
  const caller = path.join(root, "route.php");
  const callee = path.join(root, "Runner.php");
  const source = "<?php\nrequire_once __DIR__ . '/Runner.php';\nfunction route($input) {\n $runner = new Runner();\n $runner->execute($input);\n}\n";
  fs.writeFileSync(caller, source);
  fs.writeFileSync(callee, "<?php\nclass Runner {\n public function execute($cmd) { system($cmd); }\n}\n");
  const from = { file: "route.php", line: 5 };
  const to = { file: "Runner.php", line: 3 };
  assert.equal(verifyDirectCallHop(root, from, to, "$input").status, "supported");
  fs.writeFileSync(caller, source.replace("new Runner()", "new Other()"));
  assert.equal(verifyDirectCallHop(root, from, to, "$input").status, "unknown");
  fs.writeFileSync(caller, source.replace("$runner->execute($input)", "$other->execute($input)"));
  assert.equal(verifyDirectCallHop(root, from, to, "$input").status, "unknown");
  fs.writeFileSync(caller, source.replace("require_once __DIR__ . '/Runner.php';",
    "if ($enabled) { require_once __DIR__ . '/Runner.php'; }"));
  assert.equal(verifyDirectCallHop(root, from, to, "$input").status, "unknown");
  fs.writeFileSync(caller, source.replace("$runner->execute($input)", "execute($input)"));
  assert.equal(verifyDirectCallHop(root, from, to, "$input").status, "unknown",
    "a required class method is not a free global function");
});

test("PHP session value binds one literal key across files, but mismatched or guarded transfers stay open", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-php-session-"));
  const writer = path.join(root, "writer.php");
  const reader = path.join(root, "reader.php");
  const writeSource = "<?php\nsession_start();\nfunction save($payload) {\n $_SESSION['payload'] = $payload;\n}\n";
  const readSource = "<?php\nsession_start();\nfunction consume() {\n $code = $_SESSION['payload'];\n eval($code);\n}\n";
  fs.writeFileSync(writer, writeSource);
  fs.writeFileSync(reader, readSource);
  const from = { file: "writer.php", line: 4 };
  const to = { file: "reader.php", line: 4 };
  const transfer = { product: "php-session-value", object: "payload", consumption: "session-read",
    trigger: { file: "reader.php", line: 2 } };
  const valid = verifyPhpSessionValueHop(root, from, to, "$payload", transfer);
  assert.equal(valid.status, "supported");
  assert.equal(valid.received, "$code");
  assert.match(valid.reason, /同一 session ID/);
  assert.equal(verifyPhpSessionValueHop(root, from, to, "$payload", { ...transfer,
    trigger: { file: "writer.php", line: 2 } }).status, "unknown");
  fs.writeFileSync(reader, readSource.replace("['payload']", "['other']"));
  assert.equal(verifyPhpSessionValueHop(root, from, to, "$payload", transfer).status, "unknown");
  fs.writeFileSync(reader, readSource.replace("session_start();", "// session_start();"));
  assert.equal(verifyPhpSessionValueHop(root, from, to, "$payload", transfer).status, "unknown");
  fs.writeFileSync(reader, readSource.replace(" $code = $_SESSION['payload'];",
    " unset($_SESSION['payload']);\n $code = $_SESSION['payload'];"));
  assert.equal(verifyPhpSessionValueHop(root, from, { ...to, line: 5 }, "$payload", transfer).status, "unknown");
  fs.writeFileSync(reader, readSource);
  fs.writeFileSync(writer, writeSource.replace(" $_SESSION['payload'] = $payload;", " if ($allowed) $_SESSION['payload'] = $payload;"));
  assert.equal(verifyPhpSessionValueHop(root, from, to, "$payload", transfer).status, "unknown");
  const braceless = ["if ($enabled)", "if ($skip) $noop = true;\nelseif ($enabled)",
    "for ($i = 0; $i < 1; $i++)", "while ($enabled)"];
  for (const control of braceless) {
    const added = control.split("\n").length;
    fs.writeFileSync(writer, writeSource.replace("session_start();", `${control}\nsession_start();`));
    fs.writeFileSync(reader, readSource);
    assert.equal(verifyPhpSessionValueHop(root, { ...from, line: from.line + added }, to, "$payload", transfer).status,
      "unknown", `${control} cannot conditionally start the writer session`);
    fs.writeFileSync(writer, writeSource);
    fs.writeFileSync(reader, readSource.replace("session_start();", `${control}\nsession_start();`));
    assert.equal(verifyPhpSessionValueHop(root, from, { ...to, line: to.line + added }, "$payload", {
      ...transfer, trigger: { file: "reader.php", line: transfer.trigger.line + added },
    }).status, "unknown", `${control} cannot conditionally start the reader session`);
  }
});
