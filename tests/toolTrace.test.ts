import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { recordToolResult, suggestExistingPaths, toolTracePath } from "../extensions/loop-sec/toolTrace.ts";

test("passive tool trace stores bounded redacted tool results", () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-trace-"));
  assert.equal(recordToolResult(cwd, { toolName: "bash", toolCallId: "call-1", input: { command: "echo ok" },
    content: "token=very-secret-value" + "x".repeat(5_000), isError: false }), true);
  const record = JSON.parse(fs.readFileSync(toolTracePath(cwd), "utf8").trim());
  assert.equal(record.toolName, "bash");
  assert.equal(record.outputTruncated, true);
  assert.equal(record.redacted, true);
  assert.doesNotMatch(record.output, /very-secret-value/);
});

test("passive trace redacts sshpass environment values in commands and echoed tool output", () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-sshpass-trace-"));
  const marker = "fixture-only-credential-456";
  assert.equal(recordToolResult(cwd, { toolName: "bash", toolCallId: "call-2",
    input: { command: `SSHPASS='${marker}' sshpass -e ssh example.invalid true` },
    content: `Bash:SSHPASS='${marker}' sshpass -e ssh example.invalid true`, isError: false }), true);
  const record = JSON.parse(fs.readFileSync(toolTracePath(cwd), "utf8").trim());
  assert.equal(record.redacted, true);
  assert.doesNotMatch(record.input + record.output, /fixture-only-credential-456/);
  assert.match(record.input, /SSHPASS=\*\*\*/);
});

test("ENOENT suggestions stay inside the project and prefer a matching filename", () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-path-hint-"));
  fs.mkdirSync(path.join(cwd, "app", "MtaConnector"), { recursive: true });
  fs.writeFileSync(path.join(cwd, "app", "MtaConnector", "Module.php"), "<?php\n");
  assert.deepEqual(suggestExistingPaths(cwd, "app2/MtaConnector/Module.php"), ["app/MtaConnector/Module.php"]);
  assert.deepEqual(suggestExistingPaths(cwd, "../../etc/passwd"), []);
});
