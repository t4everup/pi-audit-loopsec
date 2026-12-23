import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import loopsecExtension from "../extensions/loop-sec/index.ts";
import { startLoop, tickLoop } from "../extensions/loop-sec/loop.ts";
import { claimTurn, listRuns, loadSec } from "../extensions/loop-sec/store.ts";
import { saveSettings } from "../extensions/loop-sec/settings.ts";

test("the installed tool hook fences an active goal turn and leaves read tools available", () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-tool-hook-"));
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "loopsec-tool-hook-home-"));
  let hook: ((event: any, ctx: any) => unknown) | undefined;
  loopsecExtension({ registerTool() {}, registerCommand() {}, on(name: string, handler: typeof hook) {
    if (name === "tool_call") hook = handler;
    return () => {};
  } } as never);
  assert.ok(hook);
  const bash = { type: "tool_call", toolCallId: "1", toolName: "bash", input: { command: "pwd" } };
  assert.equal(hook!(bash, { cwd }), undefined, "outside a goal turn the extension leaves other work alone");
  assert.equal(startLoop(cwd, loadSec(cwd).snapshot, { kind: "sec", objective: "static RCE audit",
    plateauWindow: 4, goals: [] }).ok, true);
  assert.equal(tickLoop(cwd, loadSec(cwd).snapshot).action, "sent");
  const run = listRuns(cwd).at(-1)!;
  assert.equal(claimTurn(cwd, { dir: run.dir, run: run.run }, 1).ok, true);
  assert.equal((hook!(bash, { cwd }) as { block?: boolean })?.block, true);
  assert.equal(hook!({ ...bash, toolName: "read" }, { cwd }), undefined);
  assert.equal((hook!({ ...bash, toolName: "sec_verify" }, { cwd }) as { block?: boolean })?.block, true);
  assert.equal(saveSettings(cwd, { goalVerificationMode: "local" }).ok, true);
  assert.equal(hook!({ ...bash, toolName: "sec_verify" }, { cwd }), undefined);
  assert.equal((hook!(bash, { cwd }) as { block?: boolean })?.block, true,
    "local verification still cannot use the general shell");
});
