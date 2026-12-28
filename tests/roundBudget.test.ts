import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import loopsecExtension from "../extensions/loop-sec/index.ts";
import { startLoop, tickLoop } from "../extensions/loop-sec/loop.ts";
import { claimTurn, listRuns, loadSec, readTurnClaim } from "../extensions/loop-sec/store.ts";
import { saveSettings } from "../extensions/loop-sec/settings.ts";

test("an opt-in round deadline aborts and pauses instead of dispatching another round", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-round-budget-"));
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-round-budget-home-"));
  assert.equal(saveSettings(cwd, { maxRoundMs: 1_000 }).ok, true);
  const handlers = new Map<string, (event: any, ctx: any) => unknown>();
  loopsecExtension({ registerTool() {}, registerCommand() {}, on(name: string, handler: (event: any, ctx: any) => unknown) {
    handlers.set(name, handler);
    return () => {};
  } } as never);
  assert.equal(startLoop(cwd, loadSec(cwd).snapshot, { kind: "sec", objective: "local audit", goals: [] }).ok, true);
  assert.equal(tickLoop(cwd, loadSec(cwd).snapshot).action, "sent");
  const run = listRuns(cwd).at(-1)!;
  assert.equal(claimTurn(cwd, { dir: run.dir, run: run.run }, 1).ok, true);
  let aborts = 0;
  const ctx = { cwd, abort() { aborts++; }, hasUI: false, ui: { notify() {} } };
  handlers.get("turn_start")!({ type: "turn_start", turnIndex: 0, timestamp: Date.now() }, ctx);
  await new Promise((resolve) => setTimeout(resolve, 1_100));
  assert.equal(aborts, 1);
  await handlers.get("agent_settled")!({ type: "agent_settled", aborted: true }, ctx);
  assert.equal(loadSec(cwd).snapshot.loop?.status, "paused");
  assert.equal(readTurnClaim(cwd), null);
});

test("an opt-in tool-result budget pauses after the allowed completed calls", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-round-tools-"));
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-round-tools-home-"));
  assert.equal(saveSettings(cwd, { maxRoundToolCalls: 2 }).ok, true);
  const handlers = new Map<string, (event: any, ctx: any) => unknown>();
  loopsecExtension({ registerTool() {}, registerCommand() {}, on(name: string, handler: (event: any, ctx: any) => unknown) {
    handlers.set(name, handler); return () => {};
  } } as never);
  assert.equal(startLoop(cwd, loadSec(cwd).snapshot, { kind: "sec", objective: "local audit", goals: [] }).ok, true);
  assert.equal(tickLoop(cwd, loadSec(cwd).snapshot).action, "sent");
  const run = listRuns(cwd).at(-1)!;
  assert.equal(claimTurn(cwd, { dir: run.dir, run: run.run }, 1).ok, true);
  let aborts = 0;
  const ctx = { cwd, abort() { aborts++; }, hasUI: false, ui: { notify() {} } };
  for (const id of ["one", "two"]) handlers.get("tool_result")!({ type: "tool_result", toolCallId: id,
    toolName: "bash", input: { command: "echo ok" }, content: [{ type: "text", text: "ok" }], isError: false }, ctx);
  assert.equal(aborts, 1);
  await handlers.get("agent_settled")!({ type: "agent_settled", aborted: true }, ctx);
  assert.equal(loadSec(cwd).snapshot.loop?.status, "paused");
  assert.equal(readTurnClaim(cwd), null);
});

test("a provider error pauses the current goalsec round with its redacted cause", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-provider-error-"));
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-provider-home-"));
  const handlers = new Map<string, (event: any, ctx: any) => unknown>();
  loopsecExtension({ registerTool() {}, registerCommand() {}, on(name: string, handler: (event: any, ctx: any) => unknown) {
    handlers.set(name, handler); return () => {};
  } } as never);
  assert.equal(startLoop(cwd, loadSec(cwd).snapshot, { kind: "sec", objective: "Review a local target", goals: [] }).ok, true);
  assert.equal(tickLoop(cwd, loadSec(cwd).snapshot).action, "sent");
  const run = listRuns(cwd).at(-1)!;
  assert.equal(claimTurn(cwd, { dir: run.dir, run: run.run }, 1).ok, true);
  const ctx = { cwd, abort() {}, hasUI: false, ui: { notify() {} } };
  handlers.get("turn_end")!({ type: "turn_end", messageEntryId: "provider-error", message: {
    role: "assistant", provider: "fixture", model: "local-model", stopReason: "error",
    errorMessage: "Model feature unsupported; token=fixture-secret-123",
    usage: { totalTokens: 0, cost: { total: 0 } },
  } }, ctx);
  assert.equal(loadSec(cwd).snapshot.loop?.lastModelFailure?.round, 1);
  assert.doesNotMatch(loadSec(cwd).snapshot.loop?.lastModelFailure?.summary ?? "", /fixture-secret-123/);
  const paused = tickLoop(cwd, loadSec(cwd).snapshot);
  assert.equal(paused.action, "paused");
  assert.match(paused.reason, /Model feature unsupported/);
  assert.match(paused.reason, /goalsec resume/);
  assert.doesNotMatch(paused.reason, /fixture-secret-123/);
});

test("a later successful model turn clears an earlier provider error in the same round", () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-provider-recovered-"));
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-provider-home-"));
  const handlers = new Map<string, (event: any, ctx: any) => unknown>();
  loopsecExtension({ registerTool() {}, registerCommand() {}, on(name: string, handler: (event: any, ctx: any) => unknown) {
    handlers.set(name, handler); return () => {};
  } } as never);
  assert.equal(startLoop(cwd, loadSec(cwd).snapshot, { kind: "sec", objective: "Review a local target", goals: [] }).ok, true);
  assert.equal(tickLoop(cwd, loadSec(cwd).snapshot).action, "sent");
  const run = listRuns(cwd).at(-1)!;
  assert.equal(claimTurn(cwd, { dir: run.dir, run: run.run }, 1).ok, true);
  const ctx = { cwd, abort() {}, hasUI: false, ui: { notify() {} } };
  const message = { role: "assistant", provider: "fixture", model: "local-model",
    usage: { totalTokens: 0, cost: { total: 0 } } };
  handlers.get("turn_end")!({ type: "turn_end", messageEntryId: "failed", message: {
    ...message, stopReason: "error", errorMessage: "temporary provider error" } }, ctx);
  assert.ok(loadSec(cwd).snapshot.loop?.lastModelFailure);
  handlers.get("turn_end")!({ type: "turn_end", messageEntryId: "recovered", message: {
    ...message, stopReason: "stop" } }, ctx);
  assert.equal(loadSec(cwd).snapshot.loop?.lastModelFailure, undefined);
  assert.equal(tickLoop(cwd, loadSec(cwd).snapshot).action, "sent");
});

test("an opt-in token budget pauses from Pi-reported turn usage", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-round-tokens-"));
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-round-tokens-home-"));
  assert.equal(saveSettings(cwd, { maxRoundTokens: 100 }).ok, true);
  const handlers = new Map<string, (event: any, ctx: any) => unknown>();
  loopsecExtension({ registerTool() {}, registerCommand() {}, on(name: string, handler: (event: any, ctx: any) => unknown) {
    handlers.set(name, handler); return () => {};
  } } as never);
  assert.equal(startLoop(cwd, loadSec(cwd).snapshot, { kind: "sec", objective: "local audit", goals: [] }).ok, true);
  assert.equal(tickLoop(cwd, loadSec(cwd).snapshot).action, "sent");
  const run = listRuns(cwd).at(-1)!;
  assert.equal(claimTurn(cwd, { dir: run.dir, run: run.run }, 1).ok, true);
  let aborts = 0;
  const ctx = { cwd, abort() { aborts++; }, hasUI: false, ui: { notify() {} } };
  handlers.get("turn_end")!({ type: "turn_end", messageEntryId: "m-one", message: { role: "assistant", provider: "test",
    model: "model", usage: { totalTokens: 120, cost: { total: 0 } } } }, ctx);
  assert.equal(aborts, 1);
  await handlers.get("agent_settled")!({ type: "agent_settled", aborted: true }, ctx);
  assert.equal(loadSec(cwd).snapshot.loop?.status, "paused");
  assert.equal(readTurnClaim(cwd), null);
});
