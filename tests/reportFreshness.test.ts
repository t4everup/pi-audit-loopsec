import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { startLoop } from "../extensions/loop-sec/loop.ts";
import loopsecExtension from "../extensions/loop-sec/index.ts";
import { recordObservation, writeSecReport } from "../extensions/loop-sec/sec.ts";
import { markReportFresh, reportFreshness } from "../extensions/loop-sec/reportFreshness.ts";
import { loadSec } from "../extensions/loop-sec/store.ts";

test("a report is marked stale when run evidence or a child outbox changes after generation", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-report-freshness-"));
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-report-home-"));
  fs.writeFileSync(path.join(root, "service.c"), "int entry(void) { return 0; }\n");
  assert.equal(startLoop(root, loadSec(root).snapshot, { kind: "sec", objective: "Review local input", goals: [] }).ok, true);
  const write = (): void => {
    const snapshot = loadSec(root).snapshot;
    const result = writeSecReport(root, snapshot, snapshot.loop);
    assert.equal(result.ok, true, result.ok ? "" : result.errors.join("; "));
    assert.deepEqual(result.warnings, []);
  };
  assert.equal(reportFreshness(root).status, "missing");
  write();
  assert.equal(reportFreshness(root).status, "current");
  const observation = recordObservation(root, { text: "The local entry returns a fixed value", location: { file: "service.c", line: 1 } });
  if (!observation.ok) return assert.fail(observation.errors.join("; "));
  assert.equal(reportFreshness(root).status, "stale");
  write();
  assert.equal(reportFreshness(root).status, "current");
  const outbox = path.join(root, ".pi-loopsec", "blackboard", "outbox");
  fs.mkdirSync(outbox, { recursive: true });
  fs.appendFileSync(path.join(outbox, "D-0001.jsonl"), '{"fixture":true}\n');
  assert.equal(reportFreshness(root).status, "stale");
  write();
  assert.equal(reportFreshness(root).status, "current");
  fs.rmSync(path.join(root, ".pi-loopsec", "SEC-REPORT.meta.json"));
  assert.equal(reportFreshness(root).status, "stale", "legacy reports without metadata remain visibly unverified");
  const marker = path.join(root, "outside-marker.txt");
  fs.writeFileSync(marker, "untouched\n");
  fs.symlinkSync(marker, path.join(root, ".pi-loopsec", "SEC-REPORT.meta.json"));
  assert.equal(markReportFresh(root).ok, false);
  assert.equal(fs.readFileSync(marker, "utf8"), "untouched\n");
});

test("goalsec status exposes stale report, plugin build and RPC availability; report refreshes it", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-status-freshness-"));
  process.env.PI_LOOPSC_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-status-home-"));
  fs.writeFileSync(path.join(root, "service.c"), "int entry(void) { return 0; }\n");
  const commands = new Map<string, { handler: (args: string, ctx: any) => Promise<void> }>();
  loopsecExtension({ registerTool() {}, registerCommand(name: string, command: any) { commands.set(name, command); },
    on() { return () => {}; } } as never);
  assert.equal(startLoop(root, loadSec(root).snapshot, { kind: "sec", objective: "Review local input", goals: [] }).ok, true);
  const snapshot = loadSec(root).snapshot;
  assert.equal(writeSecReport(root, snapshot, snapshot.loop).ok, true);
  assert.equal(recordObservation(root, { text: "The local entry returns a fixed value",
    location: { file: "service.c", line: 1 } }).ok, true);
  const messages: string[] = [];
  const ctx = { cwd: root, ui: { notify(message: string) { messages.push(message); } } };
  await commands.get("goalsec")!.handler("status", ctx);
  assert.match(messages.at(-1) ?? "", /Plugin: .*\([0-9a-f]{7,}\)/);
  assert.match(messages.at(-1) ?? "", /pi-subagents RPC: unavailable/);
  assert.match(messages.at(-1) ?? "", /Report: stale/);
  await commands.get("goalsec")!.handler("report", ctx);
  assert.equal(reportFreshness(root).status, "current");
});

test("one run's new or torn journal does not stale another run's report", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "goalsec-report-runs-"));
  for (const name of ["first", "second"]) {
    const dir = path.join(root, ".pi-loopsec", "runs", name);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "tree.jsonl"), '{"type":"fixture"}\n');
    fs.writeFileSync(path.join(dir, "SEC-REPORT.md"), "# Fixture report\n");
    assert.equal(markReportFresh(root, `runs/${name}`).ok, true);
  }
  assert.equal(reportFreshness(root, "runs/first").status, "current");
  assert.equal(reportFreshness(root, "runs/second").status, "current");
  fs.appendFileSync(path.join(root, ".pi-loopsec", "runs", "first", "tree.jsonl"), '{"partial":');
  assert.equal(reportFreshness(root, "runs/first").status, "stale");
  assert.equal(reportFreshness(root, "runs/second").status, "current");
});
