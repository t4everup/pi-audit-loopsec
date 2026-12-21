/** Reproducible source-check benchmark. It measures plugin mechanics, not a model's full audit. */
import * as fs from "node:fs";
import * as path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { performance } from "node:perf_hooks";

import { sourceCandidateInventory } from "../extensions/loop-sec/sourceInventory.js";
import { verifyStaticAnonymousEntry } from "../extensions/loop-sec/authBoundary.js";
import { verifyDeferredCallHop, verifyDirectCallHop, verifyLocalFlowHop, verifyStoredFileHop,
  verifyStaticPublicEntry, verifyTerminalImpact, type PathPoint, type TransferDescriptor } from "../extensions/loop-sec/pathVerifier.js";

interface Site { capability: string; file: string; line: number; expected: "relevant" | "irrelevant"; why: string }
interface Chain { from: PathPoint; to: PathPoint; carrier: string; connected: boolean; why: string;
  kind?: "call" | "flow" | "storage" | "trigger"; transfer?: TransferDescriptor }
interface Terminal { point: PathPoint; impact: string; received: string; expected: "supported" | "unknown"; why: string }
interface AnonymousEntry { point: PathPoint; expected: "supported" | "unknown"; why: string }
interface Project { id: string; repository: string; revision: string; defaultRoot: string; impacts: string[];
  sites: Site[]; chains: Chain[]; terminals?: Terminal[]; anonymousEntries?: AnonymousEntry[]; negativeScope?: string }

const here = path.dirname(fileURLToPath(import.meta.url));
const manifest = JSON.parse(fs.readFileSync(path.join(here, "real-projects.json"), "utf8")) as { projects: Project[] };
const repeats = Number(process.env.LOOPSEC_BENCH_REPEATS ?? "5");
if (!Number.isInteger(repeats) || repeats < 1 || repeats > 20) {
  throw new Error("LOOPSEC_BENCH_REPEATS must be an integer from 1 to 20");
}
const overrides = new Map<string, string>();
const check = process.argv.includes("--check");
for (const argument of process.argv.slice(2)) {
  if (argument === "--check") continue;
  const [id, root] = argument.split("=", 2);
  if (!id || !root) throw new Error(`Expected project-id=/absolute/project/path, got ${argument}`);
  overrides.set(id, root);
}

const results = manifest.projects.map((project) => {
  const root = overrides.get(project.id) ?? project.defaultRoot;
  const revision = spawnSync("git", ["-C", root, "rev-parse", "HEAD"], { encoding: "utf8" });
  if (revision.status !== 0 || revision.stdout.trim() !== project.revision) {
    throw new Error(`${project.id}: expected revision ${project.revision} at ${root}; got ${revision.stdout.trim() || revision.stderr.trim()}`);
  }
  const scanTimes: number[] = [];
  let inventory = sourceCandidateInventory(root, project.impacts);
  for (let index = 0; index < repeats; index++) {
    const began = performance.now();
    inventory = sourceCandidateInventory(root, project.impacts);
    scanTimes.push(performance.now() - began);
  }
  const sortedTimes = [...scanTimes].sort((a, b) => a - b);
  const scanMs = sortedTimes[Math.floor(sortedTimes.length / 2)]!;
  const targetScans = new Map<string, ReturnType<typeof sourceCandidateInventory>>();
  const siteResults = project.sites.map((site) => {
    const isTargetSink = ["rce", "ssrf", "file-write", "deserialization", "sqli"].includes(site.capability);
    if (isTargetSink && !targetScans.has(site.capability)) {
      targetScans.set(site.capability, sourceCandidateInventory(root, [site.capability]));
    }
    const candidates = isTargetSink ? targetScans.get(site.capability)!.candidates : inventory.candidates;
    const hit = candidates.some((item) => item.file === site.file && item.line === site.line &&
      (site.capability === "entry" ? item.kind === "entry" :
        isTargetSink ? item.kind === "sink" : item.kind === "bridge" && item.capability === site.capability));
    return { ...site, detected: hit };
  });
  const verificationStart = performance.now();
  const chainResults = project.chains.map((chain) => {
    const result = chain.kind === "flow" ? verifyLocalFlowHop(root, chain.from, chain.to, chain.carrier)
      : chain.kind === "storage" ? verifyStoredFileHop(root, chain.from, chain.to, chain.carrier, chain.transfer)
        : chain.kind === "trigger" ? verifyDeferredCallHop(root, chain.from, chain.to, chain.carrier, chain.transfer)
          : verifyDirectCallHop(root, chain.from, chain.to, chain.carrier);
    return { ...chain, verdict: result.status, reason: result.reason };
  });
  const terminalResults = (project.terminals ?? []).map((terminal) => {
    const result = verifyTerminalImpact(root, terminal.point, terminal.impact, terminal.received);
    return { ...terminal, verdict: result.status, reason: result.reason };
  });
  const anonymousResults = (project.anonymousEntries ?? []).map((entry) => {
    const registration = verifyStaticPublicEntry(root, entry.point);
    const result = verifyStaticAnonymousEntry(root, entry.point);
    return { ...entry, registration: registration.status, verdict: result.status, reason: result.reason };
  });
  const verificationMs = Math.round((performance.now() - verificationStart) * 100) / 100;
  const relevant = siteResults.filter((site) => site.expected === "relevant");
  const irrelevant = siteResults.filter((site) => site.expected === "irrelevant");
  return {
    project: project.id, repository: project.repository, revision: project.revision,
    scannedFiles: inventory.scannedFiles, scannedLines: inventory.scannedLines,
    candidateCount: inventory.candidates.length, excludedFiles: inventory.excludedFiles,
    scanMs: Math.round(scanMs * 100) / 100, scanRepeats: repeats, verificationMs, truncated: inventory.truncated,
    modelAuditMs: null,
    candidateRecall: { found: relevant.filter((site) => site.detected).length, total: relevant.length },
    candidateReviewNoise: { found: irrelevant.filter((site) => site.detected).length, total: irrelevant.length },
    chainMisses: { missed: chainResults.filter((chain) => chain.connected && chain.verdict !== "supported").length,
      total: chainResults.filter((chain) => chain.connected).length },
    chainMisconnections: { wrong: chainResults.filter((chain) => !chain.connected && chain.verdict === "supported").length,
      total: chainResults.filter((chain) => !chain.connected).length },
    terminalMisses: { missed: terminalResults.filter((terminal) => terminal.expected === "supported" && terminal.verdict !== "supported").length,
      total: terminalResults.filter((terminal) => terminal.expected === "supported").length },
    terminalOverclaims: { wrong: terminalResults.filter((terminal) => terminal.expected === "unknown" && terminal.verdict === "supported").length,
      total: terminalResults.filter((terminal) => terminal.expected === "unknown").length },
    anonymousMisses: { missed: anonymousResults.filter((entry) => entry.expected === "supported" && entry.verdict !== "supported").length,
      total: anonymousResults.filter((entry) => entry.expected === "supported").length },
    anonymousOverclaims: { wrong: anonymousResults.filter((entry) => entry.expected === "unknown" && entry.verdict === "supported").length,
      total: anonymousResults.filter((entry) => entry.expected === "unknown").length },
    siteResults, chainResults, terminalResults, anonymousResults,
    ...(project.negativeScope ? { negativeScope: project.negativeScope } : {}),
  };
});

process.stdout.write(JSON.stringify({
  kind: "source-check-benchmark", benchmarkRevision: 4,
  note: "Candidate review noise is not a reported vulnerability false-positive rate. scanMs and verificationMs exclude model reasoning and full audit time.",
  results,
}, null, 2) + "\n");

if (check) {
  const protectedProjects = new Set([
    "kotlin-http4k-webgoat", "kotlin-spring-guide", "ruby-railsgoat", "ruby-sinatra",
    "rust-axum-vuln-lab", "rust-web-example",
  ]);
  const missing = [...protectedProjects].filter((id) => !results.some((item) => item.project === id));
  const regressions = results.filter((result) => protectedProjects.has(result.project) && (
    result.candidateRecall.found !== result.candidateRecall.total ||
    result.chainMisses.missed > 0 || result.chainMisconnections.wrong > 0 ||
    result.terminalMisses.missed > 0 || result.terminalOverclaims.wrong > 0 ||
    result.anonymousMisses.missed > 0 || result.anonymousOverclaims.wrong > 0));
  if (missing.length > 0 || regressions.length > 0) {
    process.stderr.write(`Language benchmark regression: ${[...missing, ...regressions.map((item) => item.project)].join(", ")}\n`);
    process.exitCode = 1;
  }
}
