/** Reserve run-local E-ids before asynchronous tools start. Gaps are acceptable; duplicate ids are not. */
import * as fs from "node:fs";
import * as path from "node:path";

const LOCK = "execution-id.lock";
const RECOVERY_LOCK = "execution-id-recovery.lock";
const JOURNAL = "execution-id-reservations.jsonl";
const MAX_WAIT_MS = 10_000;
const UNKNOWN_OWNER_TTL_MS = 30_000;

function maxId(body: string, prefix: "E" | "J" | "H"): number {
  let largest = 0;
  for (const line of body.split("\n")) {
    if (!line.trim()) continue;
    try {
      const id = (JSON.parse(line) as { id?: unknown }).id;
      const number = typeof id === "string" && new RegExp(`^${prefix}-\\d+$`).test(id)
        ? Number(id.slice(2)) : NaN;
      if (Number.isSafeInteger(number)) largest = Math.max(largest, number);
    } catch { /* A non-reservation legacy line does not allocate an id. */ }
  }
  return largest;
}
function body(file: string): string {
  try { return fs.readFileSync(file, "utf8"); } catch { return ""; }
}
function ownerAlive(file: string): boolean | undefined {
  try {
    const pid = (JSON.parse(fs.readFileSync(file, "utf8")) as { pid?: unknown }).pid;
    if (!Number.isSafeInteger(pid) || (pid as number) <= 0) return undefined;
    process.kill(pid as number, 0);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ESRCH") return false;
    if ((error as NodeJS.ErrnoException).code === "EPERM") return true;
    return undefined;
  }
}
function staleLock(lock: string): boolean {
  try {
    const age = Date.now() - fs.statSync(lock).mtimeMs;
    const alive = ownerAlive(path.join(lock, "owner.json"));
    return alive === false || (alive === undefined && age > UNKNOWN_OWNER_TTL_MS);
  } catch { return false; }
}

function reserveId(runRoot: string, prefix: "E" | "J" | "H", lockName: string,
  recoveryName: string, journalName: string, sourceName: string): string {
  fs.mkdirSync(runRoot, { recursive: true });
  const lock = path.join(runRoot, lockName);
  const recovery = path.join(runRoot, recoveryName);
  const began = Date.now();
  const wait = new Int32Array(new SharedArrayBuffer(4));
  for (;;) {
    try { fs.mkdirSync(lock); break; }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      if (staleLock(lock)) {
        try {
          fs.mkdirSync(recovery);
          try { if (staleLock(lock)) fs.rmSync(lock, { recursive: true, force: true }); }
          finally { fs.rmSync(recovery, { recursive: true, force: true }); }
        } catch (cause) {
          if ((cause as NodeJS.ErrnoException).code !== "EEXIST") throw cause;
        }
      }
      if (Date.now() - began > MAX_WAIT_MS) throw new Error(`${prefix}-id reservation lock is busy: ${lock}`);
      Atomics.wait(wait, 0, 0, 10);
    }
  }
  try {
    fs.writeFileSync(path.join(lock, "owner.json"), JSON.stringify({ pid: process.pid, at: Date.now() }) + "\n");
    const reservations = path.join(runRoot, journalName);
    let reserved = body(reservations);
    if (reserved && !reserved.endsWith("\n")) {
      const complete = reserved.lastIndexOf("\n") + 1;
      fs.truncateSync(reservations, complete);
      reserved = reserved.slice(0, complete);
    }
    const largest = Math.max(maxId(reserved, prefix), maxId(body(path.join(runRoot, sourceName)), prefix));
    if (largest >= Number.MAX_SAFE_INTEGER) throw new Error(`${prefix}-id sequence exhausted`);
    const id = `${prefix}-${String(largest + 1).padStart(4, "0")}`;
    fs.appendFileSync(reservations, JSON.stringify({ id, at: new Date().toISOString(), pid: process.pid }) + "\n");
    return id;
  } finally {
    try { fs.rmSync(lock, { recursive: true, force: true }); } catch { /* The stale-lock rule recovers it. */ }
  }
}

export function reserveExecutionId(runRoot: string): string {
  return reserveId(runRoot, "E", LOCK, RECOVERY_LOCK, JOURNAL, "executions.jsonl");
}

export function reserveJvmVerificationId(runRoot: string): string {
  return reserveId(runRoot, "J", "jvm-verification-id.lock", "jvm-verification-id-recovery.lock",
    "jvm-verification-id-reservations.jsonl", "jvm-verifications.jsonl");
}

export function reserveCompiledHopId(runRoot: string): string {
  return reserveId(runRoot, "H", "compiled-hop-id.lock", "compiled-hop-id-recovery.lock",
    "compiled-hop-id-reservations.jsonl", "compiled-hops.jsonl");
}
