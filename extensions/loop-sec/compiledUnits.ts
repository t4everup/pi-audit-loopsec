/** Format-specific unit extraction behind one bounded, original-bound index contract. */
import * as fs from "node:fs";
import * as readline from "node:readline";
import { createHash } from "node:crypto";

export type CompiledUnitKind = "pyc" | "dotnet" | "elf" | "pe";
export class CompiledParseInterrupted extends Error {}
export interface CompiledUnit {
  key: string;
  kind: "code-object" | "method" | "function";
  label: string;
  coordinate: string;
  startLine: number;
  endLine: number;
  bytes?: number;
  candidateEdges: Array<{ at: string; opcode: string; target: string; directSymbol?: boolean }>;
}

const keyFor = (kind: CompiledUnitKind, label: string, coordinate: string, ordinal: number): string =>
  `U-${createHash("sha256").update(`${kind}\0${label}\0${coordinate}\0${ordinal}`).digest("hex").slice(0, 24)}`;

/** Parsers produce leads, never a verified call or a whole-artifact verdict. */
export async function* parseCompiledUnits(file: string, kind: CompiledUnitKind,
  signal?: AbortSignal): AsyncGenerator<CompiledUnit> {
  const lines = readline.createInterface({ input: fs.createReadStream(file), crlfDelay: Infinity });
  let number = 0;
  let ordinal = 0;
  if (kind === "elf" || kind === "pe") {
    for await (const line of lines) {
      if (signal?.aborted) throw new CompiledParseInterrupted();
      number++;
      const match = /^\s*(0x[0-9a-f]+)\s+\d+\s+(\d+)\s+(\S.*?)\s*$/i.exec(line);
      if (!match) continue;
      const bytes = Number(match[2]);
      if (!Number.isSafeInteger(bytes) || bytes < 1) continue;
      const coordinate = match[1]!.toLowerCase();
      const label = match[3]!.trim();
      yield { key: keyFor(kind, label, coordinate, ++ordinal), kind: "function", label,
        coordinate, startLine: number, endLine: number, bytes, candidateEdges: [] };
    }
    return;
  }
  if (kind === "pyc") {
    const names = new Map<number, string>();
    let active: { indent: number; name: string; start: number; end: number;
      loaded?: { name: string; at: number; directSymbol: boolean };
      edges: CompiledUnit["candidateEdges"] } | undefined;
    const flush = (): CompiledUnit | undefined => {
      if (!active) return undefined;
      const value = active;
      active = undefined;
      return { key: keyFor(kind, value.name, value.name, ++ordinal), kind: "code-object",
        label: value.name, coordinate: value.name, startLine: value.start,
        endLine: value.end, candidateEdges: value.edges };
    };
    for await (const line of lines) {
      if (signal?.aborted) throw new CompiledParseInterrupted();
      number++;
      const name = /^(\s*)Object Name:\s*(\S+)\s*$/.exec(line);
      if (name) names.set(name[1]!.length, name[2]!);
      const disassembly = /^(\s*)\[Disassembly\]\s*$/.exec(line);
      if (disassembly) {
        const prior = flush();
        if (prior) yield prior;
        const indent = disassembly[1]!.length;
        active = { indent, name: names.get(indent) ?? `unknown@${number}`, start: number,
          end: number, edges: [] };
        continue;
      }
      if (!active) continue;
      const op = /^(\s*)(\d+)\s+([A-Z_]+)\s*(.*)$/.exec(line);
      if (!op || op[1]!.length <= active.indent) continue;
      active.end = number;
      const at = Number(op[2]);
      const opcode = op[3]!;
      const operand = op[4]!;
      if (/^(?:LOAD_GLOBAL|LOAD_NAME|LOAD_METHOD|LOAD_ATTR)$/.test(opcode)) {
        const loaded = /(?:^|[:+]\s*)['"]?([A-Za-z_][\w.]*)['"]?\s*$/.exec(operand)?.[1];
        active.loaded = loaded ? { name: loaded, at,
          directSymbol: opcode === "LOAD_GLOBAL" || opcode === "LOAD_NAME" } : undefined;
      } else if (/^(?:CALL|CALL_FUNCTION|CALL_METHOD|CALL_FUNCTION_KW|CALL_FUNCTION_EX)$/.test(opcode)) {
        if (active.loaded && at - active.loaded.at <= 32) {
          active.edges.push({ at: String(at), opcode, target: active.loaded.name,
            directSymbol: active.loaded.directSymbol });
        }
        active.loaded = undefined;
      } else if (active.loaded && !/^(?:LOAD_FAST|LOAD_CONST|LOAD_DEREF|PRECALL|PUSH_NULL|KW_NAMES|CACHE)$/.test(opcode)) {
        active.loaded = undefined;
      }
    }
    const last = flush();
    if (last) yield last;
    return;
  }
  let active: { start: number; end: number; edges: CompiledUnit["candidateEdges"] } | undefined;
  for await (const line of lines) {
    if (signal?.aborted) throw new CompiledParseInterrupted();
    number++;
    if (/^\s*\.method\b/.test(line)) active = { start: number, end: number, edges: [] };
    if (!active) continue;
    active.end = number;
    const call = /^\s*IL_([0-9a-f]+):\s*(call|callvirt|newobj)\s+(.+)$/i.exec(line);
    if (call) {
      const target = /([\w.`+<>/]+)::([\w.`+<>]+)\s*\(/.exec(call[3]!)?.slice(1, 3).join("::");
      if (target) active.edges.push({ at: `IL_${call[1]!.toLowerCase()}`,
        opcode: call[2]!.toLowerCase(), target });
    }
    const end = /\/\/ end of method\s+(.+?)\s*$/.exec(line);
    if (end) {
      const label = end[1]!.trim();
      const value = active;
      active = undefined;
      yield { key: keyFor(kind, label, label, ++ordinal), kind: "method", label,
        coordinate: label, startLine: value.start, endLine: value.end,
        candidateEdges: value.edges };
    }
  }
}
