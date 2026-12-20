/** One registry for source scanning and independent path verification. */
import * as path from "node:path";

export type MaskMode = "brace" | "python" | "php" | "rust" | "none";
export type VerifierFamily = "brace" | "python" | "php" | "go" | "java" | "csharp" | "kotlin" | "ruby" | "rust" | "none";
export type HopCapability = "entry" | "call" | "flow" | "terminal";

export interface LanguageSupport {
  id: string;
  extensions: readonly string[];
  mask: MaskMode;
  verifier: VerifierFamily;
  /** Only independently implemented checks belong here. Candidate scanning is separate. */
  checks: readonly HopCapability[];
}

export const LANGUAGE_SUPPORT: readonly LanguageSupport[] = [
  { id: "python", extensions: [".py"], mask: "python", verifier: "python", checks: ["entry", "call", "flow", "terminal"] },
  { id: "php", extensions: [".php"], mask: "php", verifier: "php", checks: ["entry", "call", "flow", "terminal"] },
  { id: "javascript", extensions: [".js", ".jsx", ".mjs", ".cjs"], mask: "brace", verifier: "brace", checks: ["entry", "call", "flow", "terminal"] },
  { id: "typescript", extensions: [".ts", ".tsx", ".mts", ".cts"], mask: "brace", verifier: "brace", checks: ["entry", "call", "flow", "terminal"] },
  { id: "c", extensions: [".c", ".h"], mask: "brace", verifier: "brace", checks: ["entry", "call", "flow", "terminal"] },
  { id: "cpp", extensions: [".cc", ".cpp"], mask: "brace", verifier: "brace", checks: ["entry", "call", "flow", "terminal"] },
  { id: "go", extensions: [".go"], mask: "brace", verifier: "go", checks: ["entry", "call", "flow", "terminal"] },
  { id: "java", extensions: [".java"], mask: "brace", verifier: "java", checks: ["entry", "call", "flow", "terminal"] },
  { id: "csharp", extensions: [".cs"], mask: "brace", verifier: "csharp", checks: ["entry", "call", "flow", "terminal"] },
  { id: "kotlin", extensions: [".kt"], mask: "brace", verifier: "kotlin", checks: ["entry", "call", "flow", "terminal"] },
  { id: "ruby", extensions: [".rb"], mask: "python", verifier: "ruby", checks: ["entry", "call", "flow", "terminal"] },
  { id: "rust", extensions: [".rs"], mask: "rust", verifier: "rust", checks: ["entry", "call", "flow", "terminal"] },
  { id: "scala", extensions: [".scala"], mask: "brace", verifier: "none", checks: [] },
  { id: "vue", extensions: [".vue"], mask: "brace", verifier: "none", checks: [] },
];

const BY_EXTENSION = new Map(LANGUAGE_SUPPORT.flatMap((support) => support.extensions.map((extension) => [extension, support] as const)));

export function languageForFile(file: string): LanguageSupport | undefined {
  return BY_EXTENSION.get(path.extname(file).toLowerCase());
}

