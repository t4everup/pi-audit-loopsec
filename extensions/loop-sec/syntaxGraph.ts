/** Shared structural view for the three benchmarked language adapters. */
import { createRequire } from "node:module";
import { Language, Parser, type Node } from "web-tree-sitter";
import type { SourceFile } from "./pathVerifier.js";

export type ParsedLanguage = "rust" | "kotlin" | "ruby";
const require = createRequire(import.meta.url);
await Parser.init();
const grammars = new Map<ParsedLanguage, Language>();
for (const language of ["rust", "kotlin", "ruby"] as const) {
  const grammar = await Language.load(require.resolve(`tree-sitter-wasms/out/tree-sitter-${language}.wasm`));
  grammars.set(language, grammar);
}
const parsers = new Map<ParsedLanguage, Parser>();
for (const [language, grammar] of grammars) {
  const parser = new Parser();
  parser.setLanguage(grammar);
  parsers.set(language, parser);
}
const cache = new WeakMap<SourceFile, Map<ParsedLanguage, Node>>();

export function syntaxRoot(source: SourceFile, language: ParsedLanguage): Node | undefined {
  let views = cache.get(source);
  if (!views) { views = new Map(); cache.set(source, views); }
  const existing = views.get(language);
  if (existing) return existing;
  const root = parsers.get(language)?.parse(source.lines.join("\n"))?.rootNode;
  if (!root || root.hasError) return undefined;
  views.set(language, root);
  return root;
}

export function nodeStartingAt(root: Node, type: string, line: number): Node | undefined {
  return root.descendantsOfType(type).find((node): node is Node =>
    node !== null && node.startPosition.row + 1 === line);
}

export function enclosingNode(root: Node, types: readonly string[], line: number): Node | undefined {
  return root.descendantsOfType([...types]).filter((node): node is Node =>
    node !== null && node.startPosition.row + 1 <= line && node.endPosition.row + 1 >= line)
    .sort((left, right) => (left.endIndex - left.startIndex) - (right.endIndex - right.startIndex))[0];
}

export function directChild(node: Node, type: string): Node | undefined {
  return node.namedChildren.find((child): child is Node => child !== null && child.type === type);
}

export function containsRange(outer: Node, inner: Node): boolean {
  return outer.startIndex <= inner.startIndex && outer.endIndex >= inner.endIndex;
}
