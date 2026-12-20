/** Actual effect sites, not vulnerability verdicts. A constructor or query builder is not an effect. */
import type { PathPoint, SourceFile } from "./pathVerifier.js";

export interface EffectMatch { at: number; reason: string }
const NAME = /^[A-Za-z_$][\w$]*$/;
const escape = (value: string): string => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const exact = (value: string): string => `(?<![\\w$])${escape(value)}(?![\\w$])`;

/** A previously completed early exit makes a later effect unreachable. */
export function hasPriorExit(source: SourceFile, scopeStart: number, point: PathPoint, at: number): boolean {
  const preceding = source.codeLines.slice(scopeStart, point.line - 1);
  const sameLine = (source.codeLines[point.line - 1] ?? "").slice(0, at).replace(/\breturn\s*$/, "");
  return [...preceding, sameLine].some((line) => /(?:^|[;{}])\s*(?:return|throw|break|continue)\b/.test(line));
}

/** Require the `fs` identifier to still mean Node's file-system module. */
export function nodeFsBound(source: SourceFile): boolean {
  const imports = source.lines.flatMap((line, index) =>
    /^\s*(?:import\s+\*\s+as\s+fs\s+from\s+["'](?:node:)?fs["']\s*;?|const\s+fs\s*=\s*require\(\s*["'](?:node:)?fs["']\s*\)\s*;?)\s*$/.test(line)
      ? [index] : []);
  if (imports.length !== 1) return false;
  return !source.codeLines.some((line, index) => index !== imports[0] &&
    (/\b(?:const|let|var|class|function|import)\s+fs\b|(?:^|[;{}\s])fs\s*=(?!=)/.test(line) ||
      /\bfunction\s*[A-Za-z_$]*\s*\([^)]*\bfs\b/.test(line) ||
      /\([^)]*\bfs\b[^)]*\)\s*=>/.test(line) ||
      /^\s*(?:(?:public|private|protected|static|async)\s+)*[A-Za-z_$][\w$]*\s*\([^)]*\bfs\b[^)]*\)\s*(?::[^{}]+)?\{/.test(line) ||
      /\bfs\.(?:writeFileSync|readFileSync)\s*=(?!=)/.test(line)));
}

function hasSqliteCursorBinding(source: SourceFile, point: PathPoint): boolean {
  if (!source.lines.some((line) => /^\s*import\s+sqlite3\s*$/.test(line)) ||
      !pythonNameUnshadowed(source, point, "sqlite3")) return false;
  const before = source.codeLines.slice(0, point.line - 1);
  const start = before.findLastIndex((line) => /^\s*(?:async\s+)?def\s+[A-Za-z_]\w*\s*\(/.test(line));
  if (start < 0) return false;
  const scope = before.slice(start);
  if (/\bsqlite3\b/.test((scope[0] ?? "").split(":")[0] ?? "") ||
      scope.some((line) => /^\s*sqlite3\s*=(?!=)/.test(line))) return false;
  const connection = scope.flatMap((line, index) => {
    const match = /^\s*([A-Za-z_]\w*)\s*=\s*sqlite3\.connect\s*\(/.exec(line);
    return match ? [{ name: match[1]!, index }] : [];
  });
  if (connection.length !== 1) return false;
  const conn = connection[0]!;
  const cursorAt = scope.findIndex((line, index) => index > conn.index &&
    new RegExp(`^\\s*cursor\\s*=\\s*${exact(conn.name)}\\.cursor\\s*\\(\\s*\\)\\s*$`).test(line));
  if (cursorAt < 0) return false;
  return !scope.slice(conn.index + 1, cursorAt).some((line) => new RegExp(`(?:^|[;\\s])${exact(conn.name)}\\s*=(?!=)`).test(line)) &&
    !scope.slice(cursorAt + 1).some((line) => /(?:^|[;\s])cursor\s*=(?!=)/.test(line));
}

function pythonNameUnshadowed(source: SourceFile, point: PathPoint, name: string): boolean {
  const before = source.codeLines.slice(0, point.line - 1);
  const start = before.findLastIndex((line) => /^\s*(?:async\s+)?def\s+[A-Za-z_]\w*\s*\(/.test(line));
  if (start < 0) return false;
  const signature = before[start] ?? "";
  const params = /\(([^()]*)\)/.exec(signature)?.[1] ?? "";
  if (new RegExp(`(?:^|,)\\s*${exact(name)}\\s*(?:[:,=]|$)`).test(params)) return false;
  return !before.some((line, index) => index !== start &&
    new RegExp(`(?:^|[;\\s])${exact(name)}\\s*=(?!=)`).test(line)) &&
    !source.lines.slice(0, point.line - 1).some((line) =>
      new RegExp(`^\\s*(?:from\\s+\\S+\\s+import\\s+[^#]*\\b${exact(name)}\\b|import\\s+\\S+\\s+as\\s+${exact(name)})`).test(line));
}

export function hasEffectRule(impact: string): boolean {
  return impact === "file-write" || impact === "deserialization" || impact === "sqli";
}

/** Match only a literal direct operation with the supplied value in an effect-bearing argument. */
export function matchEffect(source: SourceFile, point: PathPoint, impact: string, received: string): EffectMatch | undefined {
  if (!NAME.test(received) && !(source.language === "php" && /^\$[A-Za-z_]\w*$/.test(received))) return undefined;
  const raw = source.lines[point.line - 1] ?? "";
  const code = source.codeLines[point.line - 1] ?? "";
  const name = exact(received);
  const specs: { pattern: RegExp; marker: RegExp; reason: string }[] = [];
  if (impact === "file-write") {
    if (source.language === "brace" && /\.[cm]?[jt]s$/i.test(point.file) && nodeFsBound(source)) {
      specs.push({ pattern: new RegExp(String.raw`fs\.writeFileSync\s*\(\s*(?:${name}|["'][^"']+["'])\s*,\s*${name}\s*\)`),
        marker: /fs\.writeFileSync\s*\(/, reason: "Node fs.writeFileSync 实际写入受控内容" });
      specs.push({ pattern: new RegExp(String.raw`fs\.writeFileSync\s*\(\s*${name}\s*,\s*[^,()]+\)`),
        marker: /fs\.writeFileSync\s*\(/, reason: "Node fs.writeFileSync 实际写入受控路径" });
    }
    if (source.language === "python" && pythonNameUnshadowed(source, point, "open")) specs.push({
      pattern: new RegExp(String.raw`open\s*\(\s*(?:${name}|["'][^"']+["'])\s*,\s*["']w[b]?["']\s*\)\.write\s*\(\s*${name}\s*\)`),
      marker: /open\s*\(/, reason: "Python 文件以写模式打开并执行 write" });
    if (source.language === "php") specs.push({ pattern: new RegExp(String.raw`file_put_contents\s*\(\s*(?:${name}|["'][^"']+["'])\s*,\s*${name}\s*\)`),
      marker: /file_put_contents\s*\(/, reason: "PHP file_put_contents 实际写入受控内容" });
    if (source.language === "go" && source.lines.some((line) => /^\s*(?:import\s+)?"os"\s*$/.test(line))) specs.push({
      pattern: new RegExp(String.raw`os\.WriteFile\s*\(\s*(?:${name}|["'][^"']+["'])\s*,\s*${name}\s*,`),
      marker: /os\.WriteFile\s*\(/, reason: "Go os.WriteFile 实际写入受控内容" });
    if (source.language === "kotlin") specs.push({ pattern: new RegExp(String.raw`java\.nio\.file\.Files\.write\s*\(\s*java\.nio\.file\.Path\.of\s*\(\s*(?:${name}|["'][^"']+["'])\s*\)\s*,\s*${name}\s*\)`),
      marker: /java\.nio\.file\.Files\.write\s*\(/, reason: "Kotlin Files.write 实际写入受控内容" });
    if (source.language === "ruby") specs.push({ pattern: new RegExp(String.raw`File\.write\s*\(\s*(?:${name}|["'][^"']+["'])\s*,\s*${name}\s*\)`),
      marker: /File\.write\s*\(/, reason: "Ruby File.write 实际写入受控内容" });
    if (source.language === "rust") specs.push({ pattern: new RegExp(String.raw`std::fs::write\s*\(\s*(?:${name}|["'][^"']+["'])\s*,\s*${name}\s*\)`),
      marker: /std::fs::write\s*\(/, reason: "Rust std::fs::write 实际写入受控内容" });
  }
  if (impact === "deserialization") {
    if (source.language === "python" && source.lines.some((line) => /^\s*import\s+pickle\s*$/.test(line)) &&
        pythonNameUnshadowed(source, point, "pickle")) specs.push({
      pattern: new RegExp(String.raw`pickle\.loads\s*\(\s*${name}\s*\)`), marker: /pickle\.loads\s*\(/,
      reason: "Python pickle.loads 执行反序列化；可利用性仍需核验" });
    if (source.language === "php") specs.push({ pattern: new RegExp(String.raw`unserialize\s*\(\s*${name}\s*\)`),
      marker: /unserialize\s*\(/, reason: "PHP unserialize 执行反序列化；对象链仍需核验" });
    if (source.language === "ruby") specs.push({ pattern: new RegExp(String.raw`Marshal\.load\s*\(\s*${name}\s*\)`),
      marker: /Marshal\.load\s*\(/, reason: "Ruby Marshal.load 执行反序列化；对象链仍需核验" });
  }
  if (impact === "sqli") {
    if (source.language === "python" && hasSqliteCursorBinding(source, point)) specs.push({
      pattern: new RegExp(String.raw`cursor\.execute\s*\(\s*${name}\s*\)`), marker: /cursor\.execute\s*\(/,
      reason: "Python sqlite3 cursor.execute 执行原始 SQL；注入性仍需核验" });
    if (source.language === "php") specs.push({ pattern: new RegExp(String.raw`mysqli_query\s*\(\s*\$[A-Za-z_]\w*\s*,\s*${name}\s*\)`),
      marker: /mysqli_query\s*\(/, reason: "PHP mysqli_query 执行原始 SQL；注入性仍需核验" });
    if (source.language === "ruby") specs.push({ pattern: new RegExp(String.raw`ActiveRecord::Base\.connection\.execute\s*\(\s*${name}\s*\)`),
      marker: /ActiveRecord::Base\.connection\.execute\s*\(/,
      reason: "Ruby ActiveRecord connection.execute 执行原始 SQL；注入性仍需核验" });
  }
  for (const spec of specs) {
    const found = spec.pattern.exec(raw);
    // The syntax marker must start at the raw match, not at a later real call on
    // the same line (which could otherwise launder a match inside a comment).
    if (found && spec.marker.exec(code.slice(found.index))?.index === 0 &&
        !(impact === "sqli" && source.language === "python" &&
          /(?:^|[;\s])cursor\s*=(?!=)/.test(code.slice(0, found.index)))) {
      return { at: found.index, reason: spec.reason };
    }
  }
  return undefined;
}
