/** Best-effort redaction before a command result becomes durable audit evidence. */
export function redactSecrets(text: string): { text: string; changed: boolean } {
  let out = text ?? "";
  let changed = false;
  const poke = (re: RegExp, replacement: string): void => {
    const next = out.replace(re, replacement);
    if (next !== out) changed = true;
    out = next;
  };
  poke(/((?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|sshpass)\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;&"'}]+)/gi, "$1***");
  poke(/(authorization\s*[:=]\s*(?:bearer|basic|token)\s+)[A-Za-z0-9._~+/=-]+/gi, "$1***");
  poke(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "***");
  return { text: out, changed };
}
