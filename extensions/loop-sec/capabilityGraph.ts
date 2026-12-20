/** Possible capability transitions for discovery. An edge is a question, never proof of a chain. */
export interface CapabilityEdge {
  from: string;
  to: string;
  requires: string;
}

export const CAPABILITY_EDGES: readonly CapabilityEdge[] = [
  { from: "ssrf", to: "file-read", requires: "The server-side request can reach a file-reading protocol or internal file service" },
  { from: "ssrf", to: "file-write", requires: "The response or an internal write service can place attacker-influenced bytes in a chosen file" },
  { from: "ssrf", to: "auth-bypass", requires: "A reachable internal or metadata service yields a usable credential or privileged action" },
  { from: "file-read", to: "info-disclosure", requires: "The read exposes a credential, secret or other actionable value" },
  { from: "info-disclosure", to: "auth-bypass", requires: "The exposed value is accepted at an authentication boundary" },
  { from: "file-upload", to: "file-write", requires: "The upload controls the destination path or bytes consumed later" },
  { from: "sqli", to: "file-write", requires: "The database can write files or load an extension in this deployment" },
  { from: "file-write", to: "rce", requires: "The written path is loaded, interpreted or executed after the write" },
  { from: "auth-bypass", to: "rce", requires: "The gained identity can invoke a code or command execution path" },
  { from: "deserialization", to: "rce", requires: "Attacker-controlled data reaches a gadget or executable deserializer" },
  { from: "ssti", to: "rce", requires: "The template engine permits executable expressions in this context" },
];

export interface CapabilityLead { capability: string; distance: number; next: string; requires: string; priority: number }

export function normalizedCapability(value: string): string {
  const impact = value.toLowerCase();
  if (impact === "rce" || impact.startsWith("rce-") || impact === "fixed-command") return "rce";
  return impact;
}

/** Reverse breadth-first search keeps only the shortest route to a declared outcome. */
export function capabilityLeads(targets: readonly string[], observed: readonly string[] = [], maxDepth = 3): CapabilityLead[] {
  const seeds = new Set(targets.map(normalizedCapability));
  const seen = new Set(seeds);
  const known = new Set(observed.map(normalizedCapability));
  const queue = [...seeds].map((capability) => ({ capability, distance: 0 }));
  const leads: CapabilityLead[] = [];
  for (let index = 0; index < queue.length; index++) {
    const current = queue[index]!;
    if (current.distance >= maxDepth) continue;
    for (const edge of CAPABILITY_EDGES) {
      if (edge.to !== current.capability || seen.has(edge.from)) continue;
      seen.add(edge.from);
      const distance = current.distance + 1;
      leads.push({ capability: edge.from, distance, next: edge.to, requires: edge.requires,
        priority: distance * 10 - (known.has(edge.from) ? 8 : 0) });
      queue.push({ capability: edge.from, distance });
    }
  }
  return leads.sort((a, b) => a.priority - b.priority || a.capability.localeCompare(b.capability));
}
