/** Compare a completed /goalsec run with a fully reviewed, small project label. */
import type { SecFinding, TreeSnapshot } from "../extensions/loop-sec/types.js";

export interface LabeledPoint { file: string; line: number }
export interface GoalRunLabel {
  id: string;
  scope: string;
  expectedSites: LabeledPoint[];
  forbiddenEdges?: { from: LabeledPoint; to: LabeledPoint }[];
}

const at = (point: { file?: string; line?: number } | undefined, expected: LabeledPoint): boolean =>
  point?.file === expected.file && point.line === expected.line;

function terminalAt(finding: SecFinding, point: LabeledPoint): boolean {
  const last = finding.path?.at(-1);
  return at(last, point) || at(finding.location, point);
}

export function scoreGoalRun(snapshot: TreeSnapshot, matchedIds: readonly string[],
  status: string, label: GoalRunLabel) {
  const matched = snapshot.findings.filter((finding) => matchedIds.includes(finding.id));
  const missing = label.expectedSites.filter((site) => !matched.some((finding) => terminalAt(finding, site)));
  const unexpected = matched.filter((finding) => !label.expectedSites.some((site) => terminalAt(finding, site)));
  const wrongEdges = matched.flatMap((finding) => (finding.path ?? []).slice(0, -1).flatMap((step, index) =>
    (label.forbiddenEdges ?? []).filter((edge) => at(step, edge.from) && at(finding.path?.[index + 1], edge.to))
      .map((edge) => ({ findingId: finding.id, from: edge.from, to: edge.to }))));
  return {
    label: label.id, scope: label.scope, scored: status === "complete",
    expectedSites: label.expectedSites.length,
    matchedSites: label.expectedSites.length - missing.length,
    falseNegatives: status === "complete" ? missing : null,
    falsePositiveFindingIds: unexpected.map((finding) => finding.id),
    labeledChainMisconnections: wrongEdges,
    note: "Only goal-matched findings in the labeled scope are scored. Missing sites are counted only after completion; forbiddenEdges detects only explicitly labeled wrong links.",
  };
}
