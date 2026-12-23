/** Tool-call fence for an in-flight /goalsec round. Pi invokes this before each tool executes. */
export const GOAL_READ_TOOL_NAMES = ["read", "grep", "find", "ls"] as const;
export const GOAL_AUDIT_TOOL_NAMES = [
  "sec_recon", "sec_finding", "sec_surface", "sec_clear", "sec_dig", "sec_reopen",
  "sec_update", "sec_verify", "sec_observe", "sec_recall", "sec_show",
  "sec_escalate", "sec_research", "sec_goal", "sec_constraint",
] as const;
const READ_TOOLS: ReadonlySet<string> = new Set(GOAL_READ_TOOL_NAMES);
const AUDIT_TOOLS: ReadonlySet<string> = new Set(GOAL_AUDIT_TOOL_NAMES);

export function goalToolNeedsFence(toolName: string): boolean {
  return !READ_TOOLS.has(toolName) && (!AUDIT_TOOLS.has(toolName) || toolName === "sec_verify");
}

export function goalToolBlockReason(toolName: string, verificationMode: "static" | "local"): string | undefined {
  if (READ_TOOLS.has(toolName)) return undefined;
  if (toolName === "sec_verify") return verificationMode === "local" ? undefined
    : "/goalsec 静态核验禁止命令探测；由操作者设置 goalVerificationMode=local 后可使用 sec_verify";
  if (AUDIT_TOOLS.has(toolName)) return undefined;
  return `/goalsec 轮次只允许读取工具和 sec_* 审计工具；${toolName} 可能绕过命令探测与审计约束`;
}
