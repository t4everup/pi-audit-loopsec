/**
 * pi-audit-loopsec — extensions/loop-sec/reportText.ts
 *
 * The report's own words, in two languages.
 *
 * -----------------------------------------------------------------------
 * What is translated, and what is NOT
 * -----------------------------------------------------------------------
 *
 * This file holds the SCAFFOLDING: headings, labels, the method section, the
 * explicit non-claims. Those are the tool's words and the tool must say them in
 * the reader's language.
 *
 * It does NOT hold the findings. An assertion, a status reason, an evidence
 * excerpt and an impact are the MODEL's words, recorded verbatim in whatever
 * language the model wrote them. Translating them here would mean the report
 * paraphrases its own evidence, which is exactly the kind of laundering this
 * project exists to avoid — a reader must see the auditor's actual claim, not a
 * rendering of it.
 *
 * So a Chinese report needs both: these strings, AND a brief that tells the
 * model to write its assertions and evidence in Chinese. `reportLanguage` drives
 * both.
 *
 * -----------------------------------------------------------------------
 * Why a table and not a lookup at each call site
 * -----------------------------------------------------------------------
 *
 * A report with a missing translation is worse than one in the wrong language:
 * a half-translated heading reads as a bug and hides the structure. One object
 * per language means a new string cannot be added without both being updated —
 * the compiler refuses the incomplete one.
 */

export type ReportLanguage = "zh" | "en";

import type { VerificationTier } from "./types.js";

export const REPORT_LANGUAGES: ReportLanguage[] = ["zh", "en"];

export function isReportLanguage(value: unknown): value is ReportLanguage {
  return value === "zh" || value === "en";
}

/** The label for a severity, so a Chinese report does not say "HIGH". */
/**
 * A fence long enough to hold `parts` verbatim.
 *
 * Markdown closes a fence only with a run of backticks at least as long as the
 * opening one. The strings this report embeds are transcripts, and a transcript
 * frequently contains its OWN ``` fence — a model that ran a command and pasted
 * the output, or one that quoted a code block. Embedding that inside a ``` fence
 * closes the outer fence early.
 *
 * The damage is invisible to a parity check: the outer CLOSING fence then opens a
 * new fence, so the document keeps an EVEN number of fence lines while every
 * section after the bad one is swallowed into a code block. Measured on a real
 * audit: 9 of 228 evidence entries carried a fence, and the first of them
 * corrupted all 17 findings below it.
 *
 * So the fence is DERIVED from the content instead of assumed to be three.
 */
export function fenceFor(...parts: string[]): string {
  let longest = 0;
  for (const p of parts) for (const m of p.match(/`+/g) ?? []) longest = Math.max(longest, m.length);
  return "`".repeat(Math.max(3, longest + 1));
}
export function severityLabel(severity: string | undefined, lang: ReportLanguage): string {
  if (!severity) return lang === "zh" ? "未评级" : "UNRATED";
  const zh: Record<string, string> = { critical: "严重", high: "高危", medium: "中危", low: "低危", info: "信息" };
  return lang === "zh" ? (zh[severity] ?? severity.toUpperCase()) : severity.toUpperCase();
}
// -----------------------------------------------------------------
//
// A second table rather than a second file, because the rule this file exists to
// enforce is "one object per language so a new string cannot be added without both
// being updated". Splitting the sec strings out would leave that rule in two places.
//
// The CAVEAT is the load-bearing part. Everywhere else in this extension the
// non-claims go at the foot of the report; here they go FIRST, because the reader is
// about to scroll findings GROUPED BY SEVERITY and severity is exactly the field
// this mode does not check.

export interface SecStrings {
  title: string;
  generatedFrom: string;
  /** WHICH MODEL wrote this audit. See AuditLoopState.model. */
  modelLine: (model: string, level: string) => string;
  objective: string;
  generatedAt: string;
  run: string;
  duration: string;
  stoppedBecause: string;
  /** `yes`/`no` for the summary's boolean rows, in the reader's language. */
  yes: string;
  no: string;
  stillRunning: string;

  // The caveat, printed before anything else.
  caveatTitle: string;
  caveatIntro: string;
  caveatColMissing: string;
  caveatColMeans: string;
  caveatNoTier: string;
  caveatNoTierWhy: string;
  caveatNoFalsification: string;
  caveatNoFalsificationWhy: string;
  caveatNoChallenge: string;
  caveatNoChallengeWhy: string;
  caveatNoSeverity: string;
  caveatNoSeverityWhy: string;
  caveatNoGate: string;
  caveatNoGateWhy: string;
  caveatEnforced: string;
  caveatRerun: string;

  summaryTitle: string;
  /** The run's own summary: what it spent, what it established, what it never got to. */
  runSummaryTitle: string;
  runSummaryRounds: (rounds: number, kinds: string, duration: string) => string;
  runSummaryProduced: (findings: number, bySeverity: string, cleared: number, observed: number) => string;
  runSummaryUnverified: (n: number) => string;
  runSummaryExcludedTitle: string;
  runSummaryExcludedLine: (id: string, sev: string, why: string) => string;
  runSummaryExcludedMore: (n: number) => string;
  runSummaryLeft: (items: number, ids: string) => string;
  runSummaryNothingLeft: string;
  /** A deep run enumerates SUB-QUESTIONS, not attack surface — same sentence, different noun. */
  runSummaryLeftDeep: (items: number, ids: string) => string;
  runSummaryNothingLeftDeep: string;
  rowFindings: string;
  rowUnrated: string;
  rowPreAuth: string;
  rowPostAuth: string;
  rowUnassessed: string;
  rowNote: string;
  /** `侦察轮次` — how many recon sections the run recorded, out of how many it takes. */
  rowReconRounds: (recorded: number, planned: number) => string;
  /** Deep runs only: the context came from a finding, not from a recon pass. */
  rowDeepSeed: string;
  /** The banner that says this report is a DEEP run, naming the finding it came from. */
  deepBanner: (findingId: string, title: string, parentDir: string) => string;
  /** The operator's steer, when the deep run was opened with one. Printed under the banner. */
  deepDirective: (text: string) => string;
  noFindings: string;
  /** Deep runs only: the same statement WITHOUT the pointer to the section they do not print. */
  noFindingsDeep: string;
  /** The verification split — the one thing that tells a reader which lines were RUN. */
  rowVerified: string;
  rowUnverified: string;
  probesOffNote: (verified: number, total: number) => string;
  probesOnNote: (verified: number, total: number) => string;
  /** The heading of a finding's verification block. */
  verifyHeading: string;
  /** Printed under a verification whose output had secrets replaced. */
  verifyRedacted: string;
  verifyReproduced: string;
  verifyDisconfirmed: string;
  /** The third state: the run could not speak to the finding, and why. */
  /** `cause` is a code: precondition | timeout | signal | other. */
  verifyInconclusive: (cause: string) => string;
  /** Label for the precondition line, when the run declared one. */
  verifyPrecondition: string;
  /** The contract, restated at the top of the report: what counted as the result. */
  contractTitle: string;
  contractNote: string;
  /** Counts: how many findings reached the bar, and how many have unverified hops. */
  contractRows: (reached: number, total: number, withAssumptions: number, unassessed: number) => string;
  /** A /goalsec run's goal section: what was asked for, and what happened to each one. */
  goalsTitle: (tally: string) => string;
  goalsNote: string;
  goalMetLine: (id: string, text: string, evidence: string) => string;
  goalOpenLine: (id: string, text: string, condition: string) => string;
  goalAbandonedLine: (id: string, text: string, reason: string) => string;
  goalBlockedLine: (id: string, text: string, reason: string) => string;
  goalNoReason: string;
  constraintsTitle: string;
  constraintsNote: string;
  constraintLine: (kind: "allow" | "deny", text: string) => string;

  verifyConfirmed: string;
  verifyNotConfirmed: string;

  coverageTitle: string;
  /** Appended to the coverage row when the number is a memoised one. */
  coverageMeasuredAt: (round: number) => string;
  rowCited: string;
  rowGapDirs: string;  coverageNotMeasured: (why: string) => string;
  coverageNoGap: string;
  coverageGapNote: string;
  coverageGapLine: (dir: string, files: number) => string;

  // The attack surface — the work list, and how far the run got with it.
  surfaceTitle: string;
  /** Deep runs only: the same table, but the unit is a sub-question rather than an attack surface. */
  questionTitle: string;
  questionIntro: string;
  surfaceIntro: string;
  rowSurfaceTotal: string;
  rowSurfaceExamined: string;
  rowSurfaceCleared: string;
  rowSurfaceProductive: string;
  /** Items mid-dig, and the rounds a depth round may cost. */
  rowSurfaceDigging: string;
  /** Items examined and left unresolved — not the same as never looked at. */
  rowSurfaceAttempted: string;
  /** Where the map came from, when part of it was enumerated by another run. */
  rowSurfaceAdopted: (n: number, stamp: string) => string;
  /** Open items nobody can be pointed at. See SurfaceProgress.unlocated. */
  rowSurfaceUnlocated: string;
  diggingTitle: string;
  diggingNote: string;
  diggingLine: (id: string, title: string, used: number, budget: number) => string;
  rowSurfaceRounds: string;
  /** The class ledger: (item x category) pairs, the second denominator. */
  rowClasses: string;
  rowClassesUnchecked: string;
  classesByAssertion: (n: number) => string;
  classesRemaining: (id: string, left: string) => string;
  /** Chains — findings that combine other findings. */
  rowChains: string;
  /** \
   * \
   * `被前提阻塞的高危发现` — the near misses: real, high, and not yet reachable. */
  rowGated: (gated: number, total: number) => string;
  chainTitle: string;
  chainNote: string;
  chainOfLabel: (ids: string) => string;
  chainLine: (id: string, sev: string, title: string, parts: string) => string;
  surfaceNone: string;
  surfaceAllExamined: string;
  surfaceOpenTitle: string;
  surfaceOpenNote: string;
  /** Items handed rounds that reached no conclusion — NOT the same as never looked at. */
  surfaceTouchedTitle: string;
  surfaceTouchedNote: string;
  surfaceClearedTitle: string;
  surfaceClearedNote: string;
  surfaceClearedLine: (id: string, title: string, reason: string, guard: string) => string;
  /**
   * One line per class, each with its OWN guard — the reason the ledger stores one per class. Printing
   * only the item-level guard would show one line for a place cleared from three angles.
   */
  surfaceClearedClass: (category: string, reason: string, guard: string) => string;
  surfaceOpenLine: (id: string, kind: string, title: string, where: string) => string;
  surfaceItemLabel: (id: string) => string;

  findingsTitle: (n: number) => string;
  noneRecorded: string;

  notReadTitle: string;
  notReadNote: string;

  // One finding. ORDERED THE WAY A HUNTER READS IT, and every label earns its line.
  // The old block put four labelled lines (位置 / 来自攻击面 / 是否需要身份认证 / 记录于)
  // in a wall before anything useful, buried the PoC under 36 lines of evidence, and
  // repeated a two-line disclaimer on every finding when the preamble already carried
  // the full table. Measured on a real X-Road report: 27-102 lines per finding, of which
  // the metadata was 8-9 and the caveat 2 — pure overhead on every single one.
  authPre: string;
  authPost: string;
  authUnassessed: string;
  /** `认证：` — the label for the one-line metadata strip. */
  authShort: string;
  /** What separates the fields of that strip. */
  metaSeparator: string;
  roundShort: (n: number) => string;
  surfaceShort: (id: string) => string;
  /** `怎么打` — the PoC, and it comes BEFORE the chain. */
  pocHeading: string;
  /** `调用链` — the numbered path. */
  chainHeading: string;
  /** `链子分析` — the sink→source prose, when a structured chain exists as well.
  *  Fenced like the chain: the reasoning IS part of the 6-part hunter format. */
  notesHeading: string;
  evidenceHeading: string;
  notVerifiedShort: string;
  /**  — the gate block of a gated finding. */
  gateHeading: string;
  gateOpen: string;
  pursuitOpen: (spent: number) => string;
  /**
   * Why this finding was DEEPENED, and how much of its depth budget it has spent.
   *
   * Without this the report cannot distinguish "the run decided this was the thing worth finishing"
   * from "the run happened to work on it" — the depth reflex is the whole reason a breakthrough is
   * pursued instead of filed, and it left no trace in the report.
   */
  depthLine: (reasons: string, spent: number, budget: number) => string;
  depthReasonGate: string;
  depthReasonDeepen: string;
  depthReasonUnproven: string;
  pursuitClosed: (spent: number, reason: string) => string;
  /** The finding WAS run — what is still missing is falsification and a challenge round. */
  notFalsifiedShort: string;
  /** Labels inside a finding's verification fence. */
  verifyCommand: string;
  verifyExit: string;
  verifyExpect: string;
  verifyOutput: string;
  verifyTimeout: string;

  footer: string;
}

const SEC_ZH: SecStrings = {
  title: "# /goalsec — 安全研究报告",
  generatedFrom: "_由 `/goalsec` 的持久化记录生成；目标状态与证据关联在生成时重新计算。_",
  modelLine: (model, level) =>
    `- **模型**: \`${model}\`${level ? `（思考 ${level}）` : ""} —— 一份不说明由哪个模型产出的审计报告，无法被评判。`,
  objective: "目标",
  generatedAt: "生成于",
  run: "运行",
  duration: "时长",
  stoppedBecause: "停止原因（当时记录）",
  yes: "是",
  no: "**没有**",
  stillRunning: "（仍在运行）",

  caveatTitle: "## 证据和范围说明",
  caveatIntro:
    "**按每条记录分别判断。** 目标侧效果、源码/二进制路径、部署身份和审计范围有不同证据条件；任何一项成立都不自动证明其余项。",
  caveatColMissing: "核查项",
  caveatColMeans: "阅读方式",
  caveatNoTier: "**效果复现**",
  caveatNoTierWhy: "有当前 GP/验证记录才标记效果；模型文字和 PoC 自报成功不计入。",
  caveatNoFalsification: "**反证记录**",
  caveatNoFalsificationWhy: "只以实际记录的证伪或排除理由为准；缺失时不能推定已排除误报。",
  caveatNoChallenge: "**逐跳机制**",
  caveatNoChallengeWhy: "ELF 内边需当前 B-id，跨产物边需当前 L-id；E-id 两端地址出现只证明读到了位置。",
  caveatNoSeverity: "**严重性**",
  caveatNoSeverityWhy: "等级是研究判断，需结合可达性、前提和效果审阅。",
  caveatNoGate: "**范围结案**",
  caveatNoGateWhy: "延后的产物和未定位的攻击面保持可见，不代表已经审计。",
  caveatEnforced:
    "**可核查位置**：源码使用 `file:line` 与当前指纹；编译产物使用原件哈希和地址。证据等级见各条发现与目标状态。",
  caveatRerun:
    "上报前复核尚未解决的路径跳、认证前提与部署身份；用 `/goalsec resume` 继续现有运行。",

  summaryTitle: "## 概览",
  // THE RUN'S OWN SUMMARY. A run that stopped without reaching its goal used to end with one line — why it
  // stopped — and nothing about what it DID. Measured on a real goal run: 25 rounds, 3 findings, one pursuit
  // refuted four ways, and the operator's only signal was "0/1 目标达成". A report has to answer "这 25 轮换来了
  // 什么" before it answers anything else.
  runSummaryTitle: "## 这次运行做到了什么",
  runSummaryRounds: (rounds, kinds, duration) =>
    `**轮次** ${rounds} 轮${kinds ? `（${kinds}）` : ""}${duration ? ` · 用时 ${duration}` : ""}`,
  runSummaryProduced: (findings, bySeverity, cleared, observed) =>
    `**产出** 发现 ${findings} 条${bySeverity ? `（${bySeverity}）` : ""} · 判定有守卫 ${cleared} 处 · 观察 ${observed} 条`,
  runSummaryUnverified: (n) => `**未验证** ${n} 条高危以上发现是静态断言 —— 没跑过 PoC，报告不会把它算成已复现。`,
  runSummaryExcludedTitle: "**已经排除的路**（不必重跑）：",
  runSummaryExcludedLine: (id, sev, why) => `- **${id}** [${sev}] ${why}`,
  runSummaryExcludedMore: (n) => `- … 还有 ${n} 条`,
  runSummaryLeft: (items, ids) => `**还没做的**：攻击面还有 ${items} 条没有当前可核查结论（${ids}）。`,
  runSummaryNothingLeft: "**还没做的**：攻击面已经全部走过一遍。",
  runSummaryLeftDeep: (items, ids) => `**还没回答的**：还有 ${items} 个子问题没答（${ids}）。`,
  runSummaryNothingLeftDeep: "**还没回答的**：列出的子问题都答过了。",
  rowFindings: "记录的发现",
  rowUnrated: "**未评级的**",
  rowPreAuth: "无需认证可达",
  rowPostAuth: "标注为认证后",
  rowUnassessed: "**认证要求未评估**",
  rowNote: "已记录侦察笔记",
  rowReconRounds: (recorded, planned) => `侦察轮次（决定了本次能看到什么）`,
  rowDeepSeed: "种子上下文（来自父发现的记录，不是一次侦察）",
  deepDirective: (text) => `> **操作者要求重点（方向，不是结论）：** ${text}`,
  deepBanner: (findingId, title, parentDir) =>
    "> **这是一次深挖运行（不是扫描）。** 全部工作围绕 `" +
    findingId +
    "` 这一个发现展开：" +
    title +
    "\n>\n> 上下文来自 `" +
    (parentDir === "." ? "主运行" : parentDir) +
    "` 记录的该发现，没有侦察阶段；工作清单是子问题。",
  rowVerified: "**效果已见证或验证断言已命中**",
  rowUnverified: "仅静态记录（无当前效果见证）",
  probesOffNote: (v, t) =>
    `下面 ${t} 条发现没有当前效果见证；可用 sec_verify 或 sec_dynamic_verify 记录可检查的目标侧效果。`,
  probesOnNote: (v, t) => `其中 **${v}/${t}** 条有当前效果见证或命中了验证断言；路径机制仍需单独核查。`,
  verifyHeading: "**验证**",
  verifyRedacted: "_输出里识别到口令 / token / JWT 的形态，已替换为 \`***\` —— **尽力而为**，原值未保存，也不保证全部识别。_",
  verifyPrecondition: "前提",
  verifyReproduced: "**已复现** —— 命令结果命中了跑前声明的可检查断言",
  verifyDisconfirmed: "**已证伪** —— 跑完了，结果**不符合**跑之前声明的预期：要么发现是错的，要么预期是错的",
  verifyInconclusive: (cause) =>
    cause === "precondition"
      ? "**无法判定** —— **声明的前提没有成立**，所以这次运行没有检验这条发现：它既不算证实也不算证伪。"
      : cause === "timeout"
        ? "**无法判定** —— 命令**在时间预算内没有跑完**，被杀了。没有跑完不等于不成立。"
        : cause === "signal"
          ? "**无法判定** —— 命令被信号终止，没有退出码。没有跑完不等于不成立。"
          : cause === "assertion"
            ? "**无法判定** —— 未声明可检查的效果断言；命令退出成功不等于漏洞复现。"
            : cause === "truncated"
              ? "**无法判定** —— 输出已截断，未看到断言不能证明效果不存在。"
              : cause === "provenance"
                ? "**无法判定** —— 自由命令结果缺少当前目标文件指纹或可核对的程序身份，不能作为漏洞复现证明。"
          : "**无法判定** —— 这次运行无法判定。",
  contractTitle: "## 验收标准（本次运行按这个算结果）",
  contractNote:
    "以本次目标声明的 impact、认证位置、经由能力与效果/机制要求验收；链路中的每一跳须由前一跳驱动。运行契约见 `.pi-loopsec/contract.md`。",
  goalsTitle: (tally) => `## 目标（${tally}）`,
  goalsNote:
    "这次运行开始时就声明了要拿到什么，**达成与否由记录的字段算出来**，不是由模型宣称。一个没达成的目标仍然是结果：它说明这条路走到了哪里。",
  goalMetLine: (id, text, evidence) => `- ✅ **${id}** ${text}\n  - 达成物证：${evidence}`,
  goalOpenLine: (id, text, condition) => `- ○ **${id}** ${text}\n  - **未达成** —— 达成条件是 ${condition}，没有任何发现满足它`,
  goalAbandonedLine: (id, text, reason) => `- ⊘ **${id}** ${text}\n  - **放弃**：${reason}`,
  goalBlockedLine: (id, text, reason) => `- ⏸ **${id}** ${text}\n  - **被阻塞，需要操作者**：${reason}`,
  goalNoReason: "未记录理由",
  constraintsTitle: "## 操作约束（这次运行应遵守的边界）",
  constraintsNote: "来自目标的明确要求，已注入每一轮简报。边界被越过的部分是**这次审计的可信度问题**，不是漏洞。",
  constraintLine: (kind, text) => `- **${kind === "allow" ? "允许" : "禁止"}**：${text}`,
  contractRows: (reached, total, withAssumptions, unassessed) =>
    `**达到【终点】: ${reached}/${total}** 条发现。` +
    (withAssumptions > 0 ? ` 其中 ${withAssumptions} 条带 [假设]，**不计入**。` : "") +
    (unassessed > 0 ? ` ${unassessed} 条没填 impact —— 报告无法判断是否过线。` : ""),
  verifyConfirmed: "已复现 —— 下面的命令真的运行过，结果符合跑之前声明的预期",
  verifyNotConfirmed: "**未复现** —— 跑过了，但结果**不符合**跑之前声明的预期：要么发现是错的，要么预期是错的",
  noFindings:
    "**没有记录任何发现。** 这是合法结果，但它**不是**项目干净的证据。见下面未被发现引用的目录。",
  // No 「未读」 in a deep report, so the pointer to it would dangle. The honest version states the
  // limit WITHOUT pointing at a section that does not exist: one finding was the target.
  noFindingsDeep:
    "**没有记录任何发现。** 这是合法结果——一轮为了看起来有产出而编造发现，比空手而归更糟——但它**不是**这条发现不成立的证据：本次运行只围绕它一个，其余部分没有按扫描方式覆盖。",

  coverageTitle: "## 覆盖",
  coverageMeasuredAt: (round) =>
    `> 这个数字测于第 ${round} 轮，不是本轮（全项目扫描按 \`coverageEveryRounds\` 隔几轮做一次，\`/goalsec report\` 会重测）。`,
  rowCited: "**被某条发现引用过的文件**",
  rowGapDirs: "**ZERO 发现的目录**",
  coverageNotMeasured: (why) => `_未测量 —— ${why}。**未测量不等于已覆盖。**_`,
  coverageNoGap:
    "每个够大的目录都至少有一条发现引用过它。这不等于查干净了，只等于没有整块空白。",
  coverageGapNote:
    "> **目录没有发现引用，不等于未读或已审完。** 观察记录可能涉及这些文件；这里仅统计发现的引用。",
  coverageGapLine: (dir, files) => `- \`${dir}\` — ${files} 个文件，未被发现引用`,

  surfaceTitle: "## 攻击面",
  questionTitle: "## 子问题",
  questionIntro:
    "这次深挖拆出的子问题，以及每一条答到了哪一步。**「已确认有防护 / 已确定为假」是一个结果** —— 它把这一条从「还没查」变成了「查过，不成立」，而后者才是深挖能往下走的原因。",
  surfaceIntro:
    "这次运行枚举的攻击面，以及它每一项做到了哪一步。**「已分析并确认有防护」是一个结果** —— 它是「这部分有人看过并确认没问题」的唯一证据。",
  rowSurfaceTotal: "**攻击面上的项**",
  rowSurfaceExamined: "**登记攻击面已分析**",
  rowSurfaceCleared: "已确认有防护",
  rowSurfaceProductive: "产出了发现",
  rowSurfaceDigging: "**仍在深挖（未定论）**",
  rowSurfaceAttempted: "**看过但未定论**",
  // THE MAP'S PROVENANCE. A coverage table that does not say where the list came from implies this run found
  // every entry itself, which is the same "absence stated as coverage" failure the class ledger fixes.
  rowSurfaceAdopted: (n, stamp) =>
    `| **其中来自其它运行**（是地图，不是结论；戳 \`${stamp}\`） | ${n} |`,
  rowSurfaceUnlocated: "**未定位（排在最后，可能轮不到）**",
  diggingTitle: "## 仍在深挖",
  diggingNote:
    "这些项被读过、**主动要求了更多轮**，但还没得出结论。它们既不是「已确认有防护」，也不是「没看过」—— 是一段没走完的追踪。",
  diggingLine: (id, title, used, budget) => `- **${id}** ${title} — 已用 ${used}/${budget} 个深挖轮，仍未定论`,
  rowSurfaceRounds: "**花在枚举上的轮次**",
  rowClasses: "**类别已记录独立守卫**",
  rowClassesUnchecked: "**类别未记录独立守卫**",
  classesByAssertion: (n) =>
    `_其中 ${n} 项里多个类别共用同一条理由 —— 它们的守卫没有被分别记录，所以未测的角度不在这条账上。_`,
  classesRemaining: (id, left) => `- **${id}** 还差：${left}`,
  rowChains: "**组合链**",
  rowGated: (gated, total) => `**被前提阻塞的高危发现（近失，优先追索）**`,
  chainTitle: "## 组合链",
  chainNote:
    "这些发现**由其他发现组合而成** —— 它们的任何一部分单独都到不了这里。它们通常是整份报告里最重的东西：一个写原语单独是中危，写进一个会被执行的文件就是 root 代码执行。",
  chainOfLabel: (ids) => `**组合自：** ${ids}`,
  chainLine: (id, sev, title, parts) => `- **${id}** [${sev}] ${title}
  - 组合自：${parts}`,
  surfaceNone: "_这次运行没有枚举攻击面。_",
  surfaceAllExamined: "列表上的每一项已有条目级结论；类别守卫覆盖率仍以上表为准。",
  surfaceOpenTitle: "## 尚无可核查结论",
  surfaceTouchedTitle: "## 看过但未定论",
  surfaceTouchedNote:
    "这些项被分配过轮次，但**既没确认有防护、也没得出结论**。它们不是「没看过」—— 是看过了、没查完。别把这一节和上一节混起来。",
  surfaceOpenNote:
    "这些项尚无当前可核查结论；可能尚未分配轮次，也可能因旧证据失效而重新打开。",
  surfaceClearedTitle: "## 已分析并确认有防护",
  surfaceClearedNote:
    "这些项被读过并追踪过，结论是**不可利用**，理由如下。这一节和上面的发现一样重要 —— 它是一份分析报告而非一份 bug 列表的原因。",
  surfaceClearedLine: (id, title, reason, guard) => `- **${id}** ${title}\n  - ${reason}\n  - 守卫位置：${guard}`,
  surfaceClearedClass: (category, reason, guard) => `  - **[类别 ${category}]** ${reason} · ${guard}`,
  surfaceOpenLine: (id, kind, title, where) => `- \`${id}\` [${kind}] ${title}${where ? ` — \`${where}\`` : ""}`,
  surfaceItemLabel: (id) => `**来自攻击面：** \`${id}\``,

  findingsTitle: (n) => `## 发现（${n}）`,
  noneRecorded: "_没有记录。_",

  notReadTitle: "## 未被发现引用的目录",
  notReadNote: "这些子树未被发现引用；不能据此判断是否已读取或是否安全。",

  authPre: "**认证前可达**",
  authPost: "认证后",
  authUnassessed: "**未评估**（≠ 认证前）",
  authShort: "认证：",
  metaSeparator: " · ",
  roundShort: (n) => `第 ${n} 轮`,
  surfaceShort: (id) => `攻击面 ${id}`,
  pocHeading: "**怎么打**",
  chainHeading: "**调用链**",
  notesHeading: "**链子分析**",
  evidenceHeading: "**物证**",
  gateHeading: "**前提（要利用它还需要什么成立）**",
  gateOpen: "_（没有剩余前提——门已打开）_",
  pursuitOpen: (spent) => `追索中：已花 ${spent} 轮攻这个前提，仍未打开。`,
  depthLine: (reasons, spent, budget) => `**为什么在深挖：** ${reasons}（已花 ${spent}/${budget} 轮）`,
  depthReasonGate: "它是被前提挡住的近失——攻开前提比另找一条路更值",
  depthReasonDeepen: "记录时被标为突破点",
  depthReasonUnproven: "高危但一次都没跑过——静态结论还没被证伪",
  pursuitClosed: (spent, reason) => `追索已结束（${spent} 轮）：${reason}`,
  notVerifiedShort: "_无当前效果见证；具体路径与严重性仍需按物证复核。_",
  notFalsifiedShort: "_有命令验证记录；其效果、反证与路径机制仍需分别核查。_",
  verifyCommand: "命令",
  verifyExit: "退出码",
  verifyExpect: "跑前预期",
  verifyOutput: "输出",
  verifyTimeout: "被超时杀掉，没有跑完",

  footer:
    "_由 pi-audit-loopsec 从 `.pi-loopsec/` 生成。重跑 `/goalsec report` 可从状态重新生成。_",
};

const SEC_EN: SecStrings = {
  title: "# /goalsec — security research report",
  generatedFrom: "_Generated from the persistent `/goalsec` record; goal status and evidence links are recomputed._",
  modelLine: (model, level) =>
    `- **Model**: \`${model}\`${level ? ` (thinking ${level})` : ""} — an audit report that does not say what produced it cannot be judged.`,
  objective: "Objective",
  generatedAt: "Generated",
  run: "Run",
  duration: "Duration",
  stoppedBecause: "Recorded stop reason",
  yes: "yes",
  no: "**no**",
  stillRunning: "(still running)",

  caveatTitle: "## Evidence and scope",
  caveatIntro:
    "**Assess each claim separately.** Target-side effect, source or binary path, deployment identity and audit scope have distinct evidence requirements.",
  caveatColMissing: "Check",
  caveatColMeans: "How to read it",
  caveatNoTier: "**Effect reproduction**",
  caveatNoTierWhy: "Only a current GP or verification record establishes an effect; prose or a PoC's own success message does not.",
  caveatNoFalsification: "**Refutation**",
  caveatNoFalsificationWhy: "Only recorded refutation or exclusion reasons count; absence does not imply a low false-positive rate.",
  caveatNoChallenge: "**Hop-by-hop mechanism**",
  caveatNoChallengeWhy: "Same-ELF edges need current B evidence and cross-artifact edges need current L evidence. An E record locating endpoints alone proves no edge.",
  caveatNoSeverity: "**Severity**",
  caveatNoSeverityWhy: "Severity is a research judgement that needs review alongside reachability, prerequisites and effect.",
  caveatNoGate: "**Scope closure**",
  caveatNoGateWhy: "Deferred artifacts and unlocated surface items remain visible and are not treated as reviewed.",
  caveatEnforced:
    "**Checkable coordinates:** source uses `file:line` with a current fingerprint; compiled artifacts use the original hash and address. Read each finding's evidence grade and goal status.",
  caveatRerun:
    "Before reporting, review unresolved path hops, authentication premises and deployment identity. Use `/goalsec resume` to continue the run.",

  summaryTitle: "## Summary",
  runSummaryTitle: "## What this run actually did",
  runSummaryRounds: (rounds, kinds, duration) =>
    `**Rounds** ${rounds}${kinds ? ` (${kinds})` : ""}${duration ? ` · ${duration} elapsed` : ""}`,
  runSummaryProduced: (findings, bySeverity, cleared, observed) =>
    `**Produced** ${findings} finding(s)${bySeverity ? ` (${bySeverity})` : ""} · ${cleared} place(s) found guarded · ${observed} observation(s)`,
  runSummaryUnverified: (n) => `**Not verified**: ${n} high-or-worse finding(s) are static claims — no PoC was run, and the report does not count them as reproduced.`,
  runSummaryExcludedTitle: "**Paths already ruled out** (do not re-run):",
  runSummaryExcludedLine: (id, sev, why) => `- **${id}** [${sev}] ${why}`,
  runSummaryExcludedMore: (n) => `- … ${n} more`,
  runSummaryLeft: (items, ids) => `**Not done**: ${items} attack-surface item(s) lack a current checkable conclusion (${ids}).`,
  runSummaryNothingLeft: "**Not done**: every attack-surface item was visited at least once.",
  runSummaryLeftDeep: (items, ids) => `**Unanswered**: ${items} sub-question(s) are still open (${ids}).`,
  runSummaryNothingLeftDeep: "**Unanswered**: every listed sub-question was answered.",
  rowFindings: "Findings recorded",
  rowUnrated: "**no severity recorded**",
  rowPreAuth: "Reachable WITHOUT authentication",
  rowPostAuth: "Marked post-auth",
  rowUnassessed: "**Authentication NOT assessed**",
  rowNote: "Recon note recorded",
  rowReconRounds: (recorded, planned) => `Recon rounds (what this run can see)`,
  rowDeepSeed: "Seed context (the parent finding record, not a recon pass)",
  deepDirective: (text) => `> **The operator asked for this to be the focus (a direction, not a conclusion):** ${text}`,
  deepBanner: (findingId, title, parentDir) =>
    "> **This is a DEEP run, not a sweep.** Every round works one finding: `" +
    findingId +
    "` — " +
    title +
    "\n>\n> The context is the record `" +
    (parentDir === "." ? "the main run" : parentDir) +
    "` kept for it; there is no recon phase, and the work list is sub-questions.",
  rowVerified: "**Effect witnessed or verification assertion matched**",
  rowUnverified: "Static record without a current effect witness",
  probesOffNote: (v, t) =>
    `These ${t} findings have no current effect witness. sec_verify or sec_dynamic_verify can record a checkable target-side effect.`,
  probesOnNote: (v, t) => `**${v}/${t}** have a current effect witness or matched a verification assertion; the claimed mechanism needs separate review.`,
  verifyHeading: "**Verification**",
  verifyRedacted: "_Credentials (password / token / JWT shapes) were replaced with \`***\` — **best-effort**, the original was not kept, and it is not guaranteed to catch everything._",
  verifyPrecondition: "Precondition",
  verifyReproduced: "**Reproduced** — the run matched a checkable assertion declared before execution",
  verifyDisconfirmed: "**Disconfirmed** — it ran, and the result contradicted the stated expectation: either the finding is wrong or the expectation was",
  verifyInconclusive: (cause) =>
    cause === "precondition"
      ? "**Inconclusive** — **the stated precondition did not hold**, so this run did not test the finding: it is neither confirmation nor refutation."
      : cause === "timeout"
        ? "**Inconclusive** — the command **did not finish inside the time budget** and was killed. Not finishing is not the same as not holding."
        : cause === "signal"
          ? "**Inconclusive** — the command was terminated by a signal and produced no exit code. Not finishing is not the same as not holding."
          : cause === "assertion"
            ? "**Inconclusive** — no checkable effect assertion was declared; command success does not reproduce a vulnerability."
            : cause === "truncated"
              ? "**Inconclusive** — output was truncated, so the missing assertion cannot refute the effect."
              : cause === "provenance"
                ? "**Inconclusive** — the free-form command result lacks a current target fingerprint or a checkable program identity."
          : "**Inconclusive** — this run could not settle it.",
  contractTitle: "## Acceptance bar (what counted as a result)",
  contractNote:
    "Acceptance follows this run's declared impact, authentication position, intermediate capabilities, and effect or mechanism requirements. Each claimed chain hop must be driven by the previous one. See `.pi-loopsec/contract.md`.",
  goalsTitle: (tally) => `## Goals (${tally})`,
  goalsNote:
    "The run declared what it was after before it started, and whether each one was reached is COMPUTED from the recorded fields — not claimed. A goal that was not reached is still a result: it says how far the road went.",
  goalMetLine: (id, text, evidence) => `- ✅ **${id}** ${text}\n  - met by: ${evidence}`,
  goalOpenLine: (id, text, condition) => `- ○ **${id}** ${text}\n  - **NOT REACHED** — the condition was ${condition}, and no finding satisfies it`,
  goalAbandonedLine: (id, text, reason) => `- ⊘ **${id}** ${text}\n  - **abandoned**: ${reason}`,
  goalBlockedLine: (id, text, reason) => `- ⏸ **${id}** ${text}\n  - **blocked, waiting for the operator**: ${reason}`,
  goalNoReason: "No reason recorded",
  constraintsTitle: "## Operation constraints (the boundary this run was given)",
  constraintsNote:
    "Stated in the objective and injected into every briefing. Crossing one is a credibility problem for the audit, not a vulnerability.",
  constraintLine: (kind, text) => `- **${kind === "allow" ? "allowed" : "denied"}**: ${text}`,
  contractRows: (reached, total, withAssumptions, unassessed) =>
    `**Reached the bar: ${reached}/${total}** finding(s).` +
    (withAssumptions > 0 ? ` ${withAssumptions} carry [assumption] hops and are NOT counted.` : "") +
    (unassessed > 0 ? ` ${unassessed} have no impact recorded — the report cannot tell whether they reached it.` : ""),
  verifyConfirmed: "REPRODUCED — the command below was actually run and matched the expectation stated before it",
  verifyNotConfirmed: "**NOT REPRODUCED** — it was run and did NOT match the pre-stated expectation: either the finding is wrong or the expectation was",
  noFindings:
    "**No findings were recorded.** This is a legitimate outcome, but it does not establish that the project is clean. See the directories not cited by findings below.",
  // No unread list in a deep report, so the pointer to it would dangle. The honest version states the
  // limit WITHOUT pointing at a section that does not exist.
  noFindingsDeep:
    "**No findings were recorded.** That is a legitimate outcome — a run that invents findings to look productive is worse than one that comes back empty — but it is not evidence that THIS finding does not hold: the run was scoped to it alone, and nothing else was covered the way a sweep covers it.",

  coverageTitle: "## Coverage",
  coverageMeasuredAt: (round) =>
    `> Measured at round ${round}, not this one (the project walk runs every \`coverageEveryRounds\` rounds; \`/goalsec report\` remeasures).`,
  rowCited: "**Files cited by a finding**",
  rowGapDirs: "**Directories with ZERO findings**",
  coverageNotMeasured: (why) => `_Not measured — ${why}. **Not measured is not fully covered.**_`,
  coverageNoGap:
    "Every directory of any size is cited by at least one finding. That is not the same as having been cleared — it only means there is no whole block left blank.",
  coverageGapNote:
    "> **No finding citation does not mean unread or reviewed.** Observations may cover these files; this count tracks findings only.",
  coverageGapLine: (dir, files) => `- \`${dir}\` — ${files} file(s) not cited by a finding`,

  surfaceTitle: "## Attack surface",
  questionTitle: "## Sub-questions",
  questionIntro:
    "What this deep run split the finding into, and how far it got with each. **\"Answered\" is a RESULT** — it is what turns \"not yet looked at\" into \"checked, it does not hold\", and that is what lets the run move on.",
  surfaceIntro:
    "What this run decided was worth looking at, and how far it got with each item. **\"Examined and guarded\" is a RESULT** — it is the only evidence that a part of the project was looked at and found sound.",
  rowSurfaceTotal: "**Items on the surface**",
  rowSurfaceExamined: "**Registered surface items examined**",
  rowSurfaceCleared: "Examined and guarded",
  rowSurfaceProductive: "Produced a finding",
  rowSurfaceDigging: "**Still mid-dig (unsettled)**",
  rowSurfaceAttempted: "**Examined but unsettled**",
  rowSurfaceAdopted: (n, stamp) =>
    `| **Enumerated by another run** (a map, not a conclusion; stamp \`${stamp}\`) | ${n} |`,
  rowSurfaceUnlocated: "**Unlocated (worked last, may never get a round)**",
  diggingTitle: "## Still mid-dig",
  diggingNote:
    "These were read, and more rounds were **deliberately asked for**, but no conclusion was reached. They are neither \"examined and guarded\" nor \"never looked at\" — they are an unfinished trace.",
  diggingLine: (id, title, used, budget) => `- **${id}** ${title} — ${used}/${budget} depth round(s) used, still unsettled`,
  rowSurfaceRounds: "**Rounds spent enumerating**",
  rowClasses: "**Classes with independent guards recorded**",
  rowClassesUnchecked: "**Classes without independent guard records**",
  classesByAssertion: (n) =>
    `_In ${n} of them, several classes share ONE reason — their guards were not recorded separately, so the untraced angles are not on this ledger._`,
  classesRemaining: (id, left) => `- **${id}** still owes: ${left}`,
  rowChains: "**Chains**",
  rowGated: (gated, total) => `**High findings blocked by a gate (near misses, pursued first)**`,
  chainTitle: "## Chains",
  chainNote:
    "These findings are **combinations of other findings** — no part of them reaches this on its own. They are usually the heaviest thing in the report: a write primitive alone is medium, and the same write into a file that gets executed is root code execution.",
  chainOfLabel: (ids) => `**Combines:** ${ids}`,
  chainLine: (id, sev, title, parts) => `- **${id}** [${sev}] ${title}
  - combines: ${parts}`,
  surfaceNone: "_This run never enumerated an attack surface._",
  surfaceAllExamined: "Every listed item has an item-level conclusion; guard coverage by class is shown above.",
  surfaceOpenTitle: "## No current checkable conclusion",
  surfaceTouchedTitle: "## Examined but unsettled",
  surfaceTouchedNote:
    "These items were handed rounds and reached **no conclusion** — neither a named guard nor a finding. They are not \"never looked at\"; they are looked at and unfinished. Do not read this section as the one above it.",
  surfaceOpenNote:
    "These items lack a current checkable conclusion. They may be unassigned or reopened after old evidence became invalid.",
  surfaceClearedTitle: "## Examined and found guarded",
  surfaceClearedNote:
    "These items were read and traced, and the conclusion was NOT exploitable, for the reason given. This section matters as much as the findings above — it is what makes this an analysis rather than a list of bugs.",
  surfaceClearedLine: (id, title, reason, guard) => `- **${id}** ${title}\n  - ${reason}\n  - guard at: ${guard}`,
  surfaceClearedClass: (category, reason, guard) => `  - **[class ${category}]** ${reason} · ${guard}`,
  surfaceOpenLine: (id, kind, title, where) => `- \`${id}\` [${kind}] ${title}${where ? ` — \`${where}\`` : ""}`,
  surfaceItemLabel: (id) => `**From surface item:** \`${id}\``,

  findingsTitle: (n) => `## Findings (${n})`,
  noneRecorded: "_None recorded._",

  notReadTitle: "## Directories not cited by findings",
  notReadNote: "These subtrees were not cited by findings. That does not show whether they were read or are safe.",

  authPre: "**reachable WITHOUT authentication**",
  authPost: "needs authentication",
  authUnassessed: "**NOT ASSESSED** (not the same as pre-auth)",
  authShort: "auth:",
  metaSeparator: " · ",
  roundShort: (n) => `round ${n}`,
  surfaceShort: (id) => `surface ${id}`,
  pocHeading: "**How to run it**",
  chainHeading: "**Call chain**",
  notesHeading: "**Chain analysis**",
  evidenceHeading: "**Evidence**",
  gateHeading: "**Gate (what must hold to use it)**",
  gateOpen: "_(no remaining precondition — the gate is open)_",
  pursuitOpen: (spent) => `PURSUED: ${spent} round(s) spent attacking this gate, not yet opened.`,
  depthLine: (reasons, spent, budget) => `**Why this was deepened:** ${reasons} (${spent}/${budget} rounds spent)`,
  depthReasonGate: "it is a near miss behind a precondition — opening the gate beats finding another path",
  depthReasonDeepen: "it was marked a breakthrough when recorded",
  depthReasonUnproven: "high-or-worse and never once run — a static claim nobody tried to falsify",
  pursuitClosed: (spent, reason) => `Pursuit ended (${spent} round(s)): ${reason}`,
  notVerifiedShort: "_No current effect witness; review the claimed path and severity against evidence._",
  notFalsifiedShort: "_A command verification is recorded; review its effect, refutation and path mechanism separately._",
  verifyCommand: "command",
  verifyExit: "exit",
  verifyExpect: "predicted before the run",
  verifyOutput: "output",
  verifyTimeout: "KILLED on timeout, did not finish",

  footer:
    "_Written by pi-audit-loopsec from `.pi-loopsec/`. Re-run `/goalsec report` to regenerate it from state._",
};

export const SEC_STRINGS: Record<ReportLanguage, SecStrings> = { zh: SEC_ZH, en: SEC_EN };

export function secStrings(lang: ReportLanguage): SecStrings {
  return SEC_STRINGS[lang];
}

/**
 * The coverage headline, in the reader's language.
 *
 * Lives here rather than in coverage.ts for the reason this file exists — and it has
 * to take PRIMITIVES rather than a `CoverageReport`, because coverage.ts imports this
 * module and the reverse would be a cycle.
 *
 * It is here at all because the line appears INSIDE the report: a Chinese report that
 * says `59 of 898 file(s) cited (7%)` has an English sentence in the middle of it,
 * which reads as a bug.
 */
export function coverageHeadlineText(
  lang: ReportLanguage,
  cited: number | null,
  total: number | null,
  untouched: number | null,
  truncated: boolean,
  reason: string,
): string {
  if (lang === "en") {
    if (total === null) return `not measured — ${reason}`;
    const pct = total === 0 ? 0 : Math.round((cited! / total) * 100);
    return (
      `${cited} of ${total} file(s) cited (${pct}%)` +
      ((untouched ?? 0) > 0 ? ` — ${untouched} in untouched subtrees` : "") +
      (truncated ? " — a lower bound, the walk hit its budget" : "")
    );
  }
  if (total === null) return `未测量 —— ${reason}`;
  const pct = total === 0 ? 0 : Math.round((cited! / total) * 100);
  return (
    `${cited} / ${total} 个文件被引用过（${pct}%）` +
    ((untouched ?? 0) > 0 ? ` —— 其中 ${untouched} 个位于完全未被触碰的子树中` : "") +
    (truncated ? " —— 这是下界，遍历碰到了预算上限" : "")
  );
}


