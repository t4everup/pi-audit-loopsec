# `/goalsec` 智能漏洞挖掘 Agent 整改 TODO

> 建立日期：2026-12-24。本文是后续整改的工作清单，不代表这些能力已经实现。
>
> 用户目标：在明确的审计目标和范围内，`/goalsec` 能识别源码与交付物、按需使用当前 pi 环境中的 skills 和安全工具、持续追踪候选漏洞与利用链，并以可核验的证据报告结果和盲区。需要工具时主动调用工具，不因固定轮次或工具白名单停留在纯文本推测。

## 0. 执行约定和当前基线

- 后续模型先读取本文件、`README.md`、相关源码和测试；每完成一项，更新复选框、实现位置与验证结果。不要把本文中的“建议新增”写成现有功能。
- `STABILITY.md` 是旧阶段的稳定性记录，其中“二进制/反编译审计明确不做”与本次用户的新目标冲突；**以本次目标为准**。该文档还有旧路径、旧测试数等历史信息，整改时应按当前源码重新核对，不能直接照搬。
- 初次检查时，当前工作目录与 pi 的 GitHub 包缓存均为提交 `aec3d5b`，而 pi 的 `packages` 指向 GitHub 包。A-001 已将配置切到本工作目录；下次启动 pi 或执行 `/reload` 后还须核对实际加载版本。不要把“本目录测试通过”当成“pi 已加载新版本”。
- 本机可参考 `/home/ubuntu/.pi/agent/skills/` 下约 25 个审计、逆向与利用链 skills；工具环境见 `/home/ubuntu/a_tools/README.md` 和 `/home/ubuntu/a_tools/env.sh`。已见 Java、JADX、radare2、Ghidra、IDA MCP、.NET、pycdc、gdb、pwntools 等。工具“已安装”不等于当前 pi 进程可调用，MCP 服务也须分别检查连接状态。
- 保留已有优点：目标声明与状态机（`index.ts`、`loop.ts`）、`sec_research` 跨轮记忆、候选链/证据记录、逐跳源码核验、目标匹配及未审范围检查（`sec.ts`）、追加式日志。改造应扩展这些机制。
- `goalToolPolicy.test.ts` 在当前环境单独运行通过。`goalToolHook.test.ts` 在已安装的包缓存中因缺少宿主 peer dependency `@earendil-works/pi-coding-agent` 未能运行；这不是该测试的通过结果。当前受限环境也未完成真实 pi 的端到端运行。

## P0：先解决工具调用和结果可信度

### [x] P0-1 修正“命令执行成功 = 漏洞已复现”的判定

**实施结果（2026-12-24）**：`verdictOf` 现在要求跑前声明的可检查 `expectOutput`；退出码 0 但无断言为 `inconclusive/assertion`，截断输出未命中断言为 `inconclusive/truncated`。新增 `commandSucceeded`、工作目录、目标文件指纹和 `proofVersion=2`；旧版仅凭退出码的记录在读取时降为无法判定。`sec_exec` 额外记录程序路径及其 SHA-256，可通过 E-id 关联验证。正反例、旧记录和报告测试通过。

**证据**：`extensions/loop-sec/types.ts` 的 `verdictOf()` 在 `expectOutput` 缺省时，只凭预期退出码匹配就返回 `reproduced`。对 `exitCode=0, output="", expectOutput=null` 的实际调用返回了 `{"verdict":"reproduced"}`。`sec_verify` 的 `expect` 虽要求先写，但它只是自然语言，不参与机器判定（`tools.ts`、`sec.ts`）。

**整改**：

1. 将 `commandSucceeded`（工具运行成功）与 `vulnerabilityReproduced`（目标效果被证实）分成不同状态。
2. 漏洞复现必须有事先声明且可检查的断言，例如精确输出、响应字段、状态变化、崩溃特征或受控文件内容；检查前提条件，不能仅用退出码 0。无法取得可信断言时保持 `inconclusive` 或 `static-supported`。
3. 保留原始命令、工具版本、工作目录、目标指纹、断言及其检查结果。报告中明确区分静态支持、局部实验复现、真实目标验证和未证实。
4. 若改变事件或报告字段，给旧日志添加兼容读取路径，不要静默把历史 `reproduced` 重新解释为新标准。

**验收**：空输出且退出码 0 不能宣称漏洞复现；正例须由预声明断言命中；前提不成立、超时或输出截断导致无法判断时为 `inconclusive`。覆盖 `types.ts` 判定、`sec_verify` 写入和报告显示。

### [x] P0-2 将固定工具名白名单改为有上下文的能力策略（原方案已由 A-001 废弃）

**决策更新**：以下是最初方案的历史记录，不要实施新的 Pi 工具调用围栏。执行本文件末尾的 A-001 用户要求。

**证据**：`extensions/loop-sec/goalToolPolicy.ts` 只放行 `read/grep/find/ls` 与固定 `sec_*`；`index.ts` 的 `tool_call` hook 在 `/goalsec` 轮次阻止其他工具。现有 `pi-mcp-adapter`、IDA、`context-mode`、`subagent` 等工具名因而无法按需使用。

**整改**：

1. 在运行开始时建立**实际可用工具清单**：工具名、来源、能力类别、参数风险、健康检查结果。候选能力至少包括源码读取、搜索、只读本地检查、构建/反编译、隔离实验、网络访问、写入、委派。不要仅按命令名猜测能力。
2. 工具调用策略按“本次目标/审计范围 + 工具实际操作 + 参数”判断；记录允许、拒绝及原因。模型能查询可用工具和拒绝原因，并在缺工具时转向可行路径或报告盲区。
3. MCP 代理可能只以 `mcp` 一个工具名暴露许多内层操作；**不可仅把 `mcp` 加进白名单**。须在代理/适配器层核对真实 server、tool、参数，或提供受控 `sec_mcp` 包装器。
4. 只读检查和受控本地分析可自动进行；写入实验、网络目标访问等根据明确范围与运行模式处理。策略应允许后续新增工具，而不必每次手改固定数组。

**验收**：测试 Pi 内置读工具、只读 MCP、IDA 查询、反编译、一般 shell、写入 MCP、未知工具的允许/拒绝矩阵；验证代理内层危险操作不能借 `mcp` 名称绕过策略；旧 `sec_*` 工具可继续使用。

### [ ] P0-3 增加审计全过程可用的受控执行工具

**状态更新**：`bash` 等 Pi 工具已由 A-001 放开；下段中的静态/local 工具限制是修改前的历史证据。新增 `sec_exec`，在尚无 finding 时以 argv 运行工具并记录 E-id、工作目录、输入哈希、程序哈希、输出和产物；`sec_verify` 可消费 E-id 而不重复执行，observation/finding 可引用 E-id。Pi 其它工具的结果会被动写入 `tool-events.jsonl`（截断、尽力脱敏，不拦截）。**剩余**：尚无 OS 级隔离；泛用 Pi 工具只保存摘要，网络目标范围和产物磁盘上限也未机械落实。此项不能标为完成，不能以新围栏替代隔离。

**证据**：`sec_verify` 仅能验证已有 finding，`goalVerificationMode` 默认 `static`，而 local 模式仍阻止一般 shell。`sec.ts` 当前以 `spawnSync(command, { shell: true, cwd: projectRoot })` 执行模型字符串；`looksDestructive()` 只是关键词过滤，不是隔离。研究简报 `renderResearchBrief()` 却写“读文件/搜索/跑命令永远可用”，与实际策略矛盾。

**整改**：

1. 设计记录型 `sec_exec`（名称可调整），支持 `inspect`、`build`、`decompile`、`test`、`verify` 等用途；**不要求先登记 finding**。执行结果给出 ID，之后可由 observation/finding/verification 引用。
2. 默认用参数数组执行程序，减少 shell 拼接；确有 shell 脚本需要时单独标记并校验。限制工作目录、环境变量、时间、输出、并发及产物路径。构建和反编译写入隔离工作目录，不把生成文件混入原始源码或当作原始证据。
3. 不把 `looksDestructive()` 当作安全边界。需要运行可能改变状态的 PoC 时，使用独立工作区/容器/虚拟机或等价隔离；无法隔离时只能做静态或确定的只读检查。远端目标访问须受用户给定范围约束。
4. `sec_verify` 消费已记录的执行结果或调用同一执行器。运行证据需关联目标版本/文件哈希，以便复核。
5. 修正所有简报中与工具策略不一致的描述，显示本轮实际模式和可用能力。

**验收**：模型可在尚无 finding 时自动执行本地 `file`、编译检查和反编译；所有调用均写入运行日志；越界路径、超时、失败命令、不可用程序和受限网络目标都有可解释结果；不会因工具不可用陷入重复轮次。

## P1：扩大审计对象和研究深度

### [ ] P1-1 建立项目/交付物识别与逆向工作流

**实施进展（2026-12-24）**：`/goalsec` 启动时生成目标 manifest，`sec_target` 可刷新；扫描包含 `build/target/dist/out/obj`，识别源码语言及 ELF/PE/.NET/JAR/WAR/APK/CLASS/PYC/IDA 数据库，给原文件哈希、建议工具及可用性。finding 新增经 manifest 哈希核对的 `artifactLocation={file,sha256,address,symbol?}`；未分析交付物保持范围缺口，编译产物独立逐跳核验仍列盲区。本地联测已让 `sec_exec` 成功运行 JADX（JAR）、ilspycmd（DLL）、pycdc（Python 3.10 PYC）和 rabin2（真实 ELF）；Python 3.11 PYC 的 pycdc 失败记录为工具兼容性缺口。**剩余**：尚未实现二进制/反编译代码路径的独立核验，也未在完整模型轮次中确认自动选用这些工具。

**证据**：`sourceInventory.ts` 主要扫描文本源码，未支持的二进制不一定进入 `unsupportedSourceFiles`；`settings.ts` 的 `PROBE_SKIP_DIRS` 跳过 `build/target/dist/out/obj` 等常见交付物目录。当前源码路径证据格式 `file:line` 也不适合原生二进制地址。

**整改**：

1. 在运行开始形成目标 manifest：源码语言、框架、构建文件、依赖、主要入口、交付物格式、文件哈希与版本。根据扩展名和文件头识别 JAR/WAR/CLASS、APK、DLL/托管 EXE、ELF/PE、PYC 等。
2. 将“源码扫描排除目录”与“交付物发现目录”分开。发现但未处理的交付物须显示为待处理或盲区，不得因被跳过而计入已审。
3. 对 JAR/APK 接 JADX；.NET 接 ilspycmd/de4dot；PYC 接 pycdc；原生二进制按需使用 Ghidra、IDA MCP、radare2、gdb 等。先健康检查，再执行；保留原文件与反编译产物的映射和工具版本。
4. 扩展证据定位类型：源码 `file:line`；反编译代码带产物位置及原包哈希；原生二进制带文件哈希、地址/函数、反汇编或伪代码片段。不能把反编译推测自动升格为可复现漏洞。

**验收**：仅给 JAR、DLL、ELF 和 PYC 的样例运行时，均可发现交付物并调用对应可用工具；不能解析时报告具体原因和未审范围；原始文件、产物和 finding 可双向追溯。

### [ ] P1-2 按问题路由本机 skills，而非一次性灌入所有内容

**实施进展（2026-12-24）**：`sec_skill` 根据目标语言/交付物与主题推荐本机已有 skill，按名称加载一份 `SKILL.md` 并记录文件与 SHA-256；`sec_target` 同时给相关路径和工具可用性。**剩余**：skill 内容中的每个工具依赖及证据格式尚未自动转成可机检的任务，不能把“加载过 skill”当成检查已完成。

**参考**：`/home/ubuntu/.pi/agent/skills/php-audit-pipeline/`、`java-audit-pipeline/`、各分类审计 skill、`jadx-re-skill/`、`net-re-skill/`、`pyc-re-skill/`、`binary-exploitation-methodology/`、`ida-agent-bridge/`。现有 `/goalsec` 源码没有根据项目/问题选择这些 skill 的逻辑。

**整改**：读取 skill 元数据，建立 `项目类型/问题/交付物 → 适用 skill → 所需工具 → 证据格式` 映射。开始时只加载总方法论；确定分类后加载相应细分 skill；需要组合链时加载利用链 skill；需要反编译时加载对应逆向 skill。skill 是研究指导，不能替代源码或运行证据。记录本轮用了哪个 skill 及其版本/路径。

**验收**：PHP、Java、JAR、.NET、ELF 各有正确路由；与目标无关的 skill 不占用大量上下文；缺少必要工具时不能把 skill 的步骤标记为完成。

### [ ] P1-3 扩展覆盖模型和候选生成，避免“命中一个目标就以为全面审计完成”

**实施进展（2026-12-24）**：目标完成判定已纳入交付物 manifest；未分析的交付物按数量和样例报告为 pending，缺工具及无独立二进制路径核验列为 blind spot。目录和原始交付物变化后清单失效，须重新调用 `sec_target`。新增 `sec_source_scan subPath=...`，按目录记录源码扫描分片与文件指纹；根扫描超预算时合并新鲜分片，只有所有可扫描源码都被覆盖才清除截断标志，源码改变会使旧分片失效。明确要求全面审计的目标还会通过 `sec_scope` 追踪 manifest 中的模块和漏洞类别，逐项要求 O/F/S/E 证据，单条 finding 不会关闭未查范围。`sec_target` 已列出常见依赖清单与 Semgrep/CodeQL 的当前可用性（这台机器均未发现）。**剩余**：补丁 diff、依赖漏洞关联与 SAST 候选导入尚未实现；单个超大文件及超过 200000 文件的项目仍列盲区。范围清单也不能证明未知漏洞不存在。

**证据**：`sourceInventory.ts` 的自动候选主要由有限正则生成；任意 `impact` slug 可以声明，但并非每类都有候选检测规则。`goalAuditReadiness()` 主要检查 entry/auth/flow/sink、已登记的 surface/thread 和候选点。默认 `maxFilesScanned=4000`、`maxLinesScanned=400000`。现有机制不能证明全项目、全类别都已覆盖。

**整改**：

1. 把“结果目标是否达成”和“约定审计范围是否完成”分别建模。广义目标（如“深入挖掘这个项目的漏洞”）要先形成模块、入口、信任边界、漏洞类别及交付物的审计计划；一个 finding 命中不代表范围完成。
2. 候选来源组合使用路由/权限图、source→sink、危险 API、版本/补丁差异、依赖、业务逻辑检查、人工线索和可选 SAST。外部 SAST 工具要先检查是否安装；本机 PATH 未确认 Semgrep/CodeQL 可用，不把它们列为必需前提。
3. 对扫描预算采用可恢复分片；达到 4000 文件或 400000 行上限时给出剩余范围并继续扫描，不能把截断扫描当作阴性证据。
4. 扩充框架包装器、动态分派、反射、跨文件数据流等适配器时，应为每种支持规则补正反例；无法独立证明的跳保持 `unknown`，由模型继续查证或报告。

**验收**：存在未扫分片、未处理交付物、未评估模块或未知关键跳时，报告不能写“全面完成”；已证实漏洞、可能漏洞、已排除线索和盲区分栏可追溯。

### [ ] P1-4 让轮次围绕证据缺口调度，并设置资源预算

**实施进展（2026-12-25）**：新增可选 `maxActiveMs`、`maxRoundMs`、`maxArtifactBytes`、`maxCostCents`（默认 0 均不限）。`maxRoundMs` 在单轮超过墙钟预算时调用 Pi 的 abort，暂停审计、保留已记录证据并清理 turn claim；不会恢复旧的工具白名单。Pi 回报的模型用量以消息 ID 去重写入 `usage.jsonl`，费用可能是供应商计费值或目录估算值。`sec_exec` 同一失败命令连续两次时，下一轮简报提示检查条件或换工具，不封锁调用。**剩余**：单轮工具调用量或 token 预算、外部工具失败类别的完整调度、供应商未报告费用时的精确成本控制尚未实现。`maxRoundMs` 有仓库内回归测试，尚未在新的完整模型试跑中验证。

**现状**：目标运行已有 `research`、`pursue`、`combine`、`sec_research` 交接与 plateau 暂停，这些应保留。固定轮次和较短空转阈值仍可能让模型在工具不可用、语义未知或大项目分片未完时反复停顿。

**整改**：每轮从未解决的关键跳、未核查范围和工具结果中选一个可验证任务；记录“为什么选它、用了什么工具、产生何种新证据、下一步缺什么”。区分研究无进展、工具失败、工具被策略拒绝、目标确实无路可走。加入时间/费用/磁盘预算和可恢复的暂停点；不要靠增加 `maxRounds` 掩盖低质量研究。

**验收**：同一工具连续失败时不会无限重试；候选链能跨轮继续；预算耗尽后可恢复，且报告包含最近证据和明确的下一步。

### [ ] P1-5 可选的子任务协作与结果合并

本机已装 `pi-subagents`，A-001 已取消 `/goalsec` 对其工具的围栏；本项是后续的任务与证据归属整合。适合并行的工作是不同模块、不同语言或独立假设的调查；子任务的发现先作为线索，须由主运行复核来源、目标版本与逐跳证据后再合并。避免多个执行者同时修改同一运行日志或对同一目标重复实验。

**验收**：两个独立子任务的记录不串号；取消、超时和部分失败可恢复；未复核的子任务结论不会直接达成 goal。

## P2：用端到端结果证明整改有效

### [ ] P2-1 扩展测试与基准

**实施进展（2026-12-25）**：新增目标清单、技能路由、执行证据、被动工具日志、二进制范围、源码分片、范围清单及预算的本地回归；最近一次 Node 测试文件检查为 22/22 通过，Pi 离线 RPC 扩展加载成功。`GOALSEC_BENCH_FULL_ENV=1` 可让基准加载 Pi 全部已配置包。两个排除旧答案的 `/tmp` 副本均完成了真实模型的有界试跑，详见 A-006；两次均因总超时停在未完成状态。**剩余**：尚无完整运行和人工真值复核，不能报告漏洞召回率。

**现状**：`benchmarks/README.md` 的八个外部项目主要测源码候选与有限路径规则；完整模型审计只有一个小正例和一个小反例。不能从这些结果推断真实项目漏洞召回率。

**整改与验收**：

1. 建立 PHP、Java、JAR、DLL、ELF 等目标的正例、阴性对照和“工具不可用/范围截断”用例；答案键放在审计目录外。
2. 统计入口/候选召回、真实漏洞发现、错误目标命中、关键路径误连、未证实却声称复现、工具调用成功率、盲区是否诚实报告、耗时/令牌/磁盘。
3. 对至少两个真实项目跑完整 `/goalsec`，复核报告中的每个高价值 finding；区分静态结论与实验复现。测试开始前验证 pi 加载的是当前源码版本。
4. 维护一次“模型因工具边界受阻”的回归用例：重构后应能选用合适工具完成调查，也不能通过 MCP 代理或 shell 包装绕过范围策略。

## 建议实施顺序

1. P0-1：先修复复现判定，避免后续工具能力越强，错误结论越多。
2. P0-2、P0-3：打通受控工具发现、调用和执行记录；随后修正简报文案。
3. P1-1、P1-2：接入本机交付物工具与 skills，建立产物证据链。
4. P1-3、P1-4：扩展审计范围、候选生成和轮次调度。
5. P1-5、P2-1：在可追溯状态基础上做协作和完整基准。

## 后续建议追加规则

后续对话中的新建议**继续追加到本文件**。在本节下新增 `YYYY-MM-DD / 编号 / 优先级` 条目，写明：问题证据、预期修改位置、实施动作、验收方式，以及与既有条目的依赖或冲突。已完成条目更新原复选框和验证结果；历史结论如被推翻，注明新证据和替代决定，不要悄悄删除。

### 追加记录

<!-- 后续建议从这里向下追加。 -->

#### 2026-12-24 / A-001 / P0：用户要求 `/goalsec` 不再拦截模型工具调用

**用户明确要求**：此前审计反复出现“`/goalsec` 轮次只允许读取工具和 `sec_*` 审计工具；`bash` 可能绕过命令探测与审计约束”，影响模型使用本机工具。`/goalsec` 应让模型调用 Pi 当前提供的全部工具，不增加插件专属工具白名单。

**对前文的覆盖**：P0-2 中“按能力类别限制 Pi 工具”的建议已被本条取代；不应以另一个名单重新封锁 `bash`、MCP、IDA 或其他扩展工具。P0-3 的“审计全过程记录执行结果”仍是后续增强建议，不是放开现有工具的前提。旧 `goalVerificationMode=static|local` 也不再作为 `/goalsec` 的工具限制。

**本次实施**：移除 `goalToolPolicy.ts` 的运行时围栏；`index.ts` 的 `tool_call` hook 只统计非 `sec_*` 工具活动，不返回 `block`。删除 `goalVerificationMode` 的执行门、调度门和配置入口；`sec_verify` 保留原有 `allowCommandProbes` 项目设置（默认开启），其余 Pi 工具不受该设置影响。更新 README、帮助、状态、基准工具清单和回归测试。pi 的 `packages` 已切到 `/home/ubuntu/ai/pi-audit-loopsec`；`pi list` 已确认该路径。全量 Node 测试文件检查结果：14/14 通过；Pi 离线 RPC 启动并加载扩展的 `get_state` 响应成功。尚未做真实模型轮次测试，已打开的 pi 进程仍需 `/reload`。

**后续验证**：在实际 pi 进程加载本地修改版后，启动 `/goalsec` 并让模型分别调用 `bash`、读工具和一个已连接的扩展工具；确认不再出现上述拒绝文案。检查仅调用外部工具的轮次不会被误判为静默。尚未连通的 MCP/IDA 服务不应被报告为已验证。

#### 2026-12-24 / A-002 / P2：真实项目评测目标已由用户提供

用户授权的本地样本：`/home/ubuntu/a_audit/JunipercRPD25.2R1-S1` 与 `/home/ubuntu/a_audit/afterlogic-mailsuite9.8.8`。前者主要目标材料在 `agentd_bundle_25.2R1-S1.4/rootfs/`（约 66 MB）；后者代码和部署材料在 `app/`、`app2/`、`exim/`（整个目录约 16 MB）。原目录还包含既有 `.pi-loopsec`、`recon`、报告、PoC、`findings` 和日志；**评测副本必须排除这些既有答案与审计状态**，只复制原始目标材料。模型运行、报告及打分均写入 `/tmp` 中的独立副本，不修改原目标。

验收仍以 P2-1 为准：完整运行与人工复核后才可报告真实项目召回或漏报；受轮数限制的试跑只算工具联通性试验。

#### 2026-12-24 / A-003 / P2：外部模型试跑被自动审批拒绝

对 Juniper 干净副本尝试启动 `GOALSEC_BENCH_FULL_ENV=1` 的模型驱动 4 轮试跑时，自动审批拒绝了该操作。给出的原因是：模型运行可能把本地 Juniper 源码、二进制或审计数据传给外部模型服务；用户授权了本地审计样本，但尚未明确批准向该服务发送这些内容。审批明确要求不要通过间接路径绕过，因此也未改用其他模型或对 Afterlogic 发起同类外部试跑。

在获得用户对**具体目标副本与外部模型传输**的明确批准之前，只做本地确定性检查。已完成的本地检查：Juniper 副本识别 100 个 ELF；Afterlogic 副本识别 417 个 PHP 源文件与 1 个 ELF；`file` 工具通过 `sec_exec` 在两个副本各留下 1 条 E-id 与匹配输入哈希；Afterlogic 源码候选扫描读取 397 文件、86054 行，得到 143 个**待人工核查的候选**，不是 143 个漏洞。

#### 2026-12-24 / A-004 / P1：本机反编译工具联测结果

在 `/tmp/goalsec-fixtures/` 中用无敏感内容的小样本离线验证：JADX 对 JAR、ilspycmd 对 .NET DLL、pycdc 对 Python 3.10 PYC 均通过 `sec_exec` 产生可读取结果；`rabin2` 对 Juniper 副本中的 ELF 留下了带输入哈希的本地 E-id。JADX 初次失败源于全局 XDG 配置目录在当前沙箱只读；`sec_exec` 已改为在每次产物工作区设置 XDG 配置、缓存和临时目录，复测成功。.NET 检测从仅看前 8 KB 改为对 PE 候选读取至多 2 MB，以识别较靠后的 `BSJB` 元数据。

Python 3.11 PYC 在当前 pycdc 版本上无法反编译，Python 3.10 PYC 可用；今后应把字节码版本兼容性写进目标工具健康检查，失败时可按 skill 使用 `pycdas` 等替代分析路径，不应把失败当作目标没有问题。

#### 2026-12-25 / A-005 / P2：已授权模型名称当前不可用

用户明确授权了两个干净目标副本向 `free01/gpt-6-sol` 发送审计内容。实际启动 Afterlogic PHP 副本的有界试跑时，Pi 在模型选择阶段返回 `Model "free01/gpt-6-sol" not found`；`accepted=false`、0 个 RPC 事件、没有建立运行，故目标内容**未发送**。本机离线模型目录显示 `gpt-free/gpt-6.1-sol` 与 `openai-codex/gpt-6-sol` 等候选，但它们属于不同的模型/服务目标，不能把原授权自动转给它们。已向用户请求选择并明确授权新的模型；在答复前只做本地、不向模型传目标的工作。

**后续授权**：用户在 2026-12-25 明确选择并授权 `gpt-free/gpt-6.1-sol`，因此 A-006 的两个试跑使用该模型；没有使用其它未授权模型。

#### 2026-12-25 / A-006 / P2：两个真实目标的有界模型试跑

使用用户授权的 `gpt-free/gpt-6.1-sol` 与完整 Pi 环境，在排除历史 `.pi-loopsec`、`recon`、报告、PoC、findings 和日志的 `/tmp/goalsec-model/` 副本上运行；原始项目未改动。评估文件保存在 `/tmp/goalsec-evaluations/`，不放进项目源码树。

- **Afterlogic PHP 子集**（`app/`、`app2/`）：20 分钟总超时，运行推进到第 6 轮但未结案；目标 `0/1`，审计范围 pending 7、blind spot 0，研究轮交接 `2/4`，日志损坏行 0。模型调用了 `read`、`bash`、`sec_target`、`sec_skill`、`sec_research`、`sec_scope` 等工具；记录 1 条命令注入候选，仍有 3 个阻断条件且已关闭追索，**不是认证前 RCE 结论**。本试跑未调用 `sec_exec`，因此没有 E-id 执行证明。
- **Juniper rootfs**（100 个 ELF）：10 分钟总超时，运行推进到第 3 轮但未结案；目标 `0/1`，审计范围 pending 6、blind spot 2，研究轮交接 `0/2`，日志损坏行 0。模型调用了 `sec_exec`、`sec_source_scan`、`bash/read`、`sec_target` 和逆向工具；留下 17 条 E-id，其中 16 条退出码 0、15 条带原文件输入哈希，9 条观察，**没有漏洞 finding**。二进制地址到攻击终点缺乏独立逐跳规则，盲区如实保留。

两次试跑都不能计算完整项目漏报率。Afterlogic 第 2 轮调用百余次工具、累计 token 极高才交接，显示 `maxRounds` 无法约束单轮成本。评测脚本初版在超时后仅发 SIGTERM，Afterlogic 子进程仍运行；已人工仅终止本次试跑的进程并确认原有 Pi 会话未受影响。`benchmarks/runGoalAudit.ts` 已加 5 秒后的 SIGKILL 兜底，Juniper 超时试跑验证了子进程退出。两份试跑状态已在 Pi 子进程退出后手动置为 `paused`、清掉悬空 turn claim 并重写报告。脚本还需自动在超时清理后执行这一步（本轮已实现，待下次有界试跑验证）。

#### 2026-12-25 / A-007 / P0-P2：试跑后的优先整改清单

本条只依据 A-006 的两个**未完成**试跑提出，不把候选当漏洞。保持 A-001 的用户要求：不得恢复对 `bash`、MCP、IDA 或其它 Pi 工具的插件白名单；以下预算均为可选的运行控制，证据记录应是被动或自愿调用的能力。

1. **P0：验证单轮预算与超时恢复的端到端行为**（`index.ts`、`benchmarks/runGoalAudit.ts`、`loop.ts`）。Afterlogic 在 20 分钟内累计约 **538 万** Pi 记账 token，Juniper 在 10 分钟内约 **102 万**；模型费用字段均为 0，`maxCostCents` 在此提供者上无法起限额作用。`maxRoundMs` 与评测脚本自动暂停是试跑后补的，尚无真实模型验证。增加可选的单轮 token/工具调用预算，并在真实有界试跑中核实：超额时调用 Pi abort、状态为 `paused`、`awaitingRound=null`、turn claim 释放、报告更新、没有遗留 Pi 子进程。预算为 0 时保留无限制行为。
2. **P0：让二进制 E-id 成为可核验的交接证据，同时不降低终点证明标准**（`sec.ts` 的 `checkedCoverage`、`recordResearch`、目标路径核验，及 `types.ts`）。Juniper 有 17 条 `sec_exec` 记录，15 条带原文件输入哈希；`sec_research` 多次拒绝 E-id 或二进制观察作为源码型 coverage/handoff，最终研究交接 `0/2`、目标 `0/1`。新增带原始文件 SHA-256、地址/符号、工具输出和版本的二进制证据引用；部署/入口事实仍可引用脚本或配置的 file:line。地址到地址的跳必须有独立核验器，无法证明时保留 `unknown` 和 blind spot。用正反二进制链样本证明不会因“有 E-id”就自动达成目标。
3. **P0：为自由使用的 Pi `bash` 结果提供可引用的执行 ID**（`index.ts` 的 `tool_result`、`toolTrace.ts`、`execution.ts`）。Afterlogic 调用了 `bash` 57 次却无 `sec_exec`/E-id；当前 `tool-events.jsonl` 只有截断摘要，无法直接作为 finding 的可重放命令证据。被动地把已执行的 `bash` 命令、退出状态、受控输出、工作目录与目标文件哈希写为可引用记录，保留脱敏和截断说明；模型仍可直接调用 `bash`。验收：仅用 Pi `bash` 的轮次也能把一条真实命令结果关联到 O/F 记录，截断或缺目标指纹时不提升为“已复现”。
4. **P1：按目标缩小编译产物范围，不把依赖库与服务入口等权**（`targetManifest.ts`、`goalAuditReadiness`、`sec_scope`）。Juniper 100 个 ELF 中仍有 97 个逐件 pending，示例包含动态加载器及通用库；针对 `agentd`/监听服务的认证前 RCE 目标，这会让审核长期无法结案。把一方服务可执行文件、插件、协议解析库和系统依赖分层；按入口、加载关系与目标优先级生成工作队列，允许带哈希/版本/依据的成组 `excluded` 或 `deferred`，但报告必须保留未审计数量及原因。验收：只研究目标服务时不会把全部系统库当作同级必查项，也不会静默省略它们。
5. **P1：降低覆盖与 handoff 工具的格式性拒绝**（`sec_research`、`sec_observe`、`sec_update` 的校验反馈）。Afterlogic 198 次工具结果中有 13 次拒绝/错误，研究交接仅 `2/4`；Juniper 71 次中有 6 次，交接 `0/2`。常见原因是候选字段组合错误、handoff 的 `nextTask` 与 `research.next` 不一致、引用的证据缺少本轮来源或可定位指纹。拒绝时返回当前可用的证据 ID、字段修正示例和受影响范围；允许模型在同轮修正。验收：同类错误可在一次反馈后修复，已有 O/F/S/E 证据不会因格式问题丢掉，证据不足仍不得自动标为 assessed。
6. **P1：处理大输出与路径猜测的无效工具循环**（`execution.ts`、轮次简报）。Juniper `E-0014` 的 radare2 调用因 `ENOBUFS` 无退出码；Afterlogic 有 3 次、Juniper 有 1 次 `read ENOENT`。将大输出流式写入按运行隔离的产物文件，并返回头尾摘要、字节数和截断位置；给出更窄的逆向查询建议。读路径失败时用目标清单或文件索引给出存在的近似路径，避免同一猜测重试。验收：超过原 `maxBuffer` 的输出不被误标为目标工具失败，错误路径不会造成反复无效读取。
7. **P2：在固定代码版本上完成两个真实项目的可复核评测**。当前两份运行都已 `paused`：Afterlogic 目标 `0/1`、pending 7（entry/auth/flow/sink 未评估、3 个攻击面、1 条候选链、9 个源码候选点）；Juniper 目标 `0/1`、pending 6、blind spot 2，无 finding。先对本清单 P0 和关键 P1 项做回归并固定扩展源码摘要/提交，再用干净副本运行到完整结案或明确不可核验，并由人工独立标注真值。超时/暂停的运行只能评估工具使用和证据纪律，不能计算完整项目漏洞召回率。

#### 2026-12-25 / A-008 / P0-P2：A-007 顺序实施状态

1. **单轮预算与超时恢复**：新增可选 `maxRoundTokens`、`maxRoundToolCalls`，默认 0 不限；连同 `maxRoundMs` 在超额时通过 Pi abort 暂停，不恢复工具白名单。三类预算均有单测。用户授权的 Afterlogic 小副本在 `maxRoundMs=3000` 的真实模型试跑中约 6 秒暂停，报告存在、`awaitingRound=null`、claim 清空、无新增后台 Pi；60 秒总超时试跑也自动暂停并完成同样清理。token/工具次数预算尚待真实模型试跑核实。
2. **二进制 E-id 交接**：`sec_research` 现在可接受成功、未截断、带程序指纹和当前原始交付物哈希的 E-id，保存 `evidenceArtifacts` 并在下一轮检查是否过期；相关 coverage 可引用它。虚构 E-id、缺输入哈希、文件变化会被拒绝。正反测试确认 E-id 和带地址 finding 仍不能单独满足 RCE 目标；独立二进制路径核验器仍未实现，盲区继续保留。
3. **自由 `bash` 结果取证**：Pi `tool_result` 被动写入 E-id，并将 ID 附在原工具结果之后；可识别的本地文件附 SHA-256，缺指纹或截断结果在 `sec_verify` 中保持 inconclusive。单测和 hook 集成测试通过；真实模型对这个新版本的 `bash` E-id 使用尚待 P2 复测。
4. **编译产物范围分层**：manifest 按目标名称和路径区分服务、应用、插件、库及运行时。Juniper 旧副本的本地分类是 5 个服务程序、94 个库、1 个运行时；针对 `agentd` 的目标优先服务，95 个依赖/运行时显式列为 deferred，不当作已审。`sec_artifact_scope` 支持带当前哈希和依据的成组 deferred/excluded；被目标点名的依赖不能成组排除。正反测试通过。
5. **格式拒绝反馈**：`sec_research` 拒绝时返回本轮可用证据 ID 与修正方向；`handoff.nextTask` 与 `research.next` 冲突时保留一个下一步并警告。`sec_observe` 候选字段与 `sec_update` 攻击面链接的错误提示已具体化。单测通过；降低真实模型拒绝率仍待 P2 测量。
6. **大输出与错误路径**：`sec_exec` 改为异步流式收集，完整的尽力脱敏输出写入每次运行隔离的 `tool-output.txt`，模型只看有限头尾摘要；可选 `maxExecutionOutputBytes` 限制保留文件。Juniper 旧副本上重跑原先 `ENOBUFS` 的 radare2 命令，退出码 0、约 269 KB 输出完整落盘。Pi `read ENOENT` 结果现在会附存在的近似项目路径；相应测试通过。
7. **固定版本真实评测**：尚未开始；需先将这批代码与本清单固定为提交，使用新干净副本、独立真值和可选单轮预算复测。未完成或不可核验的运行不得算漏洞召回率。

#### 2026-12-25 / A-009 / P0-P2：A-007 前六项代码检查点

A-007 的 1–6 项已经按顺序落地：可选单轮时间/token/工具调用预算；二进制 E-id 的带哈希交接和过期检查（仍不能单独证明目标链）；自由 `bash` 结果被动生成 E-id、缺指纹或截断时不算复现；ELF 服务/应用/库/运行时分层与可核对的成组处置；研究拒绝反馈给本轮可用证据并统一下一步；`sec_exec` 流式落盘及 `read ENOENT` 项目内近似路径提示。旧 radare2 大输出命令本地复测退出码为 0、完整保留约 269 KB 输出。默认预算均为 0，Pi 工具白名单未恢复。

仓库内 25 个测试文件全部通过；用 TypeScript 5.9.3 对整个 `tsconfig.json` 执行 `tsc --noEmit` 通过；Pi 离线 RPC 扩展加载通过。A-007 第 7 项仍需在固定源码版本和干净副本上复测：单轮 token/工具次数预算的真实模型效果、自由 `bash` E-id 的真实宿主结果、二进制 handoff 的实际采纳、范围排序与报告，以及最终完整结案或明确不可核验。由于仍缺独立二进制逐跳核验器，Juniper 的目标不能仅靠工具运行记录判定达成。

#### 2026-12-25 / A-010 / P2：固定版本 `6727610` 的真实模型回归

`6727610` 已通过 SSH 推送到 GitHub main；本轮从原始材料重新制作不含旧答案的 `/tmp/goalsec-eval-6727610/afterlogic-php`（`app/`、`app2/`）和 `/tmp/goalsec-eval-6727610/juniper`（`rootfs/`）副本，使用用户授权的 `gpt-free/gpt-6.1-sol`，扩展源码摘要 `1cbfb947daee70bf`。离线评估结果位于 `/tmp/goalsec-eval-6727610/*-evaluation.json`，原始审计目录未修改。

- **Afterlogic PHP 子集**：`maxRoundMs=180000`，单轮 token 上限 400000、工具结果上限 40，总超时 10 分钟。模型在第 1 轮时间预算处暂停；只执行一次 `sec_constraint`，尚未声明 goal、没有 E-id/finding。状态 `paused`、范围 pending 4（entry/auth/flow/sink）、日志损坏行 0。这次只能证明慢声明轮可被预算安全收束，**不能**验证自由 `bash` E-id 或漏洞覆盖。
- **Juniper rootfs**：`maxRoundMs=360000`，单轮 token 上限 800000、工具结果上限 60，总超时 15 分钟。模型声明 1 个 RCE 目标后在第 2 轮时间预算处暂停；调用 `sec_target`、`sec_skill`，尚无 E-id/finding。状态 `paused`、目标 0/1、pending 5、blind spot 2、日志损坏行 0。新的范围分层实际生效：100 个 ELF 中 5 个服务程序仍待处理，95 个库/运行时明确列为 deferred、未计入已审计。二进制逐跳核验仍为盲区；这次没有验证模型对 E-id handoff 的实际采纳。

两次都没有结案，不能用于漏洞召回率或漏报率。下一次模型复测应先确认提供者的声明轮能在合理时间内完成；保留上面预算与原始哈希，以便区分模型响应迟缓、工具链问题和目标本身的证据缺口。P0/P1 代码回归仍由正反单测及本地原 radare2 失败命令的流式重跑支撑。

#### 2026-12-25 / A-011 / P1：目标声明轮的延迟成为评测瓶颈

固定版本试跑新增现象：Afterlogic 的第 1 轮持续 180 秒仍未调用 `sec_goal`；Juniper 在第 1 轮完成声明，但第 2 轮在调用逆向工具前触及 360 秒预算。这是当前所选模型与简报组合的实际表现，不能据此判定代码目标无漏洞。可考虑对**明确且机器可解析**的单一目标（例如已指明 impact、认证条件的 RCE）由插件预填待模型核对的 goal，再从研究轮启动；复杂目标和限制条件仍由模型声明。也应压缩首轮简报并测量声明耗时、首次工具调用耗时和交接完整率。验收：正反目标解析测试保证不凭空增加用户未要求的目标；用同一模型和干净副本比较首轮延迟，不能以更快的声明换取错误目标或较弱证据门槛。

#### 2026-12-25 / A-012 / P1：独立二进制逐跳核验已接入；继续扩展可证明范围

**问题证据**：A-007、A-009、A-010 中的 E-id 只证明工具查看过某个哈希的二进制，不能证明地址 A 的参数确实经过各调用点到达地址 B。Juniper `agentd` 是 stripped x86-64 PIE ELF；原有报告只能把其路径列为盲区。本条取代此前“完全没有二进制逐跳核验器”的现状描述，不把旧试跑改写成已发现漏洞。

**本次修改位置与动作**：新增 `extensions/loop-sec/binaryPathVerifier.ts`，由 `sec_binary_verify` 根据当前 `sec_target` 清单和原文件 SHA-256，使用 radare2 独立重读 x86-64 ELF。输入参数入口或本地 `argv[1]` 绑定、1–8 个直接调用地址/目标、最终导入函数或内部函数地址；逐跳核对函数归属、真实直接调用目标及直线 `rdi` 传递。控制流变化、间接调用、改写 `rdi`、工具分析缺口返回 `unknown`，真实目标不符返回 `refuted`。结果写入当前运行的 `binary-verifications.jsonl`，保留 B-id、每跳判定、后端路径/哈希。`sec_finding`/`sec_update` 仅能把 B-id 关联到同一原文件、同一 SHA-256 且出现在核验路径中的地址；`sec_show`、检索和报告显示该 ID。目标结案仍要求外部输入、认证边界和效果分别成立；B-id 不单独满足 RCE 目标。更新 `/goalsec` 简报、工具清单、README、稳定性说明。

**已完成的本地验收**：编译无敏感内容的普通及 stripped PIE ELF fixture，正例核验 `handler → sink → system@plt`、内部函数终点及本地 `argv[1]` 路径；反例覆盖错误直接目标、常量覆盖参数、`xchg` 改写寄存器、二进制哈希变化、把 B-id 绑到无关地址。`refuted` B-id 可用于排除研究分支，但不能标记 flow 为已证实；B-id 不能单独标记 entry/auth/deployment。集成测试确认 supported B-id 进入 finding/报告后，认证前 RCE 目标仍为未达成。仓库内 26 个测试文件、TypeScript 检查和 Pi 离线 RPC 扩展加载通过。此处只验证本地 fixture，没有宣称已核验 Juniper 真正的漏洞链或完成真实模型轮次。

**剩余整改，按顺序实施**：

1. **P1 / 扩展数据流与控制流**（`binaryPathVerifier.ts`）：支持有证明依据的寄存器复制、栈传递、条件分支和有限间接调用；每种新增规则配同一机器码的正反样本，遇到别名、不可解析目标或路径条件冲突仍返回 `unknown`。验收重点是不能把无关参数、死分支或被覆盖值判为 supported。
2. **P1 / 外部入口与效果证据**（`sec.ts`、`execution.ts`、报告）：为二进制路径补独立的请求入口、认证状态、实际执行效果证据模型，并把证据逐项连到 B-id。只有三类证据和内部路径均匹配同一目标版本时，才考虑允许二进制 finding 满足对应目标；不可用本地 `argv` 或一次反编译输出替代远程入口证明。验收用认证前/认证后、可达/不可达、有效/无效效果成对样本。
3. **P2 / 扩展架构与格式**：在实际目标需求驱动下加入 AArch64、PE/.NET/JAR 等后端；后端必须留下工具身份、原文件哈希和逐跳机器可复核结果。当前不支持时显示具体 `unknown`/blind spot，不把工具运行成功当作路径证明。
4. **P2 / 真实目标复测**：在用户授权的干净 Juniper 副本上以受控预算运行 `sec_binary_verify` 并观察模型是否会调用、正确关联 B-id；确认复杂或 stripped 路径如何失败，再扩展规则。完整漏洞召回评估仍需独立真值和完整轮次。

#### 2026-12-25 / A-013 / P1：接入 pi-subagents 的运行级共享黑板与按需委派（分析结论，待实施）

**依据与当前状态**：设计文档位于 `/home/ubuntu/ai/pi-ext/pi-subagents-config/LOOPSEC-SUBAGENTS-RETROFIT.md`；本机 `pi-subagents` 为 0.91.0，五角色已安装，`agentOverrides` 均选 `gpt-free/gpt-6.1-sol`，`modelScope` 已开启 `enforce+strict`。仓库当前为干净的 `5a4cd4e`，文档中 `76909b8` 和“未提交二进制核验改动”已过时。当前 `/goalsec` 可直接调用 Pi 的原生子 agent 工具，但没有 `sec_delegate`、运行级共享黑板、任务/提议状态与结果采纳。现有 `sec_research` 是主运行研究记忆，不能让并发子会话直接写；`secStateDir()` 依赖可变的 `active.json` turn/current 指针。A-012 已加入 B-id，黑板证据索引应包含 B-id。

**必须先固定的设计边界**：主会话仍亲自审计并唯一负责正式 `sec_*` 记录。`sec_delegate` 只是有审计归属的委派入口，不封锁 Pi 原生 `subagent`、`bash` 或其它工具。任务/提议绑定显式 `runDir + taskId + ownerSessionId + 目标指纹`；子会话只使用 child-only `sec_board_read/post` 读短快照、追加本任务提议，不能调用完整 `index.ts` 的轮次驱动。提议中的 O/F/S/E/B 引用是线索；主会话核对原件后用现有工具生成正式记录，再把提议标为采纳并关联正式 ID。E-id 只能来自真实执行记录，不能由“采纳”凭空生成。模型文字、任务完成和目标达成是三个不同状态。

**按依赖顺序整改**：

1. **类型与存储**（`types.ts`、`store.ts`、新增 `board.ts`）：加入版本化任务、提议、采纳/驳回事件，显式 runDir 写入与旧日志折叠兼容；任务状态覆盖 queued、launch_unknown、running、completed、failed、blocked、stale、stopped。每任务独立 append-only outbox，限制记录长度/数量、忽略破损尾行，按 ID 增量读取。校验目标相对路径及真实路径、文件/源码指纹、B/E/O/F/S ID、任务角色和去重；`targetRef` 应允许多文件指纹，单个 `originalFile` 不足以描述源码跨文件问题。
2. **RPC 桥与任务创建**（新增 `subagentBridge.ts`、`tools.ts`）：先用公开的 `subagents:rpc:v1` 做 `ping`，订阅 reply 再发异步 `spawn`，不传 `model`，保留现有严格 `modelScope`；把 requestId 在发起前持久化。丢回复用 `status(id="rpc-spawn-<requestId>")` 对账，找不到时保持 `launch_unknown`，绝不盲目重发。核对 status 的实际模型、子运行 ID、完成状态和 child-only 扩展加载诊断。仅在活动 `/goalsec` 研究轮次、有效 goal/thread、具体问题及范围下允许 `sec_delegate`；角色按证据缺口选择，默认并发 3 可配置，不做五角色固定流水线。
3. **轮次等待与唤醒**（`loop.ts`、`index.ts`）：委派轮的“等待任务”要单独记录，计入 maxRounds，但不当成证据进展、不增加或清零 plateau；正常清除 `awaitingRound`/turn claim 并释放项目锁，使另一运行可继续。`pickNextRun` 跳过仍有待完成任务的运行。先订阅 pi-subagents 事件，再查 status；事件只是提示，终态和重启恢复以 status/持久产物为准。完成通知会触发父会话新 turn，必须先按 taskId 找回原 runDir；在该 turn 尚未取得原运行的 turn claim 时，不能让无 runDir 的正式 `sec_*` 写入误落到用户当前选中的另一运行。可采用显式审阅轮或所有采纳操作显式 runDir，并用双运行测试固定行为。
4. **子端、采纳与安装**（新增 `board-child.ts`、五角色定义、`install.sh`）：通过原生 `extensionBindings` 传小型 JSON；角色保留 `extensions: []`，在 `subagentOnlyExtensions` 加 child-only 路径，并在 tools 列表加 `sec_board_read/post`。子端不得信任模型自填 taskId/runDir；启动时核对 binding 和任务。`sec_tasks list/show/accept/reject/reopen` 的 accept 要求主会话明确关联同运行、同目标版本的正式证据；`refuted` 提议和 PoC 失败不自动否定源码漏洞。现有安装脚本对内容不同的已安装 agent 会直接拒绝覆盖，需加入只升级“与旧模板完全一致”的安全迁移或提供可审阅的逐文件升级步骤，保留用户模型设置。
5. **展示、配置、回归**（`settings.ts`、简报/状态/报告、README）：提供子任务开关、并发/累计/超时预算和明确 RPC 不可用诊断；开关只控制 `sec_delegate`，不恢复 Pi 工具白名单。报告分列任务完成数、提议采纳数、正式发现/目标达成和子模型成本；现有 `maxCostCents` 只计主会话时须明确标注，不能冒称总成本。先做纯状态机与 mock RPC 测试，再测双运行锁释放、丢回复/重复完成/重启、A 发提议 B 读取、错 run/假 ID/哈希变化、pause/resume/stop，最后做真实 Pi 端到端试跑。

**实现时特别核对**：`pi-subagents` 的 `asyncComplete` 事件仅在当前进程可见，完成通知可能自发唤醒父模型；父会话关闭后不能假设事件重放或管理权自动转移。`extensionBindings` 的命名空间可用 `pi-audit-loopsec/1`，但 `subagent:acknowledge-extension` 的 ID 规则**不允许斜杠**，应另用如 `pi-audit-loopsec-1`。`runtimeAcknowledgedExtensions` 只证明子端注册过扩展，不证明工具可用或结论有效。`reverse`/`exp-builder` 有 `bash`/写工具，当前同一 OS 用户下“只由主会话写正式日志”是协议与复核边界，不能当成文件系统强隔离；若要硬隔离，需要只读目标副本/独立权限及受控 outbox。

**验收底线**：未启用新委派时 `/loopsec` 与 `/goalsec` 旧运行照常读写；两个子任务与两个 goalsec 运行不串号；等待期间不占项目轮次锁、不制造伪 finding、不消耗 plateau；模型错配、启动状态不明或提议未复核时均不能使 goal 达成。当前仅完成现状与接口分析，尚未实施上述代码或真实子 agent 试跑。

**后续实施进展（2026-12-25，覆盖上段“尚未实施”的历史状态）**：已在 `types.ts`/`store.ts` 加入版本化 D-id 任务、P-id 提议审阅事件及旧日志兼容；新增 `board.ts`、`board-child.ts`、`subagentBridge.ts`，以每任务独立 JSONL outbox、显式 runDir 和 pi-subagents 公开 RPC 建立共享黑板。`sec_delegate` 持久化 requestId 后异步 spawn，丢回复按 `rpc-spawn-<requestId>` 对账；`sec_tasks` 可 list/show/reconcile/accept/reject/reopen/repair。子端仅有 `sec_board_read/post`；主会话需先写真实 O/F/S/E/B，再关联采纳；B-id 保留并可被任务引用。委派轮释放锁、等待不花 plateau，末轮等待完成后才执行 maxRounds 暂停。默认 `subagentMode=off` 仅控制新委派入口，Pi 其它工具未被封锁。五角色源定义和当前已安装定义均已增加 child-only 扩展，原有严格 `gpt-free/gpt-6.1-sol` 模型约束未改；安装脚本只自动升级与旧模板哈希完全一致的文件。

**实测与剩余核验**：mock RPC 测试已覆盖目标/角色绑定、两运行锁释放、丢 spawn 回复不重复启动、A 提议供 B 读取但仍未采纳、主会话关联证据后采纳、模型错配、目标哈希变化、破损尾行、stop 请求与终态分离、末轮预算和新会话只读终态恢复。Pi 离线 RPC `ping` 返回成功。无敏感 `/tmp` C fixture 的真实 `gpt-free/gpt-6.1-sol` 子任务已通过顶层 `extensionBindings` 调用 `sec_board_read`/`sec_board_post`，pi-subagents 终态 `complete`、黑板任务 `completed`、1 条 `unresolved` 提议仍未采纳，实际模型和 token 已记录。首次试跑错误地把 RPC binding 放进普通工具的 `options`，导致子端无工具；已修复并用真实运行复测。真实运行的 `runtimeAcknowledgedExtensions` 字段未出现，即使黑板工具实际可用；已把确认事件延至子会话 `session_start`，尚未为这一观测字段单独再跑模型。真实 Pi 的 pause/resume/stop 与父会话重开、多任务并发和各角色组合仍需分批端到端复测；同一 OS 用户的子进程写权限仍不是硬隔离。

多运行调度又补一项：子任务终态到达后，原运行优先取得一次审阅轮；`sec_tasks subagentRunId=<id>` 可根据 Pi 完成通知中的子运行 ID 找回正确的 goalsec 运行，避免按当前选中的另一运行读错板。相应双运行回归已通过。

本次代码通过仓库内 27 个 Node 测试文件、TypeScript `tsc --noEmit`、Pi 离线 RPC 扩展加载；`bun` 未安装，因此 `package.json` 的 `npm test` 脚本（内部调用 bun）未运行。以上真实模型测试只覆盖 `source-flow` 的一条简单任务，不将其外推为五角色的完整审计效果或漏洞发现率。

#### 2026-12-25 / A-014 / P1：按用户当前 settings.json 实测子 agent 启动

**当前配置与测试范围**：五角色的 `agentOverrides` 现均为 `tg-newapi/qax-deepseek-v4.1-flash`，`modelScope.enforce=true`、`strict=true`；Pi 模型目录能列出该模型。没有更改或绕过模型映射。测试目标是新建无敏感 `/tmp/goalsec-current-model-tuiz8zei/service.c`，通过真实 Pi RPC 环境调用插件注册的 `sec_delegate`，只派发一项 `source-flow` 问题。

**观察结果**：`sec_delegate` 成功建立 `D-0001` 并由 pi-subagents 启动子运行 `65fb38f8-4484-4721-aac7-2bd226195b5d`；子端 `board-child` 的运行时确认 ID 为 `pi-audit-loopsec-1`，实际模型与配置一致，故委派/RPC/子端加载已连通。子模型服务随后返回 HTTP 503 `model_not_found`（当前 `vip` 组没有此模型的可用 channel），pi-subagents 终态 `failed`，黑板任务同步为 `failed`，提议数 0。因模型服务未完成推理，这次**不能**验证当前模型下 `sec_board_post` 的结果质量，也不代表五角色全部成功。上一轮用户授权的 `gpt-free/gpt-6.1-sol` 无敏感 fixture 曾完整跑通 `source-flow` 的读板/发布/终态，但本次严格 modelScope 不允许擅自替换当前配置。

**本次小修与验收**：`subagentBridge.ts` 现在把经脱敏、限长的提供商错误写入任务 note，`/goalsec status` 展示该原因；模拟 503 回归确认失败不自动重启子任务。待当前 provider/channel 恢复，或用户自行确认并调整角色允许的模型后，重跑同一最小任务，再依次测其它四角色与 pause/resume/stop。不要因 Pi 模型目录列出模型，就把外部服务的真实可用性判为通过。

#### 2026-12-25 / A-015 / P1：改用当前 gpt-free/gpt-6.2-sol 后，真实子任务闭环通过

**与 A-014 的关系**：用户已把五角色的 `agentOverrides` 与严格 `modelScope` 改为 `gpt-free/gpt-6.2-sol`；本条是新配置下的独立重测，不抹去 A-014 对旧 `tg-newapi` 通道 503 的历史观察。未向子任务传 `model` 覆盖参数，也未更改用户 settings.json。

**测试及结果**：在新建无敏感 `/tmp/goalsec-current-model-85kijn_p/service.c` 上，通过真实 Pi RPC 调用插件注册的 `sec_delegate` 派发 `source-flow`。它建立 `D-0001`、启动 pi-subagents 运行 `9a724eb2-3b1a-4cd9-8407-052b01481017`，实际模型为 `gpt-free/gpt-6.2-sol`，子端扩展确认 ID `pi-audit-loopsec-1`。子会话实际调用 `sec_board_read`、读取目标文件、调用 `sec_board_post`；pi-subagents 终态 `complete`，进程终止证明为 `observed`，goalsec 任务同步 `completed`。outbox 有 1 条绑定 `D-0001`、定位到 `service.c` 的 `unresolved` 提议；正式采纳记录仍为 0，目标未因子任务完成而自动达成。测试脚本只读取状态元数据，结束后无测试进程遗留。

**当前结论与后续**：当前配置已证明可以实际启动子 agent 并完成一条黑板读/发布闭环。测试命令直接调用 `sec_delegate` 的真实工具实现，不证明主模型在一般 `/goalsec` 轮次中一定会自主选择委派。下一步按需验证 `reverse`、`chain`、`skeptic`、`exp-builder` 各自的工具/产物/PoC 边界，以及真实多任务并发、pause/resume/stop、父会话重开；这些不能从单个 `source-flow` 正例外推。

#### 2026-12-25 / A-016 / P0-P2：五角色与子任务生命周期实测后的整改清单

**测试条件**：用户当前五角色均映射 `gpt-free/gpt-6.2-sol`，严格 `modelScope` 保持开启；每次通过真实 Pi RPC 调用插件注册的 `sec_delegate`，未覆盖子任务模型。测试目标均为新建 `/tmp` 无敏感 C 源码与小 ELF；没有修改用户原始审计目录。测试命令直接调用真实工具实现，不能代替“主模型在普通 `/goalsec` 轮次会自主选用委派”的评测。下面的 `supported/refuted/reproduced` 均是**未采纳提议的字段**，不代表正式漏洞或目标达成。

**五角色结果**：

| 角色 | 实测结果 | 证据边界 |
|---|---|---|
| `source-flow` | A-015 已完成，读板、读原件、发布 1 条 `unresolved` 提议，任务 `completed` | 提议未自动采纳，目标未达成 |
| `reverse` | 深度 ELF 任务第一次调用 `sec_board_post` 两次，但项目内绝对文件路径被拒、120 秒超时；相对路径重测在时限内未发布、仍超时；缩成一次 ELF 格式检查后 `completed` 并发布 1 条 `unresolved` | 角色/逆向工具/黑板能工作，复杂逆向任务交接尚未通过；见 `/tmp/goalsec-reverse-v14belrc`、`/tmp/goalsec-reverse-connectivity-3olbo49n` |
| `chain` | `completed`，读板并发布 1 条 `supported`，正文只支持内部 handler→sink，明确外部入口缺失 | 它仍填入 `experimentOutcome=reproduced`，此字段不应由非 PoC 角色声明；见 `/tmp/goalsec-chain-nwdxjtif` |
| `skeptic` | `completed`，读板并发布 1 条 `refuted`，指出只有本地 argv→puts，不能成立远程 RCE | 它仍填入 `experimentOutcome=untested`，同属角色字段越界；见 `/tmp/goalsec-skeptic-rs8pf1jv` |
| `exp-builder` | 第一次本地 PoC 脚本/日志已生成，但绝对路径及派生产物混进 `locations` 后发布被拒、120 秒超时；相对原件坐标重测成功发布 1 条 `unresolved`、`experimentOutcome=reproduced` 与两件本地产物，之后仍超时，任务记 `failed` | 可复现的是本地 argv 输出，不是 RCE；有效 P-id 因任务最终 failed 暂不能走现有 accept 门；见 `/tmp/goalsec-exp-builder-retry-fhn244l_` |

**生命周期结果**：两个独立任务 `chain`/`skeptic` 并发完成，各自 outbox 中的 P-id 均匹配原 D-id；真实 pause→resume 成功，父轮次锁释放，原件哈希不变（`/tmp/goalsec-lifecycle-concurrency-pause-p0ns6udj`）。父 Pi 会话退出后，`source-flow` 子任务继续完成并写提议；新 Pi 会话只读持久 status 恢复同一任务为 `completed`，没有重复启动（`/tmp/goalsec-lifecycle-restart-r81qu_ar`）。主会话另在已完成样本上写 O-id，再通过真实 `sec_tasks accept` 关联 P-id；报告写出、goal 仍未达成。相反，对 `exp-builder` 的 failed 任务，即使已有完整 P-id 和新 O-id，真实 `sec_tasks accept` 仍返回“需要 completed task”，没有建立审阅记录。stop 测试则发现正式桥接器传 `stop({ids:[runId]})`，实际公开 RPC 需要单个 `id`/`runId`：无论紧接 spawn 或等到 running，均返回找不到异步运行，子任务继续运行。测试专用 `stop({id:runId})` 返回 `stopping` 并使任务/子状态变 `stopped`；在父 Pi 继续保持 15 秒后，`processTerminal` 仍为 `unknown`（`/tmp/goalsec-stop-proof-i5np4h1l`），不能把 stop 回执或 stopped 字样当成独立进程终止证明。

**按优先级整改（先修证据和生命周期正确性，再优化效率）**：

1. **P0 / 修正 stop RPC 参数及终止判定**（`subagentBridge.ts`、`index.ts`）：改为公开 RPC 的单个 `id`，只停止当前 goalsec 运行登记且由本父会话拥有的任务；`stopping` 只算请求回执。状态 `stopped` 但 `processTerminal` 未 `observed` 时在任务/报告显式标注“终止未独立证明”，后续 status/进程终止事件对账。用 queued、running、已完成、丢回复、未知证明成对测试，并做一次真实 stop 复测。
2. **P0 / 修正黑板坐标与派生产物模型**（`board.ts`、`board-child.ts`、任务卡）：允许项目根内的绝对路径经 `realpath` 安全归一化为相对路径，继续拒绝路径逃逸、符号链接逃逸和哈希变化。`locations` 表示原件源码/二进制证据；PoC 脚本、日志只放受控 `artifactPaths`（或单独的派生位置字段），不得混作原件坐标。错误返回应指出第几个 `locations.file` 与具体原因，避免模型对同一无效参数重复尝试。用 reverse/exp-builder 的真实失败参数做回归。
3. **P1 / 允许审阅失败任务留下的有效提议**（`board.ts`、`sec_tasks`、报告）：`exp-builder` 已发出有效 P-id 却在结束前超时；任务失败与提议是否可被主会话独立复核是两回事。允许对 failed/blocked/stopped 任务的完整、当前哈希匹配提议进行显式审阅，但必须记录“子任务未完成”、主会话新增的正式 O/F/S/E/B、PoC 原始输出和复核理由；不得因部分提议自动标记 reproduced 或达成 goal。
4. **P1 / 按角色约束提议字段与结论作用域**（`board-child.ts`、`types.ts`、报告）：只有 `exp-builder` 能填写 `experimentOutcome`；`source-flow/reverse/chain/skeptic` 提交此字段应给明确错误或不向其暴露。给提议增加被核验的具体命题/范围，避免把 `chain` 的“内部调用 supported”读作“外部 RCE supported”。本地 argv/puts 的 `reproduced` 只描述本地观察，不升级为目标效果。
5. **P1 / 改善长逆向与 PoC 任务的交接**（任务卡、子端工具、预算）：深度 reverse 两次到 120 秒仍未完成，exp-builder 发布 P-id 后继续耗时至超时。把大逆向拆成一个可答问题，支持先发布阶段性 `unresolved`/地址线索，再继续；成功发布后的工具反馈明确提示收束并返回，不封锁子 agent 原有工具。测“首次黑板提议耗时、失败工具重复率、完成率、子模型 token/费用”，再决定默认超时和预算。
6. **P2 / 普通 `/goalsec` 自主委派评测**：以上通过测试探针直接调用真实 `sec_delegate`，尚未证明主模型能从 `sec_research` 缺口自行挑角色、组织任务、审阅提议和转入下一轮。用排除旧答案的干净目标和受控预算测这个闭环，分别统计任务完成、提议采纳、正式发现与 goal 达成，不用小 C fixture 推断漏洞召回率。

#### 2026-12-25 / A-017 / P0-P2：A-016 按序整改与真实模型回归

**代码状态**：A-016 第 1–5 项已按顺序落地，第 6 项完成有界真实模型评测并保留未达成的边界。保持 A-001 的工具自由：没有恢复 Pi 工具白名单，也没有覆盖用户当前五角色严格 `gpt-free/gpt-6.2-sol` 模型映射。`pi-subagents-config` 的五角色源定义、已安装定义和主会话指令已同步补充 `claim/claimScope`、实验结果作用域与 `checkpoint/final` 用法；当前 Pi 会话需 `/reload` 才会重新读取这些文件。

1. **stop 与进程证明**：`subagentBridge.ts` 改为公开 RPC `stop({id:runId})`，先持久化 stop 意图；运行目录暂未就绪时，在原请求身份完成对账并进入 running 后有界重试。`stopping` 只记为回执，任务另存 `terminalProof`。真实 `/tmp/goalsec-stop-fixed-ntihp0dz` 上，spawn 后立即 stop 成功、子任务进入 `stopped`，进程证明仍为 `unknown`，任务/状态明确标注“未独立证明”；不再把回执当终止证明。queued、running、已完成、证明由 unknown 变 observed 的回归通过。
2. **黑板原件坐标与派生产物**：`board.ts` 对项目内绝对/相对原件路径做 `realpath` 归一化并保留当前 SHA-256；穿越、外部符号链接、审计状态、哈希变化被拒。PoC 生成脚本/日志仅能进入受控 `artifactPaths`，发布时另存哈希，采纳时复核；错误定位到 `locations[i]` 或 `artifactPaths[i]`。相应正反回归通过。新定义的真实 `reverse`/`exp-builder` 有界任务均把原件坐标和产物分开，原件哈希保持不变。
3. **超时任务的有效提议**：主会话可显式审阅 failed/blocked/stopped 任务留下的完整、未过期 P-id，记录 `partialTask` 和审阅时任务状态。部分 `exp-builder` 提议还需主会话记录带当前原件哈希、完整输出与程序指纹的 E-id；子模型 `reproduced` 不自动升级为正式复现。旧 `/tmp/goalsec-exp-builder-retry-fhn244l_` 的 failed 任务 P-id 经新 O-id + 完整 E-id 已被真实 `sec_tasks accept` 采纳，报告写出，goal 仍未达成；改动后的生成文件会使后续审阅失效。
4. **按命题和角色约束**：新 P-id 必填 `claim`、`claimScope`；verdict 只评价该命题。`experimentOutcome`/`experimentClaim` 只在 `exp-builder` 的工具 schema 中出现，服务端也拒绝非 PoC 角色提交；旧 outbox 仍可读，显示 `legacy-unspecified`。报告把子实验与主会话复现判定分开。真实 `/tmp/goalsec-reverse-fixed-77fdisdv` 得到 `internal-flow` 的 `unresolved`，`/tmp/goalsec-exp-builder-fixed-2hnww4uo` 得到 `local-effect` 的 `unresolved` 加“本地 argv 输出 reproduced”，均未变成远程 RCE 结论。
5. **长任务交接与度量**：任务卡建议先用 `phase=checkpoint` 保存 unresolved 进展，答完再用 `phase=final`；`sec_board_post` 成功后提示尽快收束，不封锁逆向或 PoC 工具。报告显示首次提议耗时、子任务 turn/tool/token 与费用；完全相同的 P-id 内容复用首次记录，避免重复 final 膨胀。两份新的有界真实任务自然 `complete`：reverse 首 P 约 94 秒、10 次工具/约 2.1 万 token；exp-builder 首 P 约 49 秒、6 次工具/约 3.8 万 token，生成产物已指纹化。复杂真实逆向任务的完成率仍需后续测量，不能从这两个小任务外推。
6. **普通 `/goalsec` 自主委派实测**：无敏感多文件 C/ELF、当前模型、受控单轮预算下，主模型曾自主调用 `subagent_agents` 和 `sec_delegate`；首批请求因虚构 T-id、无目标指纹的被动 bash E-id 被正确拒绝。改进字段级反馈并新增只读 `sec_delegate_suggest` 后，在 `/tmp/goalsec-autonomous-current-sti544kf` 的真实研究轮，主模型调用 suggest，自选 `source-flow` 与 `auth.c/entry.c/adapter.c`，成功建立 D-id，并两次查看 `sec_tasks`。子任务超时但留下 3 条可定位 P-id；主轮因 50 万 token 测试预算暂停，未采纳。后续追索 F-id 的真实轮次里，模型想委派 reverse，被旧“research-only”规则拒绝；按用户“工具按需可用”的目标，现改为任何活动 `/goalsec` 工作轮均可委派，goal 声明轮仍不可委派，正反测试通过。再续跑的正常追索轮用 `sec_tasks action=show` 阅读两条待审 P-id，但在 30 万 token 预算处暂停，未形成正式采纳或 goal 达成。简报现直接列出待审 P-id/命题并给出精确 show 入口；`sec_tasks show proposalId=...` 也缩为单条提议/所属任务，避免重复发送整块黑板，此项经确定性回归，尚未再用模型量化 token 收益。模型是否在更大或真实目标中及时完成主审阅，仍是**未通过的端到端效率项**，不能宣称自动漏洞发现闭环已完成。

**验证与剩余风险**：仓库内 27 个 Node 测试文件、TypeScript `tsc --noEmit`、Pi 离线 RPC 扩展加载通过；真实模型只在用户授权的 `/tmp` 无敏感 CTF fixture 上运行，原始 Juniper/Afterlogic 目录未修改。`bun` 未安装，故 `package.json` 的 `npm test`（bun）入口未运行。下一步应在固定提交和干净目标副本上做完整轮次、人工作为真值的评测；重点统计自主委派到首次 P-id、主审阅/采纳、预算耗尽原因、模型 token/费用与目标达成率。当前子端和主轮仍可能耗尽可选 token 预算，这属于已观测的性能/调度限制，不应靠把提议自动采纳来掩盖。

#### 2026-12-25 / A-018 / P1：Pi package 来源由本地开发目录切为 GitHub URL

**原因**：此前为让 Pi 实时加载未提交的 goalsec 代码，把全局 `packages` 指向 `/home/ubuntu/ai/pi-audit-loopsec`。用户现要求正式加载 `https://github.com/t4everup/pi-audit-loopsec`。Pi 当前文档确认 HTTPS GitHub URL 是 Git package 源；本机原有该包的 Git 缓存仅在旧提交 `aec3d5b`，缺 `board-child.ts`，不能只替换 settings 字符串。

**实施**：先备份原 settings 到权限 600 的 `/tmp/pi-settings-before-loopsec-git.json`，核对 HTTPS 远端 HEAD 为 `991b761`；执行 `pi install https://github.com/t4everup/pi-audit-loopsec` 更新缓存与运行依赖，再执行 `pi remove /home/ubuntu/ai/pi-audit-loopsec`。全局 packages 现在只含一个 goalsec 项，即用户指定 URL；Git 缓存位于 `/home/ubuntu/.pi/agent/git/github.com/t4everup/pi-audit-loopsec`。五个子 agent 的 `subagentOnlyExtensions` 已从本地开发目录同步改指此缓存内 `extensions/loop-sec/board-child.ts`，源定义与安装定义逐一核对一致；严格 `gpt-free/gpt-6.2-sol` 模型映射未动。更新配置目录 README 与 retrofit 文档，仓库 README 改为 URL 安装和 `pi update` 操作。

**验收**：`pi list` 只列出 GitHub URL 一项 goalsec；Pi 全局离线 RPC 注册 `/goalsec` 和 `/loopsec` 各一份。无敏感 `/tmp/goalsec-remote-package-upiivqad` 实测从 Git 缓存导入主工具并用同一缓存的 child-only 扩展启动 `source-flow`：实际模型 `gpt-free/gpt-6.2-sol`、子端确认成功、任务自然 `complete`、1 条 `external-entry` 提议回传。当前打开的 Pi 交互会话仍需 `/reload`；以后 GitHub 新提交发布后先 `pi update https://github.com/t4everup/pi-audit-loopsec` 再 `/reload`，否则 Pi 继续运行旧缓存。

#### 2026-12-25 / A-019 / P1：子 agent 运行文件归到 Pi 启动目录，主会话保持全局默认

**用户范围修正**：用户希望从 `/home/ubuntu/abc` 启动 Pi 时，挖掘产生的子 agent 文件写在该目录下；随后明确 Pi **主会话**继续使用默认 `~/.pi/agent/sessions` 没问题，重点是子 agent 不要在 `/tmp` 四散落盘。本条覆盖最初考虑把主会话 sessionDir 也重定向的方案；不得设置全局 `sessionDir` 或 `PI_CODING_AGENT_SESSION_DIR`。

**实施**：新增 `scripts/pi-cwd-output.sh` 供本机 `/home/ubuntu/a_tools/bin/pi` 启动器使用。它在 Pi 的 Node 进程加载 pi-subagents 前，根据启动目录设定 `PI_SUBAGENTS_TEMP_ROOT=<cwd>/.pi-loopsec/runtime/subagents`、`TMPDIR=<cwd>/.pi-loopsec/runtime/tmp`、`PI_SUBAGENTS_WORKTREE_DIR=<cwd>/.pi-loopsec/runtime/worktrees`，并让子进程沿用同一启动根目录；包管理命令维持原本行为。主 Pi 会话设置不改。goalsec 的 `subagentBridge.spawn` 另给每个 D-id 显式传 `<cwd>/.pi-loopsec/runs/<run>/blackboard/sessions/<D-id>`，使子会话和默认子产物跟审计运行同目录。`exp-builder` 不传 `outputDir` 时默认运行内 `blackboard/artifacts/<D-id>`；显式目录须在 Pi 启动目录内，符号链接逃逸被拒。重启对账既支持旧 `/tmp` 状态路径，也支持新的项目内 async 状态路径。已安装及源 `reverse` 定义的 `/tmp` 后备说明改为 `$TMPDIR`。

**验证结果**：从全新 `/tmp/goalsec-runtime-paths-xaup0uwr` 经新启动器进入真实 Pi RPC，探针确认主会话仍落在 `~/.pi/agent/sessions`，而子任务 async 根和 `TMPDIR` 均在启动目录；子运行会话路径、默认产物、外部目录/符号链接拒绝和项目内状态恢复的回归通过。提交 `b6b739e` 推送并更新 GitHub 包、安装本机启动器后，又在无敏感 `/tmp/goalsec-cwd-child-k0y9ir07` 发起真实 `source-flow`：`asyncDir` 位于 `<cwd>/.pi-loopsec/runtime/subagents/async-subagent-runs/<id>`，`sessionFile` 位于 `<cwd>/.pi-loopsec/blackboard/sessions/D-0001/<id>/run-0/session.jsonl`，child-only 扩展确认成功。该模型本次首轮推理在 120 秒超时、没有 P-id，**路径归属验证通过，但子任务成果未完成**。状态对账若 RPC 的空模型字段覆盖持久 status，现已回退读取项目内 status 的实际模型与错误，针对性回归通过。

**边界**：这控制 goalsec/正常 pi-subagents 的默认运行文件，不是 OS 沙箱。Pi 的 `bash`、`write/edit` 或第三方工具若被明确要求写 `/tmp`、用户家目录或别的绝对路径，插件在保持工具自由的前提下不能强制改写；外部工具凭据、Pi 包缓存和主 Pi 会话继续使用各自的全局路径。报告和任务卡应引导新生成产物使用当前运行的 `artifacts/`，不能把“默认归档”宣传成任意命令的硬隔离。

#### 2026-12-25 / A-020 / P1：Juniper 真实运行未委派子 agent 的诊断与整改

**样本**：只读核对用户给出的 Pi 会话、`JunipercRPD25.2R1-S1_test` 工作目录及当前 Git 包代码。该次 `/goalsec` 在第 2 轮调用 `sec_delegate_suggest` 一次，工具明确回复需要 `subagentMode=on`；全程 `sec_delegate=0`、`subagent_agents=0`、D-id 任务数为 0。用户的 Pi `settings.json` 已配置 pi-subagents 角色和模型，但 goalsec 原先另有独立默认值 `subagentMode=off`；用户级、项目级和该运行级的 goalsec settings 文件均不存在。因此这是插件开关阻断，不能解释为该项目没有可拆分任务。此运行已记录 3 条 finding、24 条 observation，当前第 13 轮因连续 3 轮无工具调用而暂停；这些记录不等于认证前 RCE 已证实。

**已整改**：`subagentMode` 默认改为 `on`，`off` 仍可显式关闭 `sec_delegate`，不改变 Pi 原生工具可用性。修正 goalsec/loopsec 共用 `kind=sec` 时的提示命令选择：有 `goals` 字段的运行提示 `/goalsec resume`，静默暂停只描述最近几轮无工具调用，不抹掉前 10 轮的已记录工作。扩充被动工具日志的脱敏规则，覆盖 `SSHPASS=...`，避免此类命令参数和回显继续以明文写进插件 `tool-events.jsonl`。README 同步说明默认值及 Pi 原生会话日志的边界。新增默认开关/显式关闭、委派、两类暂停提示和 `SSHPASS` 回归；仓库 27 个 Node 测试文件全通过。此环境未找到本地 `tsc`，`npx tsc` 因 npm 网络被沙箱拒绝，类型检查未完成。

**此样本仍暴露的待整改项**：

1. **P1 / 子任务卡目标源码识别**：修正后的只读 `sec_delegate_suggest` 已返回针对原始 `agentd` ELF 的 `reverse` 卡，同时把 `evidence_9500/analysis/*.py` 辅助探针/验证脚本推荐给 `source-flow`。当前 `goalSourceInventory.fileFingerprints` 只给“扫描到的源码”，没有“目标原始服务源码/审计辅助脚本”的来源标记。应给 target manifest 或源码清单增加可核验的来源/角色字段，让任务卡优先原始服务入口与认证实现；来源不明时标注待确认，不把辅助分析脚本直接写成服务入口任务。需要覆盖“仅二进制+分析脚本”和“真实源码也在 analysis 目录”两类测试，避免靠目录名一刀切。
2. **P1 / 旧日志含未脱敏凭据**：现有 Pi 原生 session JSONL 和修复前的插件被动日志里有含 `SSHPASS` 的命令文本。代码整改只影响新写入的插件记录，不能宣称旧日志已清理或 Pi 原生 session 已脱敏。后续如处理历史日志，应先决定保全/脱敏流程并验证 JSONL 可恢复性；有效凭据需要由持有者轮换。不要把原始值复制进报告、提交或测试。
3. **P2 / 真实目标自主委派复测**：更新 Git 包并在新 Pi 进程 `/reload` 后，于此运行使用 `/goalsec resume` 或开启干净运行，确认模型确实从 ELF 缺口自行选 `reverse`、产生 D-id、子端 P-id、主会话复核。默认开关可用和只读任务卡出现只证明“具备委派入口”，不能保证模型每个项目都一定委派，更不能把子提议直接当 RCE 证明。

#### 2026-12-27 / A-021 / P0-P2：证据、追索调度和全面范围整改

**证据可信度**：`sec_update` 改变路径时重建完整源码指纹，旧观察指纹失效时逐跳结论重新核验；旧版被动 Pi Bash E-id 的命令词不再推断原件输入，跨运行同号 E-id 按运行身份读取。编译产物的“已分析”仅接受外部识别到的分析工具以原件为直接参数执行；`echo` 或项目内伪装成 `file` 的程序不能据此消除待办。PHP 新增有界的字面 `require_once` 跨文件调用和同 session key 写读识别，条件加载/无花括号守卫保持 unknown；单凭 session 写读仍不能证明第二次 HTTP 请求、认证绕过或 RCE。

**调度与反馈**：目标运行的自动 `pursue` 只优先目标终点、已锚定目标链的中间能力或模型明确要求深挖的发现；目标追索轮改为一个证据问题，通用 `/loopsec` 保留旧 MOVE 模板。每个更新的 F-id 返回自身缺口，结案状态列出待追索与待组合 ID。模型文字自述和 E-id 输出标记仍不自动成为完整目标链。

**范围与验证**：Kotlin/Rust 全面审计生成漏洞类别清单；类别结案要求相应结构化能力证据，不接受任意定位观察。开发 SDK 对齐 Pi 1.12，`npm test` 改用 Node，修复 macOS 路径别名与工具可用性测试预期。八个固定版本真实项目的规则基准通过，Kotlin http4k 有界模型试跑在 10 分钟上限暂停且未达成目标；该试跑暴露的请求字段入口识别缺口随后由真实源码检查和正反测试修复，尚未重新跑出完整模型审计耗时。

**剩余**：Osclass 式 SQLi→凭据/Cookie→后续请求→执行仍需要框架专项的会话连续性、触发与最终效果证据；不能把新增的 PHP session 能力边当作完整漏洞链。真实项目全模型正反样本及长期审计耗时仍需同一修订版复测。

#### 2026-12-28 / A-022 / P0-P2：两次 Juniper 会话未证实 RCE 的原因与整改

**样本与结论**：只读核对 Pi 会话 `01a2ba6a-eb0a-7368-adbf-67b37367d3e7`（`JunipercRPD25.2R1-S1_test2`，2026-12-28）和 `01a2a613-a955-717f-9082-eed6d4044391`（`JunipercRPD25.2R1-S1`，2026-12-24），以及各自 `.pi-loopsec/runs` 的状态。两次项目目录不同，不能把一个目录的发现直接当另一个目录的当前证据。

**新会话**：主模型 `openai-codex/gpt-6-sol` 直接调用了 `bash` 43 次、`sec_exec` 78 次、IDA 和 `sec_delegate`；没有看到旧版“只允许读取工具和 sec_*”的拒绝。14 轮中记录 F-0001 堆越界、F-0002 地址泄露线索、F-0003 服务重启线索，但没有 `impact=rce-arbitrary` 的 F-id，goal 仍 0/1；堆越界被标为 reproduced 也不自动证明任意代码执行。`sec_binary_verify` 未调用，报告仍列 1 个目标 ELF 缺少当前哈希的独立地址逐跳核验，13 个攻击面及 3 条候选链未结案。最后 4 条 assistant 消息都以 provider 错误结束：连接的服务器无法确认 `gpt-6-sol` 的 Daybreak 支持，均无工具调用；插件因此按 3 轮静默规则暂停在第 14 轮。这一暂停的直接原因是提供方功能兼容错误，不是 goalsec 工具白名单或“目标已查完”。

**子 agent 误判（P0）**：新会话在第 2 轮确实创建 reverse 任务 D-0001；子端真实运行 21 turn、34 次工具，使用配置的 `tg-newapi/deepseek-v4.1-flash`，发布 1 条 P-id。pi-subagents 的项目内 `status.json` 记录 `steps[0].model` 为该模型，`toolCallId` 匹配 `rpc-spawn-<requestId>`，`runId` 也匹配；但 `status.sessionId` 是父 Pi 的 session JSONL **路径**，而 `subagentBridge.statusArtifact()` 要求它与父会话 UUID 字符串完全相等，因而丢弃这份有效状态。RPC 完成快照没有可用的实际模型字段时，桥把任务误记为 `blocked: model mismatch ... actual unknown`。这错误屏蔽了子任务完成状态；主会话另外也因 P-id 只覆盖局部认证边界且未逐跳复核而拒绝整条提议，即使修复模型归属，提议也不能自动变成 RCE 证明。

**旧会话**：当时版本的 goalsec 在活动轮确实拒绝了 `bash` 6 次、`ctx_execute` 2 次、IDA 1 次，并有静态验证模式拒绝；模型随后将 G-0001 标为 blocked，理由指向“缺源码/反汇编工具被禁”，第 9 轮由用户暂停。该白名单与旧 `goalVerificationMode` 已从当前版本移除，不能拿它解释新会话。暂停之后模型仍在同一树追加到 F-0009（标签为 `rce-arbitrary`、路径 7 步），但当前核验仍指出外部攻击者输入、认证边界和多处逐跳来源缺证，目标 0/1。`SEC-REPORT.md` 写于暂停时，只有 2 条 finding；`tree.jsonl` 在其后继续更新到 9 条，所以旧报告是过期快照，不应当作最新审计结果。

**按优先级整改**：

1. **P0 / 修复 pi-subagents 完成状态归属**：`subagentBridge.statusArtifact()` 接受当前 pi-subagents 的 `status.sessionId` 路径语义；用项目内 async 目录边界、精确 `runId`、`toolCallId=rpc-spawn-<requestId>` 及原父会话身份进行交叉核验，再从 `steps[0].model` 读取实际模型。不能仅以 requestedModel 冒充实际模型。增加“RPC 模型为空但 status 正确”“路径格式 sessionId”“错误 runId/请求别名/越界路径”正反回归，并对 D-0001 做只读状态重放，确认可由 blocked 对账为 completed 而不会自动采纳 P-id。
2. **P1 / 暂停原因暴露真实 provider 错误**：若 Pi 生命周期事件可提供最后一次 `stopReason=error` 和非敏感错误摘要，静默暂停应显示 Daybreak 兼容错误，而不是只给“额度/网络/退化”泛因；若接口不可见，至少明确提示去 session 的 assistant error 记录核对。用四次 provider error、三轮无工具调用的记录形态做回归。环境侧应关闭该模型/服务器组合的 Daybreak，或改用确认兼容的组合后再恢复运行。
3. **P1 / 暂停后报告新鲜度**：`sec_*` 在暂停后追加 F/O/S 时，`SEC-REPORT.md` 可以比 `tree.jsonl` 旧数小时。为报告记录源日志版本或 mtime，`status/report` 提示或自动重建过期报告；不要把暂停时的 2 条 finding 当成当前 9 条。回归覆盖“暂停→追加 finding→读取报告”。
4. **P2 / RCE 证据闭环复测**：新会话的 heap-overflow reproduced 与旧会话的 F-0009 名称均未达到 RCE 目标。修复上述环境和桥接问题后，在固定原件哈希的独立运行中分别核对外部入口、认证状态、可控输入、每跳数据/调用和最终任意执行效果；无法证明的跳保留 unknown。记录 B-id、E-id、P-id 的作用范围，比较修复前后的 goal 0/1、子任务完成率和静默原因，不以 finding 标题或子提议代替目标达成。

#### 2026-12-28 / A-023 / 插件通用整改口径：A-022 的目标无关验收标准

**范围澄清**：A-022 的两次 Juniper 会话是暴露问题的回归样本，不是要求插件专门挖该设备或固定寻找 RCE。本节为后续实施的验收口径，覆盖 A-022 中容易被理解成目标专项的建议。实现不得硬编码项目名、端口、文件名、漏洞类别、模型名、Daybreak、特定子 agent 角色或体系结构；应从当前 `goal`、target manifest、证据状态和 Pi 运行时能力推导下一步。保持 Pi 原生 bash、MCP、IDE/逆向等工具可用，不恢复 `/goalsec` 工具白名单。证据核验规则只决定结论能否升级为已证实，不决定模型能否调用工具。

1. **P0 / 通用子 agent 状态适配**（`subagentBridge.ts`）：解析 pi-subagents 返回的会话 UUID、session JSONL 路径及缺字段等合法形态；用受控 async 目录、精确 `runId`、持久 `requestId`/`rpc-spawn-<requestId>` 和父会话归属交叉核验。实际执行模型从可信的运行/步骤状态读取；仅有 requestedModel 或模型字段缺失时保留 `unknown` 并报告归属未证实，不能把合法完成误判成“模型不匹配”，也不能把未知偷换成正确。支持任意已配置角色与模型，不覆盖用户模型选择。验收：合成状态及真实状态分别覆盖正确完成、RPC 模型空而本地状态完整、确实换模型、错误 runId/请求别名、目录逃逸、父会话不匹配、丢回复后重启对账；子任务完成仍不自动采纳 P-id 或达成 goal。
2. **P0 / 通用模型调用故障归因**（`index.ts`、轮次状态/报告）：对任何 provider/model 的 `stopReason=error`、超时或取消，尽可能记录非敏感错误类别与时间，并在连续无工具调用暂停时区分“明确的调用错误”与“原因未知”。若 Pi API 不暴露原始错误，报告应直说不可见，并给出可查的 session 位置，不猜测额度、网络或模型退化。Daybreak 仅作故障夹具之一；验收还包括认证失败、上下文超限、断网/超时、模型空响应和正常无工具文本轮。此项不修改用户 provider 设置，也不阻断模型工具。
3. **P1 / 任意运行的报告新鲜度**（`store.ts`、`index.ts`、报告）：任何运行在 report 生成后继续追加 F/O/S/E/B、goal、研究状态或子任务审阅，都能被检测为过期；`/goalsec status` 清楚标注，`/goalsec report` 以当前事件日志重建。不要根据某个目标的 finding 数量判断新鲜度，也不要静默把旧报告称为最终结果。验收：运行中、暂停后、恢复后、子任务完成后、多个并行 run、日志尾部损坏与报告写入失败；沿用项目已有的 append-only/exFAT 约束。
4. **P1 / 目标无关的证据缺口反馈**（`sec.ts`、brief/工具返回）：对声明的任意 `impact`，按现有结构化条件列出未证实的入口、授权边界、载体传递、终点效果及审计范围；仅提示当前可用工具能独立核验的下一跳，未支持的语言/架构/间接调用明确保持 unknown。源码、ELF、其他二进制及混合项目应允许模型选择不同工具与子任务；`sec_binary_verify` 只承担其实际支持的 x86-64 直连核验，不作为所有目标的必经步骤。验收用至少两种不同 impact、源码/仅二进制/混合项目和“找到中间能力但目标终点未证实”的正反样本；不以 finding 标题、子提议或本地症状自动升级 goal。
5. **P2 / 跨目标端到端回归**：把 A-022 两个会话作为历史故障回放，再用无敏感的多语言、多模型、多角色样本测试“模型能自由调用工具→可按需委派→子状态正确归属→主审阅证据→目标判断或有因暂停→报告新鲜”。分别统计工具误拒、子任务假 blocked、错误暂停归因、未核验结论误达成与真实目标召回；单个 Juniper 或 RCE 样本通过不代表插件适配所有目标。

#### 2026-12-28 / A-024 / 当前插件整改实施顺序

**实施目标**：优先修复已经观测到的通用故障，再扩展目标适配。A-020、A-022 的具体项目只作回归夹具；运行时根据当前目标、原件和工具能力选择行动，不写目标/端口/模型特例。以下每项完成后才进入下一项，保持 Pi 原生工具自由、子提议与正式证据分离、未知证据不升级为已证实。

1. **P0 / 子 agent 真实完成状态不能假 blocked**：先改 `subagentBridge.statusArtifact` 与 `reconcileTask` 的身份归属和模型提取，兼容 pi-subagents 当前 `sessionId` 为路径的实际状态格式，保留严格的 runId/requestId/目录边界检查；把“任务生命周期完成”“实际模型已核实”“提议已采纳”分别展示。以已观测的真实状态结构和伪造错配结构做正反测试，再验证历史 D-id 可对账且不会重复 spawn、不会自动采纳。此项解决可靠性最高优先级的已确认误判。
2. **P0 / 模型调用失败进入暂停原因**：查明 Pi `agent_settled` 或其它公开事件能否给到 provider 的 `stopReason/errorMessage`；若可见，按 run/round 持久化去敏错误，并让静默暂停直接指出最近一次明确错误，避免三个失败轮次被解释成项目研究停滞。若不可见，使用“原因未知，检查该 Pi session 的错误记录”，不得猜测。跨 provider 的错误、正常空文本轮、取消、重试和恢复均需回归；不在插件里硬编码 Daybreak 开关。
3. **P1 / 报告与运行状态一致**：给每份报告记录生成时的运行事件位置；后续任何证据、goal、子任务审阅或研究状态变化均可让 `status/report` 判断是否过期，并由 report 命令重建。覆盖暂停后继续写证据、多个并行 run、重启和日志尾部损坏。旧报告应显式标明过期，避免用户拿它判断“没挖出来”。
4. **P1 / 委派建议基于目标原件和未解问题**：`sec_delegate_suggest` 应区分目标源码、交付物、测试/PoC/审计辅助脚本及来源未知文件；不根据 `analysis/` 等目录名直接排除。任务卡来自当前 G-id、未解路径跳和原件指纹，按问题挑角色；同一缺口已有在途任务时避免重复建议。五角色之外的能力可通过可扩展角色/工具描述接入，但不强制模型委派。用仅源码、仅二进制、混合项目及“真实源码位于 analysis 目录”的样本验收。
5. **P1 / 目标与架构无关的能力路由**：对任意目标 impact 输出“当前已证实、缺哪一跳、哪些本机工具可核验”的简明任务卡；将源码语言、二进制架构、分析器能力及工具证据格式注册为可扩展能力，而不是假设所有目标都是 x86-64 ELF/RCE。现有 `sec_binary_verify` 的支持范围原样准确标注；不支持时允许模型用 Pi/IDA/其他工具继续分析并留 E/O/F 证据，逐跳独立核验缺失则保持 unknown。至少用两种不同漏洞结果与多架构正反样本验证不会假证明或假终止。
6. **P2 / 固定版本跨目标评测与诊断入口**：在 `status` 或只读诊断命令中展示实际加载的插件提交、Pi/子 agent RPC 可用状态、当前模型、未解证据与最近明确错误，方便分辨包缓存、模型服务和插件故障。用固定版本的源码、二进制和混合目标评测工具调用自由度、子任务成功率、证据采纳准确率、误报/漏报与完成耗时；规则单测通过只能证明规则，不等于真实模型已能对所有目标完成挖掘。

#### 2026-12-28 / A-025 / 两次 Pi 会话的轮次与工具占比：通用效率整改依据

**统计口径**：只统计自动 `/goalsec` 从 `startedAt` 到 `pausedAt` 的主会话 assistant 工具调用；启动前的准备和暂停后的手工继续单列，不混进百分比。`thinking` 原文不用于结论，只看 Pi 提供的 token、响应时长与可见审计事件。两次项目与插件版本不同，比例不能直接当模型能力对比。

| 会话 | 自动运行 | 工具调用 | `sec_*` | Pi 原生读/执行/搜索等 | `todo` |
|---|---:|---:|---:|---:|---:|
| 2026-12-28，新版、`gpt-6-sol` | 14 轮、约 60.6 分钟 | 363 | 205（56.5%） | 90（24.8%） | 68（18.7%） |
| 2026-12-24，旧版、flash 模型 | 9 轮、约 13.7 分钟 | 127 | 40（31.5%） | 87（68.5%，其中 `read` 75 次） | 0 |

**新版活动轮细项**：`sec_exec` 78（21.5%，其中 inspect 74；56 次 objdump、13 次 radare2），`sec_research` 36（9.9%），`sec_observe` 25（6.9%），`sec_surface` 14（3.9%），`sec_update` 6（1.7%），`sec_finding` 3（0.8%），`sec_delegate_suggest` 9（2.5%），`sec_delegate` 1。研究轮 243 次调用、追索轮 106、组合轮 13、声明轮 1；第 12–14 轮因 provider 错误为 0 调用。共有 14 个 S-id，但最终 13 个仍 open，1 个 examined；25 个 O-id、3 个 F-id，未形成目标 impact。插件 14 轮简报合计约 3.69 万字符、中位约 2864 字符，不能把 4.18 MB Pi 会话或大上下文全部归因于简报。Pi 报告活动轮 output token 121064、reasoning token 56887（约占 output 的 47%；provider 口径），累计 cacheRead 约 6020 万 token；这不是 6020 万新生成 token。assistant `durationMs` 合计约 58.2 分钟，包含生成/服务等待，不能直接称为纯思考时间。

**旧版活动轮细项**：`read` 75（59.1%），`sec_research` 11、`sec_observe` 12、`sec_surface` 7、`sec_finding` 3、`sec_update` 0；6 次 bash、2 次 ctx_execute、1 次 IDA 确实遭旧版工具白名单拒绝。第 9 轮暂停后会话另有 255 次调用（含 bash 127、Pi 原生 `subagent_workflow` 14），它们不是自动 `/goalsec` 的工具占比；暂停后的 finding 也没有自动让旧报告刷新。旧 provider 的 `usage.reasoning=0`，尽管 session 存在 thinking 字段，故不能以 0% 宣称它没有思考，也不能与新版 47% 比较。

**由比例暴露的插件级改进**：

1. **P0 / 交接证据按类型验新鲜度**（`sec.ts:recordResearch`、`renderGoalTaskCard`）：新版 26 次 `sec_research` 写入中 9 次被拒，其中 8 次因 handoff 引用了只有原件文件列表及 E-id 的二进制观察 O-id，校验仍要求“可读、可指纹化的源码文件”。应统一把 O/F/S/E/B 的来源解析成带类型的“源码坐标/原始二进制哈希/完整执行记录”，对二进制观察通过当前原件哈希及关联 E/B 证明定位，不把仅有文件名或文字说明当证明；下一轮同时复核对应来源。错误反馈应精确指出失败的 evidenceId 与可替代的 E/B-id。用仅 ELF、仅源码、混合目标及改动原件后失效的正反样本验收。
2. **P1 / 同一缺口的建议去重与状态反馈**（`sec_delegate_suggest`）：新版 9 次 suggest 全返回同类 `reverse` 卡，只真正委派 D-0001 一次。任务卡应显示同一原件/问题的在途、完成、blocked 或已拒提议，并提示查看/对账/换一个独立问题；不能在没有新证据时机械重复相同建议。保留模型自由，既不强派也不禁止重试。
3. **P1 / 降低重复规划与促进范围结案**：新版活动轮 `todo` 68 次且 `sec_research` 36 次，建议在简报中明确研究记忆和黑板是持久审计状态，Pi `todo` 可用但不是每轮必需；让 `sec_research` 的字段级拒绝直接给出修正入口。对已登记而未评估的 S-id，在下一轮任务卡列出当前最相关的少数项及缺失证据，帮助模型把阅读/反汇编结果转成 examined/cleared/blocked，而不是继续增加坐标。不能将“多调用工具”或“多记 observation”本身算作漏洞链完成。
4. **P2 / 观测性和效率基线**：报告按 run/round 分列模型 output/reasoning/cacheRead、真实工具调用、工具拒绝、简报长度、首次 P-id、待审 P-id、S-id 结案和目标缺口；对缺失的 provider reasoning 指标标 unknown。后续在多个语言/架构/impact 的固定样本比较整改前后，重点看有效证据和目标判断，而非单纯追求调用次数下降。

#### 2026-12-28 / A-026 / 当前最终实施顺序（覆盖 A-024、A-025 的优先级）

**适用范围**：这是插件通用整改顺序；两个 Juniper 会话仅是失败样本。后续模型按本节顺序实施并回填结果，不为特定目标、漏洞类别、模型或架构写特例。插件保持 Pi 工具可用；证据门槛只约束“可否声称已证实”。

1. **P0 / 修二进制交接的证据类型错误**：`recordResearch` 和下一轮任务卡共用一个带来源类型的证据解析器。O/F/S 若以原始二进制及关联 E/B 为依据，检查当前原件哈希、执行记录完整性和可定位关系，存二进制 stamp；源码证据仍存源码指纹。不能因 O-id 没有源码行号就一律拒绝，也不能因只有文件名就放行。先用新会话中 8 次同类拒绝的结构构造无敏感正反夹具，要求合法 handoff 一次写成、原件变化后失效、错误指出具体 ID。
2. **P0 / 修子 agent 完成状态误判**：按 A-023/A-024 改状态归属、实际模型提取和重启对账；使用真实 pi-subagents 状态文件的字段形态验收。子任务生命周期、模型归属、P-id 审阅各自独立；修复后 D-id 可从假 blocked 恢复为 completed，但 P-id 不自动接受。
3. **P0 / 把 provider 失败交给轮次控制器**：任何模型供应商的显式错误都应成为暂停原因和可恢复状态。先确认 Pi 公开事件可获取的错误字段，做去敏持久化；不可获取时报告 unknown 并指向 session 错误记录。用 Daybreak 故障形态、认证错误、超时和普通无工具轮验证，不在插件里修改或限制用户模型。
4. **P1 / 减少空转并促进正式结案**：`sec_delegate_suggest` 对已有同一缺口 D-id 展示状态/对账入口，避免九次相同建议；研究简报把下一步压成一个可验证问题，告诉模型 Pi `todo` 非必需、持久状态以 `sec_research` 为准。针对已登记但未评估的 S-id 给出少量高相关的核验入口及所需证据，支持模型继续自由用 bash、IDA、MCP 或其它工具。验收观察合法 `sec_research` 写入成功率、重复建议率、S-id 结案率和最终 goal 判定，不只统计调用总数。
5. **P1 / 报告新鲜度与环境诊断**：对任何 run 追加事件后能识别旧报告，`status` 展示实际插件版本、RPC/模型错误、待审 P-id、待结案 S-id 和报告是否过期；`report` 以当前日志重建。按运行和轮次归属，不从另一个项目或旧报告借用证据。
6. **P2 / 跨目标验收门**：固定提交上同时测源码、仅二进制、混合、至少两种 impact、多个模型/子角色；分别覆盖有效链、证伪链、模型错误、子任务丢回复和暂停后续写。既要保证模型工具未误拒，也要保证未核验跳保持 unknown；端到端模型试跑和规则单测分别报告，不能从一个目标外推“全目标都能挖出漏洞”。

#### 2026-12-28 / A-027 / A-026 按序整改结果与验收边界

**实施完成**：

1. **二进制交接**：`sec.ts` 将观察的来源区分为源码指纹与原始交付物 SHA-256。原始二进制 O-id 需关联当前、完整、带输入哈希的 E-id，混合 O-id 可同时存源码与原件 stamp；仅列文件名不能通过。`recordResearch` 和下一轮任务卡复用该来源判断，原件改变后交接失效；拒绝时指出具体证据 ID。保留 E/O/B 在目标判定中的原有作用范围，交接不自动构成漏洞证明。
2. **子 agent 生命周期**：`subagentBridge.ts` 接受 Pi status 的 UUID 或 session JSONL 路径形态，同时校验受控目录、精确 runId、持久请求别名与父会话身份。发起任务时冻结预期模型；旧任务优先读原始状态中的 requestedModel。记录 childReportedState、actualModel、modelAttribution，完成、归属、提议审阅分开；模型字段未知时标注 unknown，真实不符才称 mismatch。`sec_tasks`、状态和报告显示这些字段，P-id 仍需主会话以正式证据审阅。已覆盖空 RPC 模型、正确路径/别名、错误别名后恢复和模型确实不符的正反回归。
3. **provider 错误**：利用 Pi 公开的 `turn_end.message` 获取 `stopReason=error` 和错误摘要，去敏并写入对应 run/round；明确错误出现时当轮暂停、保留已有证据，不再重复发送失败轮次。后续同轮正常响应会清除临时错误；原因不可见的无工具轮仍按原静默计数，不能凭空猜出 provider 错误。
4. **减少空转**：`sec_delegate_suggest` 对相同目标文件/角色先显示已有 D-id 和 `sec_tasks` 入口，避免重复给同一通用卡；建议卡对目标源码标注“原件身份未确认”，对 ELF/PE 等 manifest 原件显示建议分析器及独立核验支持边界。研究简报列少量未结案 S-id 并说明 Pi `todo` 非必需、`sec_research` 才是持久审计记忆。模型仍可自由调用原生工具并手工委派不同问题。
5. **报告与诊断**：新建运行内 `SEC-REPORT.meta.json`，以源日志/子 outbox 文件状态判定报告新鲜度；暂停后任何记录追加会使旧报告标 stale，`/goalsec report` 重建。`/goalsec status` 显示插件提交（可得时）、主模型、子 agent RPC、待结案攻击面、最近明确 provider 错误及报告状态。跨运行、损坏尾部、旧无 metadata 报告和元数据符号链接均有回归。
6. **跨目标验证**：新增源码、仅二进制、源码+原件混合、PE 非 ELF、不同 impact 的确定性集成样本；保留原有多语言/逐跳/子角色/误报/错误样本。`npm run check` 通过，`npm test` 的 38 个测试文件全通过，Pi 离线 RPC 真实加载本地扩展并注册 `/goalsec`、`/loopsec`。在无敏感 `/tmp/goalsec-cross-target-pilot` 上用已授权的 `gpt-free/gpt-6.2-sol` 做 2 轮真实 Pi 模型试跑：命令被接收，18 次真实工具调用覆盖目标声明、清单、观察、攻击面处置与研究记录；无 finding，正式运行因预设轮次预算暂停。此为运行链路和负样本验证，不能外推漏洞召回率。

**外部评测边界**：仓库 `benchmarks/real-projects.json` 中 8 个固定版本外部源码目录在本机均不存在，因此这次没有重新执行该真实项目规则基准，也没有声称对所有目标完成模型漏洞发现。真实 Juniper 目录仅作只读诊断：新建议会指向已有 D-0001 供对账，旧报告被标为 stale；未修改该目标数据。新插件安装到 Pi 后，需在新会话或 `/reload` 后对历史任务做状态对账；不能把尚未发生的实际恢复写成已完成。

#### 2026-12-29 / A-028 / OMP 19.8.16 并行迁移评估与实施清单

**目标**：在保留现有 Pi 安装和审计记录的同时，为 OMP 增加同等可用的 `/goalsec`、五角色和 25 个本机安全技能。先在临时项目/隔离配置验收，再写入 `~/.omp/agent`；不得把“命令注册成功”当成“完整多轮与子 agent 闭环通过”。模型配置/认证资料不复制到仓库。

**本机已验证事实**：`omp/19.8.16` 能通过 `--extension <repo>/extensions/loop-sec/index.ts` 加载当前主扩展，`get_available_commands` 返回 `/goalsec` 和 `/loopsec`；OMP 扩展 API 有 `events`、`sendUserMessage`、`sendMessage`、`ctx.agent`、`startAsyncJob` 和 `startAgent`。但一次真实 OMP 模型事件探针只观察到 `session_stop`、`agent_end`，没有观察到当前 goalsec 驱动依赖的 `agent_settled`，直接加载不能宣称会持续派发下一轮。Pi 的 `pi-subagents@0.91.0` 直接加载到 OMP 失败；OMP 日志明确指出其 bundle 引入旧 `@earendil-works/pi-tui`，OMP 不提供该组件。OMP 当前用户配置只有模型目录（`tg-newapi`、`free-gpt`），没有安装用户级 agent、skill 或插件；Pi 侧为 5 个角色定义和 25 个技能。OMP `tg-newapi` 中可见的 DeepSeek 模型 ID 为 `qax-deepseek-v4.1-flash` 等，不能照抄 Pi 中的 `tg-newapi/deepseek-v4.1-flash`。Pi 的 3 个逆向技能含硬编码 `.pi` 路径，角色定义还包含 `subagentOnlyExtensions`、`contact_supervisor`、Pi 启动器 `$TMPDIR` 语义等宿主专属内容。

**按序实施**：

1. **P0 / 主循环宿主适配**：给 `index.ts` 增加 Pi/OMP 显式宿主适配层。OMP 使用其实际支持的生命周期事件，在主会话完全空闲时安全派发下一轮；不要直接把 Pi 的 `agent_settled` 名字改成 `agent_end` 而制造重入。验证 `/goalsec start` 至少连续 3 轮、目标声明、pause/resume、provider error、不同运行的锁及无重复轮。保持 Pi 现有路径原样通过回归。
2. **P0 / 子 agent 桥接**：不要把当前 pi-subagents bundle 复制进 OMP 后当作可用。优先评估 OMP 原生 `task` 及可公开使用的会话/后台任务事件，实现 OMP 专用的 D-id 派发、状态对账和 P-id 黑板绑定；如需包装原生 `task`，按 OMP 的同名 `ctx.invokeTool` 规则设计，不假设 `sec_delegate` 可以随意直接调用任意宿主工具。维持主会话正式证据复核、真实模型归属、丢回复不重复启动、pause/stop 语义；无法达到同等保证时明确标注 OMP 委派为降级能力，不假报完成。
3. **P1 / 五角色转换**：按 OMP `~/.omp/agent/agents/*.md` 解析规则生成 `source-flow`、`reverse`、`chain`、`skeptic`、`exp-builder` 的独立文件。重写 Pi 专用 frontmatter 和 `contact_supervisor`/`subagentOnlyExtensions` 说明；配置 OMP 可用模型 ID、角色工具和子任务输出协议。子会话工具按 `ctx.agent.kind/name` 与任务身份绑定，不能让子端直接写主运行 F/O/E。
4. **P1 / 技能和路径**：复制或受控链接 25 个 Pi skills 到 OMP 的技能发现目录，修正 3 个硬编码 Pi 路径的技能副本；`skillRouter.ts` 根据实际宿主目录读取技能，不因 OMP 迁移破坏 Pi。审计产物继续写 OMP 启动项目 `.pi-loopsec/`；另核实 OMP 原生子任务会话/临时文件/工作树的默认路径，满足此前“主会话默认全局、子任务归项目”的用户偏好。
5. **P1 / 安装与回归**：在仓库增加 `omp` 包清单或经验证的 `omp plugin link` 安装方案，避免重复加载扩展。先用 OMP RPC 检查命令、工具、技能与角色发现，再在无敏感项目跑实际多轮、子任务提议与主审阅；覆盖 OMP 不可用时的诊断。Pi 侧 38 个测试文件、TypeScript 检查和原有 RPC 仍须通过。最后再迁移到用户级 OMP 配置，保留可回滚备份，并记录实际加载提交与模型映射。

**迁移状态**：目前完成的是可行性核验和整改清单，尚未修改 goalsec 代码或 `~/.omp/agent` 的正式配置；当前 OMP 能发现命令但主循环和受审计子 agent 委派尚未验收。

#### 2026-12-30 / A-029 / OMP 原生 task 迁移实施结果（覆盖 A-028 的待实施状态）

**用户方向**：OMP 版弃用 `pi-subagents`，使用 OMP 原生 `task`；Pi 版保持原有 `pi-subagents` 入口，不迁移或删除 Pi 原件。新增 `omp.extensions` 指向独立 `omp.ts`，包内 `agents/` 提供 `source-flow`、`reverse`、`chain`、`skeptic`、`exp-builder` 五种 OMP 原生角色，模型映射到当前 OMP 已配置的 `tg-newapi/qax-deepseek-v4.1-flash`。

**主循环**：OMP 19.8.16 的真实模型事件没有 `agent_settled`，但 `agent_end` 后延迟调用 `sendUserMessage` 可启动下一轮。`omp.ts` 仅在主会话将该事件适配为 goalsec 原有 settle，子会话不驱动主轮，也不能直接执行主会话 sec_* 工具。无敏感临时 C 目标的 OMP qax 模型试跑实际连续进入两轮，调用 bash 与 sec_*，最终完成预算内运行；Pi 原入口及 tool freedom 未改变。

**OMP 子 agent**：`sec_delegate` 先记录带目标指纹的 D-id，并返回一次原生 `task` 的精确参数；主模型实际调用 `task`，角色以 `blocking: true` 返回结构化单命题。`ompBridge.ts` 通过 D-id/requestId 标记和原生 toolCallId 对账，按原件哈希及实际模型核验结果，把合法结果写为待审 P-id；主会话仍须写正式 O/F/S/E/B 才能采纳。模型未调用 `task` 时 D-id 转 blocked，不长期占用运行；同批多个同角色结果按精确标记关联，不能凭结果顺序串线。OMP 真实临时试跑已观测到 D-0001 进入 running、原生子任务结束后变 completed，实际模型 matched，并写出 1 条待审 P-id。首次试跑暴露 OMP `resolvedModel` 带 `:high` 思考后缀及自由字符串 claimScope 导致假 mismatch/提议拒绝；现优先读取 `resolvedModelIdentity`，角色输出 schema 用合法枚举并要求完整 claim，重测通过。

**技能与路径**：`skillRouter` 在 OMP 宿主读取 OMP agent skills 目录；`scripts/install-omp-skills.mjs` 支持 dry-run、跳过已有目录且不改 Pi 原件。25 个 Pi skills 已复制到当前用户 `~/.omp/agent/skills`，3 个含 Pi 绝对路径的 OMP 副本已替换为 OMP 路径。五角色定义由包内 `agents/` 提供；原生任务结果副本写入 goalsec 运行内 `blackboard/sessions/<D-id>/`，生成产物写入运行内 `blackboard/artifacts/<D-id>/`。

**已完成验证与边界**：TypeScript `npm run check` 和仓库 39 个 Node 测试文件通过，包含 OMP D/P 正反、同角色批次归属、主轮次隔离、技能路由与 Pi 回归。OMP 原生子任务采用同步结构化交接，当前不提供 Pi 版异步 checkpoint/outbox 的实时增量能力；OMP 自己保存的子会话内部记录仍由 OMP 管理，项目目录保存 goalsec 的结果副本，不能宣称内部 session 文件被重定向。OMP 原生 task 的取消/进程终止证明也不能等同于 Pi RPC，报告保持 unknown。完整真实项目漏洞召回率仍须多项目评测；这次试跑只证明运行与审阅链路。

**正式安装验收**：用户级 OMP 通过 `omp plugin link /home/ubuntu/ai/pi-audit-loopsec` 链接当前插件，`omp plugin list --json` 只列出一份该包；独立临时 OMP RPC 会话返回 `/goalsec` 和 `/loopsec` 各一份。`~/.omp/agent/skills` 中 25 个复制的技能可被 OMP 提示发现，三处 Pi 路径只在 OMP 副本替换。无需项目级 agent 文件的真实 OMP `task` 试跑最终发现并成功执行 `source-flow`（`agentSource=user`、exitCode=0）；首次无效 task 参数由模型自行修正，不能把第一次拒绝当成子 agent 不可用。原 Pi 包及五个 Pi agent 原件未删除；当前已打开的 OMP 会话仍需 `/reload` 或新开会话。

#### 2026-12-30 / A-030 / OMP 子 agent 的模型与思考强度可配置

**配置入口**：五角色包内 `agents/*.md` 的 `model:` 是默认值。OMP 的用户级 `~/.omp/agent/config.yml` 可设置 `task.agentModelOverrides.<角色名>: "provider/model:level"`，优先于角色文件；`thinkingLevel:` 可写在用户或项目级同名角色定义中。OMP 本机 `omp config get task.agentModelOverrides` 原为空，`task.capEffortAtParent=true`、`task.enableEffort=false`。当前本机 `tg-newapi/qax-deepseek-v4.1-flash` 支持 minimal/low/medium/high/xhigh，`free-gpt/gpt-6.2-sol` 支持 low/medium/high/xhigh/max；实际选择以前者 `omp models <provider> --json` 查询为准。README 已给出五角色配置示例；示例不是对用户全局配置的擅自更改。

**修复旧误判**：OMP 桥接器原把期望子模型硬编码为默认 qax；用户只改 OMP 的 `agentModelOverrides` 会让合法子任务变成 blocked。新 OMP 任务不再预设固定 expectedModel，由 OMP 原生 `task` 负责选择并报告实际 `resolvedModelIdentity`、`resolvedThinkingLevel`；桥接器记录 `actualModel`、`actualThinkingLevel`，有实际模型时标注 `modelAttribution=reported`，缺失时保持 unknown。带历史 expectedModel 的任务继续按旧合同核对，Pi 的严格模型归属逻辑不变。不同模型和 xhigh 档位的 OMP 子任务回归通过；项目 OMP config overlay 的 YAML 用 `omp config get` 本机解析通过。配置当时尚未覆盖角色模型，后续用户配置变化见下段。

**用户纠正与验证边界**：用户已在 `~/.omp/agent/config.yml` 将五角色覆盖为 `free-gpt/gpt-6.2-sol:high`，并修正 `capEffortAtParent: false`。包内五个 `agents/*.md` 现移除固定 `model:`，也不固定 `thinkingLevel:`；角色模型和强度以 OMP 配置为准，未覆盖时回退父会话。OMP 解析与本机模型目录核对五项均有效，插件回归保证不同实际模型与 xhigh 可作为 reported 结果而不误 blocked。一次隔离的真实 OMP 模型试跑在 150 秒内未结束主请求，也未返回 task 结果，因此该次不能证明 `free-gpt` 子任务实际完成或归因；这是模型调用时限的未完成验收，不能记为通过。
