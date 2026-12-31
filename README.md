# pi-audit-loopsec

`pi-audit-loopsec` 是面向源码、编译产物和混合项目的目标驱动审计插件。**公开斜杠指令只有 `/goalsec`**：给它一个具体安全目标，它会持续安排研究轮、记录证据与未解问题，并在报告中说明目标是否得到证实。`sec_*` 是模型可调用的审计工具，不是额外的斜杠指令。

插件负责运行状态、证据记录、下一轮简报和目标验收。主模型决定调查路径，可以使用宿主开放的 bash、文件工具、MCP、skills 和其他扩展工具。审计结果取决于当前目标的原件及证据；候选点、扫描器告警和子 agent 提议都需要复核。

## 安装与更新

### OMP

```bash
omp plugin install git@github.com:t4everup/pi-audit-loopsec.git
# 仓库有新提交后
omp plugin upgrade pi-audit-loopsec
```

升级后新开 OMP 会话，或在当前会话执行 `/reload`。OMP 原生 `task` 负责子 agent；模型和思考强度由 `~/.omp/agent/config.yml` 的 `task.agentModelOverrides` 决定，插件中的五个 agent 定义不指定模型。`scripts/install-omp-skills.mjs --dry-run` 可查看本机缺少哪些配套 skills；skills 是用户文件，插件升级不会覆盖它们。

### Pi

```bash
pi install https://github.com/t4everup/pi-audit-loopsec
# 仓库有新提交后
pi update https://github.com/t4everup/pi-audit-loopsec
```

已打开的 Pi 会话也需 `/reload`。Pi 的可选子 agent 路线依赖另装的 `pi-subagents`；未连接子 agent 时，主模型仍可独立完成审计。Pi 主会话继续使用自己的默认会话目录；插件生成的运行记录与默认子任务产物放在启动工作目录下。

## 快速开始

先进入要审计的项目目录，再启动 OMP 或 Pi：

```text
/goalsec start "挖掘认证前任意命令执行" maxRounds=0 plateau=12
/goalsec status
/goalsec report
```

`start` 必须给出目标。`maxRounds=0` 表示没有总轮数上限；`plateau=12` 表示连续 12 个无有效审计进展的轮次后暂停供复核。目标如果要求真实部署验证，应在目标文字中说清楚；默认的公网可达条件是源码层面的审计前提，不表示某台线上设备已经被证明可利用。

常用控制指令：

| 指令 | 作用 |
|---|---|
| `/goalsec` 或 `/goalsec status` | 查看选中运行的目标、范围、子任务和报告状态 |
| `/goalsec ls`、`/goalsec use <name>` | 列出或切换当前项目的目标运行 |
| `/goalsec pause`、`/goalsec resume` | 暂停或继续，不丢弃已有证据 |
| `/goalsec pause <n>` | 再运行 `n` 轮后暂停 |
| `/goalsec resume maxRounds=<n>` | 提高已到达的总轮数上限并继续 |
| `/goalsec stop [reason]` | 结束选中运行并刷新报告 |
| `/goalsec report`、`/goalsec log`、`/goalsec tree` | 刷新报告、查看轮次日志、列出发现 |
| `/goalsec note <text>` | 只把补充信息交给下一轮 |
| `/goalsec context <text>` | 把持续有效的事实带入后续轮次 |
| `/goalsec config [key=value]` | 查看或修改设置；`--global` 修改本机默认值 |
| `/goalsec help` | 查看指令帮助 |

## 运行流程

1. **创建运行与目标清单。** 插件在当前项目的 `.pi-loopsec/runs/<run>/` 建立独立记录，盘点原始编译产物、依赖和本机分析工具。原件清单跳过明确的反编译输出目录；生成的源码另由源码扫描核查，不会挤掉原始 JAR/ELF 的发现预算。
2. **声明验收条件。** 第一轮由模型用 `sec_goal` 将用户要求写成可核验的结果，例如 `impact=rce-arbitrary`、`preAuth=true` 或必要的中间能力 `via=["ssrf"]`。用户要求“链子”或声明中间能力时，目标还要求逐跳机制独立核验。用户明确给出的操作边界用 `sec_constraint` 单独记录；插件不会替用户发明目标。
3. **自主研究。** 后续默认是 `research` 轮。模型阅读源码、二进制与配置，登记入口、认证边界、数据流、执行点和未解问题。`sec_research` 保存方向、候选链、已核对范围和下一步；超预算源码可反复调用无参数 `sec_source_scan` 自动取下一分片。
4. **追索与组合。** 有接近目标但尚有门槛的发现时，引擎可安排 `pursue` 深挖轮；新发现可能组成更长链时，可安排 `combine` 轮。它们只指定研究重点，具体工具与判断仍由模型选择。子 agent 按需参与，不是固定流水线。
5. **每轮结算。** 模型轮次完全结束后，插件登记工具活动和证据变化，重新计算目标、攻击面及候选链的缺口，刷新报告，再发送下一轮简报。一个项目一次只有一个主审计轮在途；同一项目可保存多个独立运行。
6. **结束或暂停。** 目标命中后，还需交代已登记的审计范围和待处理线索。`complete` 表示运行已结案，不等于一定发现漏洞。若目标已阻塞、下一步和实际审计缺口连续三轮不变，即使追加普通观察也会暂停并保留待办；处理条件后用 `resume` 接续。预算、模型故障和工具盲区也可导致暂停。

## 审计工具与证据

| 用途 | 工具 |
|---|---|
| 目标识别与外部工具 | `sec_target`、`sec_skill`、`sec_exec`、`sec_artifact_index`、`sec_archive_coverage`、`sec_compiled_map`、`sec_source_scan` |
| 目标与研究状态 | `sec_goal`、`sec_constraint`、`sec_research` |
| 攻击面与事实 | `sec_surface`、`sec_observe`、`sec_clear`、`sec_reopen`、`sec_dig` |
| 发现与核验 | `sec_finding`、`sec_update`、`sec_verify`、`sec_compiled_review`、`sec_compiled_hop_verify`、`sec_binary_verify`、`sec_jvm_verify`、`sec_link_verify`、`sec_runtime_identity_verify`、`sec_dynamic_verify` |
| 子任务 | `sec_delegate_suggest`、`sec_delegate`、`sec_tasks` |
| 范围、回读与耗时 | `sec_scope`、`sec_artifact_scope`、`sec_recall`、`sec_show`、`sec_escalate`、`sec_metrics` |

主要记录编号：`G-id` 为目标，`S-id` 为攻击面，`O-id` 为观察，`F-id` 为发现，`E-id` 为执行记录，`U-id` 为编译产物分析单元，`H-id` 为 PYC/.NET/ELF/PE 单个调用点核验，`B-id` 为 ELF 内部路径核验，`J-id` 为 JVM 字节码调用点核验，`L-id` 为跨文件/跨产物静态连接核验，`R-id` 为本地监听进程及映射 ELF 的运行时身份，`GP-id` 为动态效果见证，`D-id`/`P-id` 为子任务/待审提议。记录编号用于回读和关联证据；某种记录存在本身不代表漏洞成立。

`sec_exec` 以 argv 运行本地程序，保存命令、原始输入文件哈希、输出和生成产物。原生 bash 与 MCP 工具仍可使用；插件不替宿主增加工具白名单。配置了 MCP 描述文件的分析工具结果也会获得运行目录内的 E-id。例如 IDA MCP 的 `ida_open_database` 必须匹配当前目标清单中的原件，随后同一 OMP 会话的 `ida_execute_python` 才可继承其哈希与实例绑定。关闭实例、换会话或原件变化会使后续结果失去该绑定。记录保存已安装 IDA MCP 的版本与实现文件摘要；缺少实现身份时不会升级为正式的原件绑定证据。完整输出按保留预算复制到运行目录；`sec_show <E-id>` 可查看记录与证据等级。MCP 的任意 Python 输出属于原件绑定的分析材料，打印一个地址不能独立证明 GP 路径。E-id 在执行前原子预留；历史同号记录仍可回读排查，但不能作为唯一正式证据。`allowCommandProbes` 只控制插件专用的命令/动态探测工具，不控制 OMP/Pi 的其他工具。`allowDestructiveProbes` 是这些专用探测工具的独立设置。

`sec_exec inputFiles` 对大型原件分块计算 SHA-256，不再有 50 MB 输入上限；声明的文件缺失、越出项目或无法计算指纹时会在执行前明确拒绝。反编译在独立产物目录运行时，argv 中与 `inputFiles` 完全匹配的相对路径自动解析到项目原件。原件哈希只证明工具输入身份：`file`/`strings` 等元数据输出不会把整个产物标成已分析；JAR/WAR/APK 至少需要绑定原件的完整反编译调用和运行目录内的可哈希源码产物，单类反编译仍是线索。E-id 只展示前 200 个输出文件，完整路径、大小与哈希保存在 `artifact-manifests/E-id.jsonl`；完整清单失败时不会关闭归档分析范围。

完整 JAR/WAR 反编译会把原件中央目录中的类逐一登记到 `archive-coverage/E-id.jsonl`，并尝试映射到生成的源码；`sec_archive_coverage id=E-xxxx status=unmapped|nested|mapped` 可查未解类、嵌套归档及映射结果。未映射类和嵌套归档会留在审计盲区；类名映射不能证明反编译内容正确。最终验收会重新哈希映射到的源码文件。旧 E-id 没有类级台账时需重新执行完整反编译。APK 保留现有完整输出清单规则，没有这份 JAR/WAR 类级台账。

对完整归档反编译的 E-id 调用 `sec_artifact_index id=E-xxxx`，可把原件哈希、工具身份和全部派生文件写入项目内的 SQLite 检索缓存。大归档索引按批提交，可用 `batchFiles=<正整数>` 分次索引；取消后再次传相同 E-id 会从已提交的文件继续。完成前的索引不会返回搜索命中。`query=<词>` 默认检索文本；`mode=symbol` 查类/方法与近似行范围，`mode=candidate` 查反编译文本中的词法调用线索，`mode=verified` 单独列出当前 B/L/J 独立核验的边。索引可从 E-id 和输出清单重建，**文本命中与词法调用边只是线索**；正式证据仍按原件、位置和逐跳核验规则判断。旧版 E-id 未保存完整派生清单时需重新执行分析才能建立该映射。

`sec_jvm_verify` 可从当前原始 JAR/WAR 中只取一个类，调用已安装的 `javap` 检查源方法描述符、`invoke*` 偏移、目标符号所属类、方法和描述符，生成 `J-id`。它核对的是字节码符号调用点；`invokevirtual` 和 `invokeinterface` 的实际实现可能由继承和动态分派决定。入口可达、认证状态与效果还需另行核验；J-id 不能单独证明漏洞。`sec_show J-id` 可以回读记录，`sec_artifact_index mode=verified` 可查看当前有效的 J 边。

PYC、.NET、ELF 和 PE 可用同一单元工作流：`sec_compiled_map file=<原件>` 运行当前可用的格式分析器并留存 E-id，按代码对象、IL 方法或原生函数建立项目 SQLite 索引。`sec_compiled_map id=<E-id>` 在取消或设置 `batchUnits` 后续跑；`query=<名称或地址>` 搜索 U-id；`id=<E-id> unitId=<U-id>` 打开一个有界单元，原生函数会额外留存一次反汇编 E-id。检查后用 `sec_compiled_review id=<E-id> unitId=<U-id> status=assessed|unresolved reason=<依据>` 记录单元审阅，省略 `unitId` 查看已审、未解和待审数量。SQLite 中只保存单元坐标与调用候选；审阅和检查记录写入运行目录 JSONL。

`sec_compiled_hop_verify` 会重新读取当前原件，针对一个 PYC 名称调用、.NET IL 调用或 ELF/PE 直接调用生成 H-id；`sec_show H-id` 回读，`sec_artifact_index mode=verified` 显示当前有效边。PYC/.NET 的字节码偏移会在不同代码对象或方法中重复；将 H-id 用作动态路径锚点时，还必须给 `binary` 锚点填与 H-id 一致的 `symbol`（代码对象名或 `Type::Method`）。PYC 的动态名称绑定、.NET 的 `callvirt`、原生间接调用、实参传递、认证条件及效果都不会由单条 H-id 推定。`sec_binary_verify` 仍负责其已支持的 x86-64 ELF `rdi` 传递；H-id 不替代 B-id。原生地址使用分析器的文件映像虚拟地址，PE 的 RVA 与装载后的运行地址不能混用。

这份单元台账的分母是**分析器发现的代码**。ELF/PE 另外比较可执行段与已识别函数范围，列出未分类字节数和部分地址区间；这些区间可能包含填充或数据，也可能含未识别代码。反汇编一条函数、索引所有已发现函数，或审阅全部 U-id，都不能证明工具发现了原件内的每段代码；动态加载和间接调用也会继续出现在盲区。PYC/.NET/ELF/PE 不再因单次 `sec_exec` 输出就自动关闭整体审计范围。内置单元输出格式目前为 `pycdas-v1`、`ilspy-il-v1` 和 `r2-afl-v1`；其它原生工具仍可按模型判断调用并留存 E-id，新输出格式若要进入 U-id 索引需添加对应解析器。

SQLite 另存项目文件状态（路径、哈希、大小、mtime/ctime、来源原件），以及每个运行当前 G/S/O/F/E、源码分片、候选点处置、范围状态与轮次耗时的可重建投影。根扫描在已扫文件和目录状态未变时复用结果；较大的 tree/E-id/分片 JSONL 增长时只折叠新增尾部。小日志继续使用内存折叠，避免 SQLite 开销；约 128 KB 后启用持久投影，显式分片或指标查询可提前创建数据库。`sec_metrics` 展示轮次 p95、工具活动计数和各阶段耗时。JSONL 仍是正式账本；新进程首次使用投影前会从 JSONL 重建可信内容，正式结案再直接重放 JSONL 并校验当前文件，SQLite 缓存不能单独决定结论。

全文检索采用不保存源码正文的 FTS5 索引；旧版全文缓存首次打开时会清空并需要重新调用 `sec_artifact_index id=E-xxxx` 建立。`sec_artifact_index maintenance=status|prune|compact` 可查看缓存体积、清理原件/清单已变化的归档索引和编译单元索引，并按需执行 SQLite 压缩；正式 E/J/H/B/L 记录、单元审阅与类级台账不受清理影响。`maxArtifactBytes` 预算现在计入项目 SQLite、运行 SQLite、WAL/SHM、反编译输出和类级台账。

### 目标验收边界

目标是否达成由已记录发现和当前原件重新计算。源码路线检查目标影响类型、外部输入、入口与认证条件、逐跳传递、实际效果，以及是否仍有 `assumptions` 或 `blockers`。源文件或引用位置变化后，旧证据会失效。

编译产物可记录原件 SHA-256 和精确地址。`sec_binary_verify` 当前只能独立核对 **x86-64 ELF 的直接调用与有限的 `rdi` 传递**，其 `B-id` 不证明外部可达、认证状态或完整漏洞。`sec_link_verify` 会重新读取原件，使用有界分析器核对三种静态连接：配置文件到 Python 字节码读取、两个 Python 字节码模块的直接导入调用、两个 ELF 的导入/重定位/导出符号连接；生成 `L-id`，并在文件变化后失效。ELF 的实际调用点还需相应 `B-id`，静态符号连接本身不证明运行时加载的是哪份库。

二进制攻击面 `S-id` 用 `artifactLocation={file,sha256,address}` 定位；源码才用 `file:line`。旧运行把 ELF 记为 `file:1` 的“已分析”关联会按未核验重新打开，可用 `sec_update` 的 `reanchor=true` 补准确地址。逗号拼接的旧类别会拆为独立类别。对于要求完整链的目标，同一 ELF 中的每一条 GP 路径边还需当前 B-id 覆盖这条有序边；GP 的目标侧效果见证会单独保留和展示。B-id 可在 GP 之后补做，只要原件哈希与地址一致，无需为了挂接 B-id 重跑效果见证。

`sec_runtime_identity_verify` 在本地 Linux 读取 `/proc`，核对一个 PID 确实持有目标 IPv4 的唯一监听 socket，并把实际映射的 ELF/共享库路径和 SHA-256 绑定到原件，生成 R-id。`sec_dynamic_verify` 可把目标侧随机挑战的响应或回连与原件、认证边界和类型化路径绑定为 `GP-id`。新生成的 GP 记录为 v3：源码间的跳需要可独立检查的 `sourceEdge`；跨文件或产物的跳需要当前 `L-id`；跨 ELF 的活目标链或要求真实部署的 ELF 目标，还需要目标 endpoint 的监听进程与映射原件在见证前后均匹配的 R-id。远程进程、Python 模块和当前不支持的架构保持运行时身份未知，报告会分别标明静态连接与运行效果。旧 GP v1/v2 记录保留；v1 不再按新标准判目标达成，v2 的跨 ELF 链需要补 R-id。没有可检查的效果、地址或逐跳证据时目标保持未知。

窄目标已有当前 GP 效果见证时，范围核对优先针对见证绑定的原件；其他服务与低优先级产物列为延后、未审计，不会仅因通用优先级较高就阻塞该目标。全面审计目标仍按完整清单核对。radare2 的快速分析找不到函数时，B-id 核验会在原有超时和输出上限内重试深度分析；若参数传递被覆盖，仍返回未知并说明地址。

源码候选扫描与语言验证器都是有界能力：能提示可能的入口和危险点，不能保证覆盖任意框架、间接调用或所有语言。`sec_source_scan` 无参数时生成并保存源码分片队列，扫描下一待办；也可指定 `subPath=<文件或目录>`，已扫描文件变更后会重新进入队列。队列只统计可审计源码，反编译资源中的 `.class` 不消耗源码预算。需要全面范围的目标可用 `sec_scope` 逐项记录模块与类别的审查结果；命中一条发现不会自动关闭其余范围。

## 外部工具 JSON

插件自带的外部 CLI 工具描述位于 `extensions/loop-sec/tool-profiles/*.json`。`sec_target` 读取这些文件并检查程序是否在当前 `PATH` 中，根据目标类型列出多个可用候选。JSON 负责推荐和执行记录的工具身份判断；主模型仍可调用未列入 JSON 的工具。

新增与现有目标类型匹配的 CLI 时，复制一份描述文件、修改字段、提交推送，然后执行 `omp plugin upgrade pi-audit-loopsec` 并新开会话。工具在安装副本中的手工改动会被升级覆盖。描述文件需要 `schemaVersion`、与文件名一致的 `id`、`executables`、`artifactKinds` 或 `sourceLanguages`、`capabilities`、`mode`、`analysisRole`、`priority`、`outputFormats` 和 `skills`；可选 `usage` 和 `inputOptions`。可参考 [radare2.json](extensions/loop-sec/tool-profiles/radare2.json)。`sec_target` 会报告格式错误的配置。

若新 CLI 能输出上述某个已有单元格式，可在 JSON 添加 `unitIndex={format,purpose,args}`，其中 `args` 恰有一个独立的 `{input}` 参数；`sec_compiled_map file=<原件>` 会按配置调用它。JSON 只能声明已实现的输出格式；未知格式和新的逐跳证明规则需要实现解析器/验证器，不能仅凭工具名称升级证据等级。

OMP 的 MCP 工具由各自的 MCP 插件或连接提供。插件的 MCP 分析器绑定描述位于 `extensions/loop-sec/mcp-profiles/*.json`；`sec_target` 读取 OMP 当前激活的工具名，展示与目标产物匹配的 MCP 候选。例如官方 IDA MCP 的 `ida_open_database` 和 `ida_execute_python` 可形成绑定原件的 E-id。主模型按证据缺口自行选择工具；描述文件不是强制调度或工具白名单。新增同类 MCP 分析器可用 JSON 声明其打开、查询、关闭和实例参数；新的目标文件类型或独立证明规则仍需代码适配。

## 子 agent

OMP 版提供五个按问题分工的角色：`source-flow`（源码入口与数据流）、`reverse`（编译产物内部路径）、`chain`（组合路径）、`skeptic`（独立反证）、`exp-builder`（实验）。主模型可先用 `sec_delegate_suggest` 看候选任务，再用 `sec_delegate` 委派一个具体问题。OMP 原生 `task` 执行子任务；子结果作为 `P-id` 待审提议回到主会话。主模型用 `sec_tasks` 核对当前原件和正式证据后才决定采纳；子任务完成不自动创建漏洞发现或达成目标。

子 agent 的模型和思考强度在 OMP 配置中设置。角色定义没有工具白名单，能使用当前 OMP 会话提供的原生工具和 MCP；OMP 子会话不直接写主运行的 `sec_*` 正式记录。Pi 版可选连接 `pi-subagents`，同样以主会话复核为准。

## 运行文件与设置

每个项目的运行状态放在启动目录的 `.pi-loopsec/`：

```text
<project>/.pi-loopsec/
  active.json                    当前选择与在途运行
  settings.json                  项目设置（可选）
  project/artifact-index.sqlite  原件/派生源码、文件状态与调用线索缓存
  runs/<run>/
    tree.jsonl                   追加式事件日志
    state-index.sqlite           G/S/O/F/E、分片/范围与耗时的可重建投影
    target-manifest.json         源码、编译产物与工具清单
    executions.jsonl             E-id 执行记录
    artifact-manifests/          E-id 的完整生成文件清单（使用时）
    archive-coverage/            JAR/WAR 的 E-id 类级覆盖台账（使用时）
    source-scans.jsonl           源码分片与文件指纹（使用时）
    source-scan-plan.json        当前分片进度快照（使用时）
    binary-verifications.jsonl   B-id 内部路径记录（使用时）
    jvm-verifications.jsonl      J-id 字节码调用点记录（使用时）
    compiled-hops.jsonl          H-id 编译产物调用点核验（使用时）
    compiled-unit-inspections.jsonl  U-id 打开记录（使用时）
    compiled-unit-reviews.jsonl  U-id 审阅与未解记录（使用时）
    compiled-index-events.jsonl  可重建单元索引的报告刷新标记（使用时）
    artifact-links.jsonl          L-id 跨文件/跨产物连接记录（使用时）
    runtime-identities.jsonl      R-id 本地进程/ELF 映射记录（使用时）
    execution-id-reservations.jsonl  E-id 原子预留日志
    jvm-verification-id-reservations.jsonl  J-id 原子预留日志（使用时）
    compiled-hop-id-reservations.jsonl  H-id 原子预留日志（使用时）
    goal-proofs.jsonl            GP-id 动态见证（使用时）
    tool-events.jsonl            被动工具结果摘要
    SEC-REPORT.md                当前报告
    SEC-FINDINGS.md              逐轮发现日志
    blackboard/                  子任务和待审提议（使用时）
  runtime/                       运行临时文件与子任务工作区
```

事件日志为追加式；读取时折叠成当前状态。报告每轮刷新，也可用 `/goalsec report` 重建。项目文件、编译产物或证明材料改变后，需要重新核对相应证据。OMP 自己的内部会话文件仍由 OMP 管理；插件会在项目运行目录保留子任务结果副本。

常用设置可通过 `/goalsec config key=value` 修改：

| 设置 | 默认 | 作用 |
|---|---:|---|
| `subagentMode` | `on` | 允许按需委派，不强制委派 |
| `allowCommandProbes` | `true` | 插件专用命令与动态探测开关 |
| `allowDestructiveProbes` | `false` | 插件专用探测是否可执行破坏性操作 |
| `maxActiveMs`、`maxRoundMs` | `0` | 总有效时间、单轮时间；`0` 为不限 |
| `maxRoundTokens`、`maxRoundToolCalls` | `0` | 单轮资源预算；`0` 为不限 |
| `maxArtifactBytes`、`maxCostCents` | `0` | 运行产物与主会话模型成本预算；`0` 为不限 |
| `reportLanguage` | `zh` | 报告语言 |

这些预算到达时暂停后续轮次，已记录证据仍保留。`maxCostCents` 当前只统计主会话，子 agent 成本在报告中另列。

## 开发检查

```bash
npm run check
npm --cache /tmp/goalsec-npm-cache pack --dry-run
```

插件包包含 `extensions/`、`agents/`、`scripts/` 和本 README。历史 sweep 运行文件仍保留在 `.pi-loopsec/`，但当前公开指令只处理目标运行；本次调整不会删除已有审计记录。
