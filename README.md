# pi-audit-loopsec

A source and compiled-target audit engine for [pi](https://github.com/earendil-works/pi-coding-agent).
Point it at a project, give it an objective, and it tracks attack surface, evidence,
research gaps and findings in a report you can open line by line. The binary verifier
can check a bounded x86-64 ELF direct-call path; paths it cannot check stay explicit gaps.

**Two audit commands: `/loopsec` and `/goalsec`.** The hypothesis modes (`/goal`, `/loop`, `/hypothesis`)
and their tools were removed — an extension whose surface lists modes it no longer
drives is how a model starts a run that nothing will evaluate. What survives from
the old engine is exactly what a triage run needs: the append-only event log and
its fold, the loop state machine (round cap, plateau, pause budget, the
anti-stacking fence), operator notes, settings, coverage walking, and the brief
assembly.

## Install

```bash
pi install https://github.com/t4everup/pi-audit-loopsec
# In an existing Pi session: /reload
```

Pi keeps this Git package under its agent directory's `git/github.com/t4everup/pi-audit-loopsec/`. After a new commit is published, run `pi update https://github.com/t4everup/pi-audit-loopsec` and `/reload`. A separate Git clone can still be used as a development workspace; configure that local path only when you intentionally want Pi to run uncommitted development code.

## The round loop

```text
/loopsec "<objective>"      one command; no contract, no finish line
   │
   ├─ recon       map the project, then read the request lifecycle and the auth wiring
   │              (2 rounds by default; the note SETS THE CEILING)
   ├─ pursue      a finding one hop from the objective — depth beats the plan
   │              (3 rounds per finding, capped, and exempt while it holds a grant)
   ├─ combine     one slot spent asking whether two recorded findings form a CHAIN
   │              (every 6 rounds; pursuit outranks it, the plan does not)
   └─ surface / analyze
                  ├─ surface: enumerate the attack surface into a work list
                  │  └─ "all examined" means ENUMERATE MORE, not "finished"
                  └─ analyze: work ONE item, all the way down
                     ├─ the item is ASSIGNED by the loop, not chosen by the model
                     ├─ a depth round (sec_dig) is budgeted, never automatic
                     ├─ examining an item and finding it GUARDED is a RESULT (sec_clear)
                     ├─ blocked items (requires=) are not candidates until their prereq answers
                     └─ "looked at it, no conclusion" is its own status
   the report regenerates EVERY round; watch it fill in
```

Plateau: `plateau=8` (default) consecutive unproductive rounds stop the run.
`maxRounds=0` (default) is unbounded. Never two surface-side rounds in a row.

The status and report state open scope, evidence gaps and reasons for a pause or incomplete result.

## The tools

`/goalsec` also exposes `sec_target` (source and artifact manifest), `sec_skill` (on-demand local skill routing), and `sec_exec` (recorded local execution before a finding exists). `sec_exec` writes `E-xxxx` records to the current run's `executions.jsonl`; observations and findings can cite them with `executionIds`, and `sec_verify` can use `executionId` without running the command again. Pi tools used during a round are passively summarized in `tool-events.jsonl`; this hook never blocks them. Build, decompile and test executions default to a per-run artifact directory. These are audit records, not an OS sandbox.

Pi's own `bash` tool remains available. Its completed calls gain an E-id passively when the host provides a result; the E-id is appended to the model-visible result. Passive Bash records have no trusted target-file input hashes, including when an older log inferred them from filename words in a command. `sec_verify` treats those records as inconclusive for target-backed proof. `sec_exec` records caller-declared `inputFiles`; compiled artifact scope counts a successful inspection only when a profiled analyzer receives the same original artifact as a direct argument or a declared `--option=/path` form. `sec_exec` streams redacted output to `artifacts/E-xxxx/tool-output.txt`, returns a bounded head/tail summary, and records the byte counts. `maxExecutionOutputBytes` bounds the retained output file; it does not make a clipped result proof of a vulnerability.

### External tool profiles

The package ships one JSON file per external tool in `extensions/loop-sec/tool-profiles/`. The profile loader reads this directory every time `sec_target` refreshes the manifest. It searches the current process `PATH` for the declared executable, then lists all matching candidates for each compiled artifact and relevant source analyzers. A missing or malformed profile is reported by `sec_target`. Profiles are suggestions, never a tool allowlist: the main model can still use any tool OMP/Pi exposes. `sec_exec` remains a generic argv-based runner. The special `sec_binary_verify` and `sec_dynamic_verify` proof rules remain code because an external tool's presence or output alone cannot prove a goal.

For a new CLI, add `extensions/loop-sec/tool-profiles/<id>.json` to the repository, commit and push it, then run `omp plugin upgrade pi-audit-loopsec` and start a new OMP session or `/reload`. No TypeScript edit is needed for an existing artifact kind or a supported source language. The next `sec_target` records the refreshed catalog. Avoid editing the installed copy in `~/.omp/plugins/node_modules/`, because an upgrade replaces it. The existing `package.json` already packs everything under `extensions/`.

```json
{
  "schemaVersion": 1,
  "id": "radare2",
  "label": "radare2",
  "description": "Command-line native binary analysis with JSON-capable queries.",
  "executables": ["r2", "radare2"],
  "artifactKinds": ["elf", "pe"],
  "capabilities": ["binary.disassemble", "binary.xrefs"],
  "mode": "static",
  "analysisRole": "primary",
  "priority": 30,
  "outputFormats": ["text", "json"],
  "skills": ["binary-exploitation-tools"]
}
```

`id` must match the filename. `artifactKinds` may contain `jar`, `war`, `apk`, `class`, `dotnet`, `pe`, `elf`, `pyc`, or `ida`; `sourceLanguages` can be used instead for source scanners. `mode` is `metadata`, `static`, `dynamic`, or `source`. `analysisRole=primary` marks a tool that can inspect an artifact beyond metadata; `supporting` tools still appear as alternatives. `priority` ranks suggestions, with smaller values first. Optional `usage` gives a short prompt hint, `versionArgs` documents a version command, and `inputOptions` lists `--option=/original/file` forms in addition to a plain path argument. Profiles do not execute commands or assert that a format, architecture, license, running target, or post-processing script is ready. The model checks those conditions during its investigation.

An `E-id` counts toward compiled-artifact inspection only when `sec_exec` ran an installed `metadata` or `static` profile, received the current original file as a direct argument (or a declared `inputOptions` form), retained an output, and recorded the original file and program hashes. A profile cannot turn a tool result into a verified vulnerability. For formats or proof semantics outside the generic interfaces, add an adapter or verifier instead of claiming support in JSON.

An original binary location can be recorded as `artifactLocation={file,sha256,address,symbol?}` after `sec_target` fingerprints it. `sec_binary_verify` checks the original x86-64 ELF against fresh radare2 disassembly. Give it a parameter entry or local `argv[1]` binding, one to eight exact direct-call addresses and targets, and a final imported symbol or internal function address. It checks straight-line `rdi` forwarding and writes a B-id with per-hop results and the backend hash. A finding can attach that B-id only if its address appears in the checked path of the same original artifact. Branches, indirect calls, register or memory transformations, unsupported architectures, external reachability, authentication, and exploit effects remain unproved. `sec_verify` requires a predeclared checkable `expectOutput` to mark a command as reproduced; exit code alone is inconclusive. Existing exit-only verification records are re-evaluated as inconclusive when read. `maxActiveMs=0` keeps the active time budget uncapped; set it through `/goalsec config` to pause a long run after a chosen number of milliseconds.

For a runnable compiled target, `sec_dynamic_verify` provides a separate end-to-end goal evidence route. It generates a fresh nonce and runs the client through a plugin-owned proxy to the target endpoint. The plugin witnesses the target's response on that connection or a target-IP callback; `callbackHost` can be omitted for response proofs. For RCE goals it supplies a POSIX shell or PowerShell calculation in `GOALSEC_PROOF_COMMAND`, or a runtime-neutral `GOALSEC_CHALLENGE_JSON` with fresh operands and deployed paths for a target-native client. The target response or callback must contain the computed result and hashes produced on the target for the declared original artifacts. A local success print or an unrelated callback cannot satisfy this witness. The GP-id also carries typed source/binary/runtime hops and current B/E/O evidence for the authentication boundary and path; missing or stale evidence leaves the goal open. `sec_show <GP-id>` opens the full record. The callback-only adapter currently supports SSRF goals; command-output challenges cover RCE goals. This verifier runs a supplied client under a reduced environment, not a network or filesystem sandbox; its observed effect and separately recorded mechanism are labeled in the report. Existing Pi, OMP, MCP and shell tools remain available for investigation and preparation.

To use that route, first record a finding with `artifactLocation` pointing to an original compiled artifact, then inspect it with `sec_target` plus `sec_exec`/`sec_binary_verify`; record the authentication boundary with current O/B/E evidence. Adapt the test client to use the proxy and send the target's proof-command output to the callback. Submit the original artifact paths and hashes, deployed paths, connected typed hops covering the finding address, and evidence IDs to `sec_dynamic_verify`. Its GP-id is recomputed against current files when the goal or report is read. E-id analyzer output locates a hop's endpoints; it does not independently establish every internal instruction's semantics. A failed or unsupported dynamic witness remains a recorded lead, not a reached goal.

A successful binary E-id tied to the current original artifact hash may support `sec_research` handoff and relevant coverage; it never establishes an address-to-address attack path on its own. `sec_target` ranks objective-named services ahead of runtime libraries. For a targeted objective, unexamined library/runtime artifacts are listed as **deferred, not reviewed**. `sec_artifact_scope` can record a hashed group disposition with a reason and supporting evidence; services and applications remain individually reviewable.

Original compiled artifacts are SHA-256 hashed in bounded-memory chunks, including files above 50 MB. This does not turn a large text disassembly into trusted source; the dynamic path binds evidence to the original artifact bytes and addresses.

An observation about an original binary can also hand off through its current `files` and linked, complete E-id. The handoff stores an artifact SHA-256 stamp rather than pretending the ELF is source text. A file name alone is insufficient; the next round rechecks both source and artifact stamps. `sec_research` reports the specific invalid evidence ID when a handoff cannot be located.

`sec_binary_verify` records `supported`, `unknown`, or `refuted` for the proposed internal path. A supported B-id proves those exact hops, not every path in the binary and not a complete RCE goal. Use the normal Pi tools or `sec_exec` to obtain candidate addresses; the verifier re-reads the original ELF independently. A changed artifact hash invalidates the proof at report time.

Original source and disassembly files are fingerprinted in bounded-memory chunks, including files above 2 MB; cited lines are checked without loading the whole file. A finding closes a located attack-surface item only when its own current file:line and fingerprint match that item. An old or stale `examined` link is reopened on the next goalsec status/round and reported as open. Use `sec_update id=S-xxxx reanchor=true file=<current original> line=<n>` to refresh a legacy surface, then link a finding that actually cites the same location. A finding with a wrong `surfaceId` is still recorded, with the surface left open and a visible warning.

### Optional pi-subagents board for `/goalsec`

Install `pi-subagents` and configure the five roles `source-flow`, `reverse`, `chain`, `skeptic` and `exp-builder`. In this environment, their definitions and safe upgrade scripts are at `/home/ubuntu/ai/pi-ext/pi-subagents-config`. Each role keeps `extensions: []`, adds `sec_board_read, sec_board_post` to its `tools`, and sets `subagentOnlyExtensions` to the absolute path of the **installed Git package's** `extensions/loop-sec/board-child.ts`; reload Pi after changing the roles. Keep that child path on the same installed commit as the main `/goalsec` extension. `subagentMode=on` is the default, so `sec_delegate` is available during a goal run without a separate config command; `/goalsec config subagentMode=off` explicitly disables only the audited bridge. Pi's native subagent, bash, MCP and other tools remain available. If pi-subagents RPC is unavailable, an attempted delegation reports a blocked task instead of launching a child. The role's configured `agentOverrides` and strict `modelScope` choose the child model; `sec_delegate` never passes a model override.

During an active `/goalsec` work round after goal declaration, `sec_delegate_suggest` can show optional role/task cards with a current G-id and real target files. The main auditor may edit one and call `sec_delegate` with one `role`, `goalId`, concrete `question`, and `targetFiles`. Include only current, located O/F/S/E/B IDs; `threadId` is optional and must already exist. A passive bash E-id without original target `inputHashes` is not located evidence and may be omitted. For `exp-builder`, also provide an existing F-id and `testTarget`; `outputDir` defaults inside this run. The tool returns a D-id and a pi-subagents run ID when known. A lost spawn reply leaves the task `launch_unknown`; `sec_tasks action=reconcile` checks the saved request alias without launching a duplicate.

Suggestions now name existing tasks covering the same role and target files instead of repeating the same generic card. Original artifacts of any kind recognized by `sec_target` can receive a reverse question; the card names the suggested analyzer and marks built-in path verification as limited or unavailable for that format. Source file cards label original-target provenance as unconfirmed and ask the child to check it before tracing an entry. A pi-subagents `status.json` may identify the parent session by JSONL path; the bridge checks its run ID, persisted spawn request alias and parent session identity before using the child step's actual model. Task lifecycle, model attribution and proposal review remain separate.

The child loads only `board-child.ts`, with `sec_board_read` and `sec_board_post`. It can read confirmed facts and other children's clearly labeled unaccepted proposals, then post its own located proposal. A new proposal names one `claim` and `claimScope`; its `supported` or `refuted` verdict applies only to that claim. Only `exp-builder` supplies `experimentOutcome` and `experimentClaim` for the effect it actually tested. A long task may first post an unresolved `phase=checkpoint`, then a `phase=final` result. Original `locations.file` accepts project-relative or project-local absolute paths and is stored relative; binary address ranges retain start and end, while named sections use `symbol`. Generated scripts and logs belong in `artifactPaths`.

Use `sec_tasks action=list|show` to inspect results; `subagentRunId=<id>` locates the correct goalsec run from a Pi completion notice. After independently checking the original evidence and recording any formal O/F/S/E/B evidence with the usual tools, use `sec_tasks action=accept taskId=D-... proposalId=P-... formalEvidenceIds=[...] reason=...`; `reject` and `reopen` keep their reasons in the audit log. A failed or stopped child can leave a valid partial proposal for review. Accepting a partial `exp-builder` proposal additionally needs a main-recorded E-id with complete output and a current original target hash, and the review stays labeled partial. Task completion, proposal acceptance and goal completion are displayed separately. Child output never creates a formal finding or E-id by itself.

Delegation releases the goalsec turn claim while work is pending, so another audit run in the same project can advance. The child completion notification wakes the original Pi session; the bridge reconciles with pi-subagents status before sending the next research round. `/goalsec pause` keeps in-flight children; `/goalsec resume` reconciles them; `/goalsec stop` sends an exact run ID to the pi-subagents stop RPC and records stop intent before any retry. The `stopped` state and independent `processTerminal` proof are reported separately; an unknown proof remains unknown. If the originating Pi session is gone, the task and request/run IDs remain visible in `sec_tasks`; a new session can read a matching terminal `status.json` and review its proposal without relaunching or taking control of the old child. A torn proposal outbox tail is reported and can be repaired after the child ends with `sec_tasks action=repair taskId=D-...`. The report shows each child's tool/turn/token counts, first-proposal latency and model cost separately because `maxCostCents` currently covers the parent run only.

### Keep child runtime files in Pi's launch directory

On this machine, [scripts/pi-cwd-output.sh](scripts/pi-cwd-output.sh) is installed as `/home/ubuntu/a_tools/bin/pi`. When Pi starts from `/home/ubuntu/abc`, the wrapper sets the pi-subagents async root, process temporary directory and worktree root under `/home/ubuntu/abc/.pi-loopsec/runtime/`. `sec_delegate` places each child session and default output under that goalsec run:

```text
/home/ubuntu/abc/.pi-loopsec/
  runtime/subagents/            pi-subagents async status and results
  runtime/tmp/                  child and tool temporary files
  runtime/worktrees/            requested child worktrees
  runs/<run>/blackboard/
    sessions/<D-id>/             child Pi session
    artifacts/<D-id>/            default child output
```

The main Pi session stays in its normal `~/.pi/agent/sessions/` directory. `exp-builder` may omit `outputDir` to use the run-local default; an explicit child `outputDir` outside Pi's launch directory is rejected. Pi's installed packages and credentials remain in the agent directory. This routes default outputs, not arbitrary absolute paths passed to unrestricted Pi `bash`, `write`, or third-party tools; give those tools project-local output paths when creating files.

### OMP native task variant

The same package has a separate `omp.extensions` entry at `extensions/loop-sec/omp.ts`. OMP uses its native blocking `task` agents from this package's `agents/` directory; it does not load `pi-subagents`. The five packaged role definitions do not pin a model or thinking level: OMP's `task.agentModelOverrides` is the operator's model configuration, with the parent model as the fallback when no override is set. Install the GitHub package with `omp plugin install git@github.com:t4everup/pi-audit-loopsec.git`; after a new repository commit is pushed, run `omp plugin upgrade pi-audit-loopsec` to update that Git checkout. A local `omp plugin link /absolute/path/to/pi-audit-loopsec` is for development and cannot be upgraded by `omp plugin upgrade`. Open a fresh OMP session or run `/reload` after an upgrade. The 25 audit skills copied from the local Pi installation into `~/.omp/agent/skills` are separate user files: the plugin upgrade does not overwrite them. `node scripts/install-omp-skills.mjs --dry-run` shows missing skills, and the script copies missing entries without replacing existing skills.

The packaged agents leave `tools` unset, so they can use the built-in tools OMP makes available in the current session, plus configured MCP and extension tools. Delegated files are starting points: an agent can follow relevant original code, binaries, routes, and configuration elsewhere in the audited project. Generated analysis files go in the assigned run-local output directory. The main auditor checks original evidence before recording or accepting formal goalsec results.

Choose each child's model and thinking level in `~/.omp/agent/config.yml`; OMP's `task.agentModelOverrides` takes precedence over the role file's `model`. For example:

```yaml
task:
  agentModelOverrides:
    source-flow: "tg-newapi/qax-deepseek-v4.1-flash:medium"
    reverse: "free-gpt/gpt-6.2-sol:high"
    chain: "free-gpt/gpt-6.2-sol:xhigh"
    skeptic: "tg-newapi/qax-deepseek-v4.1-flash:high"
    exp-builder: "free-gpt/gpt-6.2-sol:high"
  capEffortAtParent: false
```

`capEffortAtParent` defaults to `true`; set it to `false` only when children should be allowed to use a higher thinking level than the parent. `task.enableEffort` defaults to `false`, so task calls normally do not expose a per-call `effort` field. Check available selectors and supported levels with `omp models tg-newapi --json` or `omp models free-gpt --json`. OMP resolves the model at task dispatch; goalsec records the actual model and thinking level reported by OMP without overriding the user's choice. A user or project `.omp/agents/<role>.md` can also replace the package role definition when different tools or prompt instructions are needed.

In OMP, `sec_delegate` records a D-id and returns exact arguments for the native `task` tool. The main model calls `task` with those arguments; the role runs inline and returns one structured proposition. The bridge checks the task call, original target stamps and actual model, records a valid result as an unaccepted P-id, and copies the child result text into this run's `blackboard/sessions/<D-id>/`. The main auditor still checks original evidence before accepting a proposal. If the native task is not invoked, the D-id becomes blocked rather than waiting forever. OMP itself controls its native subagent transcript storage; the project-local copy is the goalsec audit artifact, not a claim that OMP's internal session file was relocated.

If an older completed OMP child produced no P-id because its archived JSON used address ranges or a section name, OMP reconciliation attempts to recover it on the next settled turn; `sec_tasks action=recover taskId=D-xxxx` also runs that check explicitly. The bridge reparses the archived result against current original hashes and records a pending P-id when valid; main-session review still decides whether to accept it. `/goalsec pause` writes a paused report immediately and refreshes it after the in-flight turn settles or when a later status read detects new evidence.

`maxArtifactBytes=0` likewise leaves per-run artifact storage uncapped. Set a positive byte budget to pause before another round once retained artifact files reach it; the plugin does not delete evidence.

`maxCostCents=0` leaves model cost uncapped. A positive value pauses after Pi reports turn usage whose accumulated cost reaches that many US cents. Pi's usage total may be provider-billed or a catalog estimate; the per-run records in `usage.jsonl` retain which one it was. These limits pause future rounds and do not restrict individual Pi tool calls.

`maxRoundMs=0` leaves a single round uncapped. Set a positive millisecond budget to abort an in-flight round that exceeds it, pause the audit and keep the evidence already recorded. The goal tool surface remains unrestricted; this is an optional run budget.

`maxRoundTokens=0` and `maxRoundToolCalls=0` likewise leave one round uncapped by Pi-reported tokens and completed tool calls. Positive values abort and pause after the observed budget, without adding a tool allowlist. In benchmark runs the same options can be set with `GOALSEC_BENCH_MAX_ROUND_MS`, `GOALSEC_BENCH_MAX_ROUND_TOKENS`, and `GOALSEC_BENCH_MAX_ROUND_TOOL_CALLS`.

When the root source scan reaches its file or line budget, `sec_source_scan subPath=<directory>` records a fresh bounded shard in `source-scans.jsonl`. Shards are merged only when their source hashes still match; the scope remains incomplete until every eligible source file is covered. Candidate sites from a shard remain leads that require review.

For objectives explicitly asking for comprehensive coverage, `sec_scope` tracks the target manifest's top-level modules and relevant vulnerability classes. Each assessed or excluded item needs a recorded O/F/S/E evidence ID. A matched outcome goal does not close unchecked broad scope; missing items stay in the report and can pause the run. This checklist supports accountability, not a guarantee that every possible vulnerability class was discovered.

| tool | what it does |
|---|---|
| `sec_recon` | the ONE recon pass; sets the ceiling of what the run can see |
| `sec_surface` | enumerate the attack surface — a COORDINATE, never a claim |
| `sec_finding` | record a finding — **must carry source `file:line`, a manifest-checked binary coordinate, or an evidence excerpt** |
| `sec_binary_verify` | independently check bounded x86-64 ELF direct-call and `rdi` forwarding hops, recording a B-id |
| `sec_dynamic_verify` | witness target response or callback with a fresh challenge, binding a GP-id to original artifacts and typed path evidence |
| `sec_delegate_suggest` / `sec_delegate` / `sec_tasks` | inspect optional question cards, create a run-bound child task, and explicitly review proposals against formal evidence |
| `sec_clear` | mark an item examined and guarded. The reason must NAME the guard, `file`+`line` must point at it |
| `sec_dig` | hand the SAME item another bounded round |
| `sec_reopen` | withdraw a clearance: the guard does not actually hold |
| `sec_update` | correct a finding instead of recording a duplicate; on an `S-` id it changes `requires` / `priority` / `title`, or links an existing located finding with `findingId` to mark that surface examined |
| `sec_verify` | run ONE command against a finding, with its `expect` stated first |
| `sec_observe` | write down a **fact** the code showed you (not a finding) — `file:line`, or `files` for a module/build |
| `sec_recall` | search what the run has established: observations, findings AND clearances |
| `sec_show` | open one record in full — the brief truncates at **12** findings and **12** clearances |
| `sec_escalate` | ask for MORE rounds on ONE item, with a reason — granted, clamped at +12 |

`sec_observe` / `sec_recall` / `sec_show` are the **read side**. Without them the brief was the only
channel and had to truncate, and a truncated record with no way back is a lost record: a round would
re-read a file somebody had already cleared. The brief can now stay small, because nothing has to be
carried in it.

### Asking for more rounds — `sec_escalate`

Every depth budget used to be a constant, so the only party that had READ THE CODE could change the
order (`priority`) and the reason (`deepen`) but never the amount. That is the wrong place for the
judgement:

```text
sec_escalate id=F-0008 rounds=5 reason="守卫只读 query，处理器读 body，只差一跳就能认证前触发"
```

- **granted and clamped**: +12 rounds per item, however many times you ask;
- **the reason is required** (20+ chars) and must say what is LEFT — "it is important" is refused;
- the response always states the **effective** budget, because a model that asked for 40 and got 12
  must know it got 12;
- an escalated finding is **exempt from the depth ratio** (3 in a row / half of the last 10), because
  that ratio exists to stop an UNASKED-FOR depth run from starving breadth;
- the reason is recorded as an observation, so the grant is auditable in the record.

### A COMBINE round — the pair is a slot, not a paragraph

The contract says "各自独立成立的漏洞并列不算一条链". That is a rule, and a rule a busy round can skip. So
one round every six is spent on it, with three things the analyze brief cannot give: the **full**
findings list (that one truncates at 12), **what each finding offers** derived mechanically from its
class (写文件 / 读文件 / 出网·触内网 / 跨过一道访问控制 / 一个凭据 / 执行代码), and the three questions
that separate a chain from a coincidence (does A's product feed B, where is the gap, does the START
still hold).

A pass that concludes "these do not combine" is a result: record it with `sec_observe` and the round
is not empty. One that writes nothing counts against the plateau.

### Dependencies — the order of an audit is not its enumeration order

```text
sec_surface(title="有没有入口跳过守卫？", requires=["S-0001"], ...)
```

`S-0001` means: do not hand this item a round until `S-0001` is **cleared**. On a real finding the
decisive question was "does the guard read the same parameter the handler does?" — four other
questions rested on that premise and could not be answered before it, and a flat list made them
parallel.

- the bar is `cleared`, not `examined` — an item that produced a finding has not answered anything;
- a **cycle is refused at write time**, because a cycle never unblocks and would look like an item
  merely waiting its turn;
- `requires=[]` **clears** the list — a list that cannot be emptied cannot be corrected;
- no deadlock by construction: the graph is a DAG, so while any item is open there is always one
  whose prerequisites are satisfied.

## The /loopsec sweep contract — what counts as its RCE result

For a `/loopsec` sweep, the objective is a DIRECTION. A model reading it literally hunts one unauthenticated entry into one
sink, and the result that matters here is usually a **chain**. So the acceptance bar rides along with
every brief: **full text in the first recon round**, then a six-line digest on every round after —
because a page of rules repeated forty times is wallpaper.

```text
.pi-loopsec/runs/<run>/contract.md     # seeded once, editable per target, and what gets injected
```

The six clauses: **起点** (no session / password / token — and if a hop needs a credential, GETTING it
must also be doable unauthenticated), **路径** (unbounded hops; database, cron, queue, file, template,
log consumer, subprocess, third-party component — middleware is not the end), **组合** (each hop must
be driven by the previous hop's product; parallel bugs are not a chain), **终点** (arbitrary command
execution under any service account — file read only, blind injection only, a fixed command only, or
DB superuser only **do not count**), **基线** (fingerprint the target version; when source and target
disagree, the diff wins), **纪律** (every claim gives the whole chain; a "maybe" hop is marked
[假设]; verification prefers read-only, and anything that writes records how to roll back).

IT IS ENFORCED, not just printed. Two finding fields make the bar checkable:

| field | why it is a closed vocabulary |
|---|---|
| `impact` | the report **counts** "reached the bar"; free text would turn that count into a grep. `rce-arbitrary / rce-via-component / rce-scheduled` reach it; `file-read / blind-injection / fixed-command / db-superuser / …` explicitly do not. An unknown value is **recorded with a warning**, never refused — the artifact matters more than the label |
| `assumptions` | hops marked [假设]. A finding with assumptions **cannot** be counted as reaching the bar until each hop is verified |

The `/loopsec` report's header states it and counts: `**达到【终点】: 1/3** 条发现`, plus how many are excluded by
assumptions and how many have no `impact` at all.

`/goalsec` uses the operator's objective as its acceptance bar. Its brief carries general chain and evidence discipline, and its report counts declared goals instead of applying this fixed RCE bar. It does not seed or inject `contract.md`.

## /goalsec — an autonomous researcher with a finish line

```text
/loopsec "<objective>"     sweep until the plateau. No finish line of its own.
/goalsec start "<objective>" [maxRounds=0] [plateau=12]
/goalsec                   show the selected goal run's status
/goalsec ls | use <name>    list or select a goal run
/goalsec pause [n] | resume [n] | stop [reason] | report
/goalsec config allowCommandProbes=true|false  control the dedicated sec_verify tool
```

`start` requires an objective. `maxRounds=0` leaves the run uncapped. Use `resume` to continue an existing goal run. `stop` updates the selected run and regenerates its report.

A goal run has **no fixed pipeline**. `/loopsec` works recon → surface → analyze because a sweep has no
better way to start; a researcher does, so a goal run's rounds are `research`: the model reads its own memory
(recon, the surface, the findings, the exclusions — whatever it recorded), decides what is worth knowing next,
and uses `sec_surface` / `sec_clear` / `sec_observe` as the question requires. During an active `/goalsec` round, the extension does not block Pi tools: the model can use bash, write/edit, MCP and other installed extension tools that Pi exposes. Pi's own tool availability and permissions still apply. `allowCommandProbes` controls only the dedicated `sec_verify` tool; it does not control Pi's other tools. `sec_verify` executes the model's command in the audited project under the current user, subject to its configured bounds. Existing `goalVerificationMode` entries in old settings files are ignored. Two bounded
things still outrank it: a **breakthrough** (`pursue` — one step from the finish line), and a
**combine** triggered by new findings or linked code facts. Open candidate chains are continued even when
`activeThread` was omitted; the most evidence-backed open line is selected first.

The declaration carries the full goal criteria. The first work round keeps full research guidance but uses a compact goal and constraint digest; later rounds also shorten repeated tool and safety reminders. They keep the current direction, open questions, active chain evidence and a few pending source candidates. A validated handoff supplies a concrete next-round task card; without one, the brief uses the active thread, recent source records or research memory. A proposal to close the goal is deferred while audit scope remains pending. Older notes and full records remain available through `sec_research`, `sec_recall`, and `sec_show`.

Research briefs now surface a few registered but unreviewed S-ids and their locations. `sec_research` is the durable audit memory; Pi's `todo` remains optional. `/goalsec status` shows the loaded plugin revision when available, current model, child RPC availability, open surface count, the last explicit provider error and whether `SEC-REPORT.md` is stale. Reports carry a run-local `SEC-REPORT.meta.json` freshness record. `/goalsec report` rebuilds an outdated report from the selected run's current records.

Goal-mode automatic pursuit now prioritizes a finding with the requested terminal impact. A high-severity intermediate capability does not preempt sink research merely because it has a blocker; it can be pursued when anchored in an existing target-impact chain or explicitly marked `deepen=true`. Goal pursuit sends one evidence-specific question instead of the full `MOVE 0–4` playbook; the general `/loopsec` sweep retains that playbook. Goal status names pending pursuit and combination work alongside scope gaps.

After `sec_finding` or `sec_update` changes a finding, the tool reports whether it passes a goal's source and path checks. For the nearest unproven chain it names the remaining gaps and shows the actual source line at the claimed path start, so a wrong line number can be fixed during the same round.

The outcome is chosen by the operator. For example, `确认 SSRF 是否可控地访问内部服务` can declare `impact="ssrf"`; `利用已发现的 SSRF 达到 RCE` declares an RCE outcome with `via=["ssrf"]`. Prior run findings relevant to the objective appear as startup leads. The new run must recheck their source and conditions and record them again before using them in `chainOf`. Any stable lowercase impact slug can be used for other vulnerability classes.

```text
sec_research                                   READ the memory
sec_research update={                         WRITE where you got to
  direction: "token 的生成与校验不一致"
  why:       "失败分支继续往下走，而校验只比对长度"
  next:      "追 token 的生成点到校验点"
  handoff:   {status: "unresolved", summary: "已定位失败分支，token 的校验语义仍未证实",
              evidenceIds: ["O-0001"], missing: ["token 的生成点"],
              nextTask: "追 token 的生成点到校验点"}
  open:      ["失败分支的 session 赋值是否可达"]
  model:     ["入口 POST /login → AuthController.login()"]
  ruledOut:  [{ text: "JWT kid 注入", reason: "本项目不用 JWT" }]
  coverage:  [{ axis: "entry", status: "assessed", evidenceIds: ["O-0001"], note: "入口已核对" }]
  threads:   [{ id: "T-0001", hypothesis: "入口可达执行点", status: "open",
                evidenceIds: ["O-0001"],
                hops: [{ from: "POST /login", to: "AuthController", status: "supported",
                         evidenceIds: ["O-0001"], note: "路由调用处理器" }],
                missing: ["认证边界"], next: "读取 auth.py" }]
  activeThread: "T-0001"
}
```

`open` and `model` **replace** their lists; `coverage` and `threads` **upsert** by axis or ID; `ruledOut` **appends**. Each assessed coverage axis needs its own recorded, locatable evidence ID. An active thread must be parked or closed with a reason before switching away from it.
`handoff` is an optional judgement from an active work round, with located evidence IDs and one next task. `advanced` and `refuted` require at least one evidence record created in that round. The extension fingerprints cited source files and uses this handoff only in the immediately following round. If source changes, the next task is to recheck the evidence. A handoff never proves a goal or resets the progress plateau by itself; an open active thread still takes priority over a general next task.
At the start of the next ordinary model round, the task card shows a recommendation plus at most two evidence-related alternatives. The model may confirm the direction or choose a different one, then records `direction`, `why`, and `next` with `sec_research`. Switching away from an open candidate chain requires parking or closing it with a reason. This uses the same model turn; no extra planning call is made.
Candidate threads can record directed `hops` as supported, missing or refuted. Supported and refuted hops cite the evidence that established their status; a thread with a missing hop remains open or parked and keeps the audit scope unresolved.
The memory reaches the next round's brief, so a round can *disagree with an earlier judgement* instead of
repeating it. Round 1 of a goal run still **declares** its goals, and the rules are ARTEX's (`agent/goals.go`),
kept close because they took a rewrite to get right:

Editing `direction`, `why`, or `next` preserves continuity but does not reset the progress plateau. A new
finding, observation, surface, or change to evidence-linked coverage/chain state does. If a goal run reaches
its plateau, it pauses for review and can be resumed; the pause is not a verdict about the codebase.
After the recorded source scope is reviewed, four consecutive research rounds on the same direction without any of those auditable changes pause early,
even when the general plateau is larger. While source scope remains unreviewed, only the general plateau can pause an unproductive run. The pause names the nearest unproven chain and open scope gaps;
`resume` clears this short idle streak for a fresh attempt.

> **A goal is a final verifiable result.** NOT goals: information gathering, reconnaissance,
> endpoint scanning; vulnerability analysis and verification processes; attack steps and
> exploitation means; result verification steps — none of those can be checked as done.

```text
sec_goal text="找到一条从无认证入口到任意命令执行的完整链" impact="rce-arbitrary" preAuth=true
sec_goal text="沿已发现的 SSRF 找到命令执行链"           impact="rce-arbitrary" via=["ssrf"]
sec_goal text="确认可控请求触达内部服务"                impact="ssrf"
sec_goal text="认证前拿到管理员权限"                     impact="auth-bypass" preAuth=true
sec_goal abandon=G-0002 reason="这个应用没有管理员角色，权限模型只有 user 一种"
sec_goal inconclusive=G-0001 reason="入口、认证、数据流和终点均已核对，源码仍无法证明配置写入后的触发关系"
```

Use `inconclusive` when actionable source review is finished but available evidence neither proves the result nor proves it impossible. If the remaining scope is reviewable, the run finishes as **unproven** (`0/1` if no goal matched). If only known tool blind spots remain, the result is recorded as unproven and the run **pauses** for manual review or another language adapter. Unreviewed entry, flow, sink, and source candidates cannot be skipped. `abandon` means the objective is shown unreachable;
`block` pauses for a specific input only the operator can provide.

For an objective such as `公网可达下，挖掘认证前/认证绕过 RCE 链子`, the RCE goal retains the public-entry requirement and accepts either a direct pre-auth path or a recorded bypass leading to the sink. A bypass finding alone cannot replace the RCE outcome. `公网可达下` is a **static audit premise** by default: source evidence must establish the route, authentication boundary and complete chain, but a live host and deployment baseline are not prerequisites. This does not claim that a real deployment is exploitable. Use `sec_goal exposureMode="verified"` or explicitly ask for a real deployment to require deployment and version evidence.

### Language coverage

The source scanner and path verifier use one language registry in `extensions/loop-sec/languageRegistry.ts`.
It records which file types can produce **candidates** and which have independently checked entry,
call, local-flow and terminal rules. A report lists the languages actually scanned and labels each
as `limited hop checks` or `candidate scan only`. Candidate-only files keep the audit scope open;
their matches cannot silently complete an entry-to-sink path.

| Language | Current independently checked forms |
|---|---|
| Python | Decorated routes, narrow imports/calls and local flow |
| PHP/Laravel | Simple route-to-controller references and local flow; an unconditional literal `require_once __DIR__` can bind a direct global function or constructed class method across files; exact `session_start()` plus one `$_SESSION` key can bind a write to a later read |
| JavaScript/TypeScript, C/C++ | Existing narrow direct calls, routes where recognized, and local flow |
| Go | Direct `net/http` handler registration, same-package direct calls, local flow, and executed `exec.Command(...).Run/Start/Output/CombinedOutput` or `http.Get` |
| Java | Controller mapping, typed direct calls, local flow, and fully qualified `java.lang.Runtime.exec` or connected `java.net.URL` I/O |
| C# | Direct Minimal API routes with `AllowAnonymous`, same-file calls, local flow, and fully qualified `System.Diagnostics.Process.Start` or `System.Net.Http.HttpClient.GetAsync` |
| Kotlin | Spring controller mapping and direct calls; parsed http4k route closures and directly bound request-field assignments, local calls, `Runtime.exec`, `File.writeText`, and JDBC `Statement.execute` in checked forms |
| Ruby | Simple Sinatra routes; parsed Rails route-to-controller binding, class-method calls with a request-controlled condition, `Marshal.load`, actual file writes, and shell calls inside a yielding local wrapper |
| Rust | Direct and local-module axum routes, local flow, parsed multi-line `Command::new("sh").arg("-c").arg(format!(...)).output()` chains, and awaited `reqwest::get` |
| Scala, Vue | Candidate scanning; path hops remain unverified |

These are deliberately bounded source checks. Kotlin, Ruby and Rust use a shared Tree-sitter syntax layer for the listed forms; syntax parsing does not provide complete symbol binding or framework-wide authorization models. For example, a Go `exec.Command` object without execution and a Java `URL.openConnection()`
without I/O remain unverified. Built-in terminal rules recognize narrow RCE, SSRF, file-write, directly returned file-read content,
deserialization, raw SQL execution, JavaScript DOM XSS, Python lxml XXE, and a Python authentication-failure branch that still grants admin state. These checks establish a source-level effect under the named conditions; deployment controls, browser policy and broader exploitability remain separate questions. A constructor or query builder alone is not treated as an
effect, and even an executed SQL call does not establish injection without data-flow evidence. Ruby filters,
Rust layers, ambiguous bindings and guards remain unknown. Parsed Rails route edges also need a separate authentication check before a pre-auth goal can close. A live goal with an impact that has no independent terminal rule remains open; a labeled path alone cannot establish that effect. Add a language by declaring its extensions and checks in the registry
and implementing the `VerificationAdapter` interface in `structuredAdapters.ts`; the central path
evaluator and report then use it without changing the goal contract. Unsupported constructs remain
research leads. After actionable source review, `sec_goal inconclusive=...` records an unproven outcome; known tool blind spots keep the run paused instead of marking the audit complete.

For a direct pre-auth goal, every language now needs an independent anonymous-entry check in addition to route registration. Java and Kotlin Spring paths require a unique registered `SecurityFilterChain` that explicitly permits the mapped path, without an earlier restriction or unresolved custom filter. `@PermitAll` alone does not establish HTTP access. Kotlin http4k additionally supports a single production source file whose `routes` handler is directly served without a recognized filter. Python supports a same-file Flask `app` binding and direct decorator without extra decorators or recognized project-level middleware; other Python framework assembly remains unknown. JavaScript/TypeScript Express paths support a single source file with an explicitly instantiated Express `app`, one direct handler and no recognized middleware registration. Ruby Sinatra and single-file Rust paths still use their narrow no-filter check. Rails routes require controller and inherited callback binding; unresolved callbacks stay unknown. Multi-file Axum supports a single `main.rs` Router chain served without recognized layers. Other forms, including cross-file Express assembly, remain unknown until their wiring is checked. These checks do not establish live deployment reachability.

### The check is computed, not claimed

There is no "prove the goal" tool. ARTEX has `prove_goal` and guards it fail-closed (a fact
proves a goal only when verified and observed); this goes one step further and has nothing to
call — the model records **findings**, and whether a goal is met is computed from their own
fields on every tick:

| clause | why |
|---|---|
| `impact` matches | a goal of command execution is not met by a file read |
| independently checked source-to-result `path` | every live goal finding needs a checked attacker-input source and at least two located steps; each adjacent transition needs a `toNext` record with `status=supported`, an exact carrier, and different evidence IDs anchored at its two ends. Supported source forms include checked HTTP route registration, Flask request fields and bounded browser URL-hash handling; an arbitrary function parameter alone is not accepted. The verifier checks direct calls, narrow local flows, simple PHP/Laravel routes, and limited Node file and nextTick handoffs with exact product, consumer and trigger evidence. A file write may now reach an imported reader in another JS/TS file when the import, callback, literal path, and read operation all match. The received value must match the next hop's carrier |
| `via` chain matches | intermediate components must occur in order, have independently checked effects, and pass their produced capability to the next step. Bounded rules currently cover Node file-write-to-read handoffs and Python `requests.get(...).text` or `pickle.loads(...)` results assigned to a variable consumed by the next call. Other products remain open until a producer-to-consumer rule checks them |
| `preAuth` matches | a post-auth RCE is not a pre-auth RCE |
| public entry and auth path | a public objective needs a located path; a bypass path needs an independently verified bypass effect and a later terminal component. A narrow Python failed-auth-to-admin-grant rule exists; its output still needs a separately verified handoff before it can close a bypass-to-RCE chain |
| no `assumptions` | the contract's 纪律: a chain resting on a `[假设]` hop is not a conclusion |
| no `blockers` | a gated finding is a **near miss** — the gate is what prevents reaching it |
| `count` met | a goal asking for two is not met by one |
| `requireReproduced` | only when the goal itself asked for proof (its text says 复现 / PoC) |

It is **recomputed**, so withdrawing a finding un-settles its goal; only `abandoned` is read,
because giving up is a decision the record cannot contradict. Goal acceptance checks source coordinates and
transition evidence. Missing or refuted transitions leave the goal open; earlier records with only two located
lines remain leads until updated. The source verifier currently recognizes simple direct calls in C-family,
Python and JS/TS source, plus direct two-argument JS/TS route registrations and narrow same-function assignment/use flows. It checks a caller parameter,
the call target and argument, the callee parameter's use, and the bounded terminal operations listed above. Unsupported terminal categories stay open. It masks
comments and strings, checks cross-file imports or declarations, and leaves unproven guards unresolved.
Bounded Node file write/read and `process.nextTick` handoffs can verify storage or deferred edges. The file consumer may be in another JS/TS module when directly imported and scheduled by name. A narrow PHP session rule verifies one literal key written and later read with `session_start()` in both files; it does not independently prove reuse of the same HTTP session, authentication bypass, or code execution. Python response-body and deserialized-object return values have narrow handoff rules. A file-read goal additionally needs the read content directly returned by a verified Flask route handler; an internal read whose result is discarded stays open. Other callbacks, later requests, cross-service transitions, indirect calls, returned values and other forms remain unverified and
do not satisfy the goal automatically. Live goal evaluation requires the audited project root; without it the
goal remains open. All goal scopes recheck cited project files and line numbers; assessed coverage axes also carry whole-file source fingerprints so guard or configuration changes reopen them. Goals with `exposureMode="verified"`
also check deployment and baseline references. This is an auditable evidence trail, not automatic proof that
the described value really flows between functions.

A matching finding is a milestone. Completion also requires the goal audit's entry, authentication, data-flow and sink coverage to be accounted for with locatable records; irrelevant authentication boundaries may be excluded with evidence, and only a verified-exposure goal adds deployment and version-baseline coverage. Scope status distinguishes pending review, reviewed tracked scope, and known tool blind spots. Coverage citations through observations, findings, and surfaces are stamped against their source; changed files and older unstamped coverage must be rechecked with fresh evidence. Unsupported source languages or truncated scans pause the run after actionable review rather than counting as complete. A `blocked` coverage axis counts as a tool blind spot only when no source file has independent path checks and its evidence points into a file without those checks; it cannot waive review of other code. A blocked goal does not pause the run while source candidates, open surfaces, threads or high-value leads remain.

For goal runs, a bounded source scan independently lists likely entry registrations and sinks relevant to the declared impacts and required intermediate capabilities. It recognizes common route and sink forms in several languages and records how many source files and lines it scanned, plus unsupported files, source-like files in unsupported languages, excluded paths, oversized source files, and unreadable directories. A file or line budget hit, oversized source file, unreadable directory, or known unsupported language is a tool blind spot; it prevents a fully reviewed status. The brief shows each pending candidate's coordinate and matching line. A candidate closes only after `sec_observe` records its exact `file`, `line`, `candidateKind=entry|sink`, `candidateDisposition=reachable|guarded|irrelevant`, and a reason in `text`; `unknown` remains open. `guarded` and `irrelevant` additionally require `candidateBasis` pointing to the decisive guard, configuration, or scope line. The candidate file and every cited basis file are fingerprinted; any change reopens review, including changes around the original line. A generic observation, surface, or finding at the same line no longer closes it.

These matches are review prompts, not vulnerability findings. The scan recognizes bounded http4k and Rails route registrations and flags common dynamic `app[method](...)` or `registerRoute(...)` forms for review; those forms are not automatically accepted as proven attacker input. It excludes tests, specs, fixtures, examples and shipped code-fix snippets, and counts the excluded paths in its scope report. It rebuilds the candidate inventory when source is checked so edits in the same session are visible. Browser request calls are not treated as server-side SSRF candidates; migration SQL calls are not considered RCE bridge obligations. Distant capability-graph ancestors and requests in likely browser code remain optional exploratory leads rather than mandatory per-line review. It can still miss unfamiliar frameworks, generated routes, other languages, configuration-driven entrypoints, indirect calls, and deployment differences. The report distinguishes a reached goal from the scope assessed and does not claim exhaustive coverage of all source code.

For RCE and other goals, a bounded capability graph also proposes intermediate review candidates such as SSRF, file write, authentication bypass, deserialization and template interpretation. Each possible conversion states the condition that must be checked; it never proves an edge or satisfies a goal by itself. Pending bridge candidates carry their capability slug and appear in the goal brief with priority based on distance to the target and already recorded findings.

### Constraints — extracted first, injected above everything

```text
sec_constraint kind=deny  text="不得对目标数据库执行写操作"
sec_constraint kind=allow text="只测 /admin 和 /api 两个前缀"
```

Self-contained with a concrete target — a boundary written as "只允许测试当前目标" gets a warning,
because a round later nobody knows what "current" was. They are injected at the top of every brief
and printed in the report, so a declared boundary can win against "chase one more entry surface".

### Stopping

| outcome | meaning |
|---|---|
| `complete` | every goal has been settled. The tally distinguishes goals met from goals abandoned |
| `paused` | the run is waiting for the operator, or paused by a run control or budget |
| `stopped` (operator) | the operator ended the run. The report records the stated reason |
| `stopped` (plateau) | **failed** to reach them: `plateau … — 0/3 目标达成, the rest were not reached` |

An empty goal list is **not** settled: that is the declaration round, and completing there would
finish the run before it said what it was for.

## The command

```text
/loopsec "<objective>" [maxRounds=0] [plateau=8] [focus=a,b]   # STARTS A NEW RUN
/loopsec ls                     # every run, and how far each got
/loopsec use <name>             # point your next command at one run
/loopsec status | pause [n] | resume [n] | stop | next
/loopsec tree | log | report | note <text> | context <text> | notes
/loopsec deep <F-id> [maxRounds] [说明…] | deep status | deep end
/loopsec dismiss | show | help
```

An objective that is GIVEN starts a new run; a bare `/loopsec` continues the run your
commands point at.

## Several runs at once

Every run lives in its own directory, named from the objective:

```text
.pi-loopsec/
  runs/
    sec001-挖掘认证前漏洞/    tree.jsonl  SEC-REPORT.md  recon.md  settings.json
    sec002-文件读取利用/      tree.jsonl  SEC-REPORT.md  recon.md  settings.json
  active.json                 which run your COMMANDS mean, and which a ROUND is working
```

They run **side by side**, not one at a time: starting a second run does not pause the
first, and `deep` is just another run rather than a takeover.

One conversation, so the rounds are interleaved: each settle settles whatever round was in
flight and gives the next one to the **least-recently-advanced** run. That rule is
self-correcting — a run that just took three rounds sinks to the back without anybody
counting turns, and a run you resume after an hour comes back to the front.

`active.json` holds **two** claims, and the split is what makes this work without touching
a single tool:

* **turn** — written when a brief is sent, released when the round settles. This is how a
  `sec_finding` called during that turn lands in the right run's log; the tools only see
  `ctx.cwd`, and they resolve this.
* **current** — what **you** mean when you type `report`, `status`, `note`. `use` sets it.

A pre-`runs/` project (one directory, no claim) still resolves with no pointer at all.

`focus=a,b` is a PREFERENCE, not a filter: it REORDERS the work list (an item whose
`categories` match is assigned before one enumerated earlier), and a finding found
outside them is still recorded.

## A DEEP run — one finding, its own folder

A sweep gives a finding three rounds (`pursuitRounds`) and then never returns it.
When that is not enough:

```text
/loopsec deep F-0008               # work ONE finding, in .pi-loopsec/runs/<name>/
/loopsec deep F-0008 30             # with a round cap
/loopsec deep F-0008 重点关注绕过     # with the operator's own steer
/loopsec deep status               # sub-questions, new findings, budget
/loopsec deep end                  # hand the project back to the sweep
```

A deep run is not a sweep with a bigger budget. Its work list is **SUB-QUESTIONS** —
"which parameter does the guard read, and which does the handler read?" — because the
round after the seed has to produce the *next* question. Repeating the same playbook
for twenty rounds is what the sweep already did for three.

- The run you came FROM is **not paused** — the whole point is that it keeps going. `deep end`
  stops the deep run itself (so it stops taking scheduler turns) and leaves everything else alone.
- `deep <F-id>` on a finding that already has a run **REOPENS** it — round, sub-questions and
  findings kept, and resumed if it had stopped. `deep <F-id> <n>` raises a reached round cap in
  the same act.
- Both directions refuse while a round is **in flight**: the tools resolve the active run when
  they are *called*, so switching either way would write that turn into the wrong log. Use
  `/loopsec cancel` to clear it.
- `deep end` also releases a **half-built** run (pointer set, no run state — the crash window),
  because otherwise the project can only be recovered by deleting a file by hand.
- A trailing sentence is the operator's **steer** (`/loopsec deep F-0008 重点关注绕过`).
  `maxRounds`, if given, must come FIRST — the rest of the line is your words, verbatim.
  The steer is a DIRECTION, not a conclusion: the seed tells the run that if the axis turns
  out wrong it must say so ("按 X 方向查了，不成立，因为 …") rather than shape the finding
  to match it. Steer later with `/loopsec context <text>`.
- The seed is assembled **mechanically** from the parent finding's own fields. Nothing
  the parent did not record can appear in it.
- There is **no recon phase**: the run was opened FROM a finding, not from a map.
- A round **in flight** blocks `deep`: the tools resolve the active run when they are
  called, so switching mid-round would write that turn into the deep log.
- Settings **layer**: `runs/<run>/settings.json` overrides `.pi-loopsec/settings.json`, which
  overrides the user layer, key by key — so `allowCommandProbes` is inherited rather than lost.

## Probes: ON by default

`sec_verify` runs ONE shell command per finding — **the command the model wrote** — inside the
audited project, as you. That is the only thing here that touches anything outside the source tree.
It is **ON by default** (300s timeout, 20k output cap), because the difference between "I read the
sink" and "I made it fire" is the whole product.

Nothing to configure on a fresh project. What is left is the opt-out, for a target where a PoC has
side effects — a live service, a shared database:

```text
/loopsec config allowCommandProbes=false        # this project only
```

Turning it off does not stop the model from running anything (it has its own shell); it stops the
AUDIT LOOP from doing it unattended and from recording the result as verification. Every finding
then closes with `_未经验证：无等级 · 无证伪 · 无对抗复核_` and the overview says the report is
entirely static claims.

To change the defaults for every project at once (this is optional now):

```text
/loopsec config --global allowCommandProbes=true commandTimeoutMs=300000 maxOutputChars=20000
```

### A failing provider PAUSES, it does not STOP

Pi's `turn_end` event exposes an explicit model error when the provider supplies one. `/goalsec` records a redacted error summary for that round and pauses immediately, so repeated provider failures do not consume more audit rounds. A turn with no tool call and no explicit error still has an unknown cause: quota, connectivity, interruption and model behavior cannot be distinguished from that signal alone.

After `pauseOnSilentRounds` (default **3**, 0 disables) consecutive silent rounds the run is **paused**, with a reason naming the likely causes and pointing at `resume`. It is checked BEFORE the plateau, because when both are due the environment is the likelier explanation and the one you can act on.

```text
3 轮连续没有任何工具调用 —— 可能是模型额度用尽、网络/供应商故障，或者会话被中断。
这只说明最近 3 轮没有工具调用，不否定此前已记录的分析，也不能据此判断目标是否存在漏洞；运行被 PAUSE 而不是 STOP。
修好之后 /loopsec resume 会从第 3 轮继续。
```

`resume` clears the streak, so a fixed key does not re-pause on the next tick.

### Mutation needs its OWN consent

`allowCommandProbes` says this project may be probed. It does not say a probe may **change** something,
and the model writing the command cannot tell whether the target holds real data. So commands matching
`DELETE / DROP / TRUNCATE / UPDATE / INSERT / ALTER / GRANT / rm / rmdir / mv / shutdown / mkfs / dd`
are refused unless `allowDestructiveProbes=true` (default **false**).

The guard is tuned toward letting the audit READ: a leading read-only tool (`rg`, `grep`, `find`,
`awk`, `sed`, `cat`, `jq`, …) makes the rest of the line data, not instructions, so
`rg -n 'DELETE FROM' src/` still runs. It is a guard against a slip, not a sandbox — `find . -delete`
leads with `find` and gets through.

### Probe output is REDACTED, best-effort

A probe's output routinely carries the target's own credentials. Values after
`password|passwd|pwd|secret|token|api_key|apikey|access_key|private_key|SSHPASS` (= or :),
`Authorization: Bearer <jwt>` and bare JWTs are replaced with `***` before the extension stores the
recorded output or passive tool trace. Pi's own session log can still contain the original tool command.
Redaction is best-effort everywhere, including in the report, because a
blob with no key in front of it is not caught, and `SecVerification.redacted` records that something
was replaced so a reader does not assume those are the exact bytes.

### Three verdicts, not two

| verdict | meaning |
|---|---|
| `reproduced` | the run matched the expectation stated before it |
| `disconfirmed` | the run finished and contradicted it |
| **`inconclusive`** | the run **cannot speak to the finding**: it timed out, it was killed, or a declared precondition did not hold |

`sec_verify` takes `precondition` ("a valid session cookie", "the service is up on 8080") and
`preconditionHeld`. Declaring one and reporting `false` is how the model says "I could not test it" —
the alternative was recording "the service was down" as evidence the finding is wrong, and then saying
a vulnerability does not hold on the strength of a run that never tested it.

The checks run in that order: precondition first (a run without its session says nothing whatever the
exit code), then "did not finish", then the expectation. The verdict is **recomputed on read** — a log
that claims `inconclusive` beside an exit code that plainly reproduced is not trusted.

Layers, lowest priority first — a project file still overrides the user one, so a target that must
not be probed says so locally:

```text
~/.pi-loopsec/settings.json                        # every project (PI_LOOPSC_HOME overrides the dir)
<project>/.pi-loopsec/settings.json                # this project
<project>/.pi-loopsec/runs/<run>/settings.json     # this run
```

`/loopsec config` prints **where** `allowCommandProbes` came from, so a consent inherited from the
user layer is never silent — a gate nobody can locate is indistinguishable from no gate.

The command itself is bounded (timeout + output cap from settings) and must have its `expect`
stated BEFORE the run; `confirmed` is computed from the exit code and output, never from the
model's opinion of what the output means.

## State — `.pi-loopsec/`

| file | what it is |
|---|---|
| `tree.jsonl` | append-only event log; state is a fold over it |
| `SEC-REPORT.md` | the deliverable, regenerated every round |
| `SEC-FINDINGS.md` | the per-round journal |
| `OPERATOR.md` | a mirror of what the operator told the run |
| `settings.json` | optional; see the table below |
| `active.json` | `{current, turn}` — which run your commands mean, and which run the in-flight round is working |
| `runs/<name>/` | one directory per run: its own `tree.jsonl`, `SEC-REPORT.md`, `recon.md`, `settings.json` |
| `recon.md` | the recon note mirrored for re-reading (or a deep run's seed) |
| `contract.md` | the `/loopsec` sweep acceptance bar injected into its briefs — editable per target |
| `turn.lock/` | one round at a time across PROCESSES (an atomic `mkdir`; `owner.json` names the pid) |
| `deep/<F-id>/` | a deep run's own `tree.jsonl`, `SEC-REPORT.md`, `recon.md`, `settings.json` |

### Settings that matter

| setting | default | what it changes |
|---|---|---|
| `allowCommandProbes` | **true** | may a probe RUN at all (300s / 20k bounds) |
| `allowDestructiveProbes` | **false** | may a probe MUTATE (DELETE / DROP / rm / …) |
| `pursuitRounds` | 3 | depth rounds per finding, before `sec_escalate` can add more |
| `reconRounds` | 2 | recon sections before the surface phase |
| `surfaceRounds` | 2 | enumeration rounds before the first analysis; **0** disables the phase (list only when empty) |
| `coverageEveryRounds` | 5 | how often the project walk runs |
| `pauseOnSilentRounds` | 3 | silent rounds (no tool call at all) before the run PAUSES; 0 disables |
| `lockTtlMs` | 1800000 | how long a round lock survives a dead process |
| `commandTimeoutMs` | 300000 | per-probe time budget |
| `maxOutputChars` | 20000 | per-probe output cap (after redaction) |
| `maxFilesScanned` | 4000 | the coverage walk budget |
| `reportLanguage` / `fenceLanguage` | zh / c | the report |
| `focus` | none | reorders the work list; never filters a finding |

**One ROUND in flight, many runs live — across PROCESSES too.** The eight tools resolve `active.json`'s turn claim, so
the round being worked determines where its writes go. That is why several runs can advance in rotation
without any of them knowing that the others exist.

A round lock (an atomic `mkdir`) makes that hold across windows: a second pi window on the same project
SKIPS its turn rather than interleaving. `lockTtlMs` (default 30 min) only matters for an owner that
cannot be asked — a **dead** owner is detected by pid liveness and taken over in milliseconds, so closing
a window mid-round does not leave the project locked. Re-entering the lock refreshes its timestamp, so a
long-running window is never taken for stale.

**exFAT-safe:** only `appendFileSync` and `writeFileSync`. No rename, no link, no
held descriptor. A torn last line is repaired, never silently swallowed.

A pre-existing sec project whose state still sits in `.pi-hypothesis/` migrates by
renaming the directory — the log format did not change. A project that ran the old
hypothesis modes keeps its `.pi-hypothesis/` untouched and unread.

## Performance — what a round costs

Two things dominated a long run and both are bounded now.

**The coverage walk** reads the project tree (up to `maxFilesScanned`, 4000 by default) to find
directories nothing has cited. Its output goes only into the report — the model never sees it and no
decision reads it. On a 3000-file project a fresh walk is **~1.2s**; it now runs every
`coverageEveryRounds` rounds (default **5**) and the report prints which round the figure is from.
`/loopsec report` always walks: an operator asking for the report wants the number now.

**The log fold** re-read and re-parsed the whole append-only log on every `loadSec` call, and a round
calls it three to four times. It is memoised on the log's `(size, mtime)` — an append changes the size,
so the memo cannot serve stale state — measured at **5.8ms → 2.1ms** per load on a 600-event log. Every
caller gets its own arrays, so one caller's `push` cannot corrupt the cache.

If a run feels slow on a large target, raise `coverageEveryRounds` before anything else:

```text
/loopsec config coverageEveryRounds=20
```

## The report

Grouped by severity, worst first. Each finding renders as six parts, in the order
a hunter reads them:

````markdown
### 1. F-0001 · 高危 · rce

> 认证前代理内部 objectstore：任意方法/头部/请求体转发并完整回显

`src/app/proxy.py:88` · 认证：认证前可达 · 第 3 轮 · 攻击面 S-0001

**怎么打**   → fenced PoC, manual request first
**调用链**   → fenced numbered path, one file:line per hop
**链子分析** → fenced sink→source reasoning
**物证**     → fenced excerpt at the sink
````

The caveat LEADS the report: no verification tier, no falsification attempt, no
challenge round. The one enforced guarantee is that every finding carries an
artifact you can open and check. A run that recorded nothing is stated as such —
a report that invents findings to look productive is worse than an empty one.

**A directory with no finding is not "clean", it is UNREAD**, and the report says
which subtrees were never touched.

## Design rules

- **A finding is a coordinate plus an artifact.** No artifact, no finding — the
  store drops one written without it, so a hand-edited log cannot put a bare
  claim back.
- **"Examined and guarded" is a RESULT.** It is the only evidence that a part of
  the project was looked at and found sound; clearing an item requires naming the
  guard, and a clearance can be reopened.
- **The executor suggests; the model decides.** Nothing in this extension grades
  severity, infers impact, or assumes reachability.
- **No model-generated summaries in the report.** Every line is derived from the
  recorded state; the model's words are quoted verbatim.
- **Domain knowledge lives in the extension, not a skill file** — the per-class
  ladders are questions, never conclusions.
- **The plugin SCHEDULES; the model decides.** What the loop controls: which item is next (rank, then
  `focus`, then `priority`), when depth outranks the plan, when a combine pass is due, the totals
  (plateau, round cap, +12 escalation). What the model controls: what is worth deepening (`deepen`),
  what should be looked at first (`priority`), how many rounds a breakthrough needs (`sec_escalate`),
  and every conclusion. A cap that decides the model's judgement is a bug; a cap that bounds one lead
  from starving the run is not.
- **A refusal must never destroy evidence.** A wrong `impact` word, a clearance with no line, a
  dependency naming a missing item — each of those is a WARNING that keeps the record, not a refusal
  that drops it. The one hard refusal left is "no artifact": that is what the mode is.
- **Absence is stated, never implied.** "No gates recorded" is not "no gates needed"; "not measured"
  is not "fully covered"; "not falsified" is not "correct".

## Removed: the hypothesis modes

`/goal`, `/loop`, `/hypothesis` and the eleven `hypothesis_*` tools once shared
this extension. Their code — the scheduler, the tree, the combination passes, the
`.md` report, the verify probes — is gone; the loop kinds stay in the type only
so an old log still folds and its loop still renders in status. Findings you
intended to act on were the reason the modes existed; if that need returns, the
git history has the whole tree.
