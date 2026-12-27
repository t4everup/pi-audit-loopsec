# Real-project source-check benchmark

`real-projects.json` pins eight upstream repositories and labels source locations. Juice Shop and Express cover JavaScript/TypeScript. For Kotlin, Ruby and Rust there is one repository with intentional vulnerable code and one with labeled negative controls. A negative label applies to the cited site or function pair only; it does not claim that a repository or its dependencies are vulnerability-free.

Clone the repositories and check out the exact revisions in `real-projects.json`. Then run:

```sh
npm run benchmark:real -- juice-shop=/absolute/path/to/juice-shop express=/absolute/path/to/express \
  kotlin-http4k-webgoat=/absolute/path/to/http4k-webgoat kotlin-spring-guide=/absolute/path/to/gs-spring-boot \
  ruby-railsgoat=/absolute/path/to/railsgoat ruby-sinatra=/absolute/path/to/sinatra \
  rust-axum-vuln-lab=/absolute/path/to/axum_vuln_lab rust-web-example=/absolute/path/to/rust-web-example
```

Run `npm run benchmark:real:check -- project-id=/absolute/path/...` with the same path overrides to fail if the Kotlin, Ruby or Rust labeled recall, connected edge, unrelated edge, terminal effect, anonymous entry, or negative checks regress. The check covers the six language projects; the separately documented Juice Shop wrapper edge is still open.

The runner checks each revision, scans each tree five times, reports the median scan time, and checks labeled sites, chain edges, terminal operations and anonymous entries. `candidateRecall` counts labeled relevant sites found. `candidateReviewNoise` counts labeled irrelevant sites still shown as *review prompts*; it is not a vulnerability-report false-positive rate. `chainMisses` counts known connections left unverified. `chainMisconnections` counts unrelated pairs incorrectly marked supported. `terminalMisses` counts labeled effect sites left unknown; `terminalOverclaims` counts creation-only or safe sites marked as effects. `anonymousMisses` and `anonymousOverclaims` measure the bounded project-level auth rule. `verificationMs` is the wall time for labeled checks. The corpus is small and intentionally selected, so these ratios are regression signals, not general accuracy estimates. `modelAuditMs: null` means a complete model-driven `/goalsec` run was not timed.

Revision 5 also checks the broad-audit `scopePlan` against four pinned Kotlin/Rust positive and negative repositories. The [recorded result](results/real-scope.json) found all seven requested vulnerability-class axes and the expected module in each; across the eight source-check projects, labeled candidate recall was 17/17, known connected edges left unknown were 1/8, and unrelated pairs marked supported were 0/6. This validates the inventory and narrow rules on these sites, not whole-project vulnerability recall. The new PHP cross-file and session forms have focused positive and negative unit fixtures; a pinned, reviewed real PHP pair is still needed.

A [bounded model pilot](results/kotlin-http4k-pilot.json) on the pinned Kotlin http4k project ran four rounds and paused at a 10-minute wall budget (603.679 s observed in its audit log). It recorded an RCE lead but the goal remained `0/1`, with four scope items pending; `completeAuditMs` is therefore null. The pilot used an intermediate extension digest before the final fix for binding a request-field assignment to its http4k route. The final rule is covered by a source-level positive and guarded negative test, but this pilot is **not** a same-revision completed model benchmark. Do not infer whole-project recall or complete audit time from it.

The Kotlin case includes an http4k route closure; the Ruby case includes a Rails model call and a decoded `Marshal.load`; the Rust case includes both `sh -c` and a fixed `ping` variant. These stress framework wrappers, expression flow, and multi-line calls. The safe controls include a Spring greeting controller, Sinatra framework source, and a Rust `sqlx::query` constructed from a fixed string with bind parameters. The SQL query builder is expected to stay unknown as a terminal effect until an execution is located.

The following source-check measurements used the pinned snapshots on one machine after adding bounded project-level auth checks and route candidates. Timings vary by machine and run; the full model audit time remains unmeasured.

| Project | Sites found | Review noise | Chain misses / wrong links | Effect misses / overclaims | Anonymous misses / overclaims | Candidates | Median scan |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Juice Shop | 3/3 | 3/3 | 1/1 / 0/1 | 0/0 / 0/0 | 0/0 / 0/0 | 153 | 102.21 ms |
| Express | 0/0 | 0/2 | 0/0 / 0/0 | 0/0 / 0/0 | 0/0 / 0/0 | 18 | 3.97 ms |
| Kotlin http4k WebGoat | 6/6 | 0/0 | 0/3 / 0/2 | 0/3 / 0/0 | 0/1 / 0/0 | 21 | 0.45 ms |
| Kotlin Spring guide | 1/1 | 0/1 | 0/0 / 0/0 | 0/0 / 0/0 | 0/0 / 0/1 | 4 | 0.91 ms |
| Ruby RailsGoat | 5/5 | 0/0 | 0/3 / 0/2 | 0/3 / 0/1 | 0/0 / 0/2 | 43 | 18.82 ms |
| Ruby Sinatra | 0/0 | 0/2 | 0/0 / 0/0 | 0/0 / 0/0 | 0/0 / 0/0 | 13 | 10.18 ms |
| Rust Axum lab | 2/2 | 1/1 | 0/1 / 0/1 | 0/1 / 0/1 | 0/1 / 0/0 | 46 | 1.67 ms |
| Rust web example | 0/0 | 1/1 | 0/0 / 0/0 | 0/0 / 0/1 | 0/0 / 0/0 | 73 | 4.66 ms |

The labeled Kotlin, Ruby and Rust connected edges and effects now pass with no unrelated edge or effect overclaim in this corpus. This is a bounded source-check result, not evidence of whole-project vulnerability recall. Candidate hits remain review prompts. Juice Shop's upload middleware and async wrapper edge remains unverified; the checker does not infer it from adjacent candidates.

The following measurements used the same pinned checkouts on one machine. The baseline implementation is commit `2ff267a`.

| Project | Version | Relevant sites found | Irrelevant sites prompted | Connected pairs missed | Unrelated pairs misconnected | All review candidates | Median source scan |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Juice Shop | baseline | 2/3 | 3/3 | 1/1 | 0/1 | 568 | 56.20 ms |
| Juice Shop | updated | 3/3 | 3/3 | 1/1 | 0/1 | 148 | 97.46 ms |
| Express | baseline | 0/0 | 2/2 | 0/0 | 0/0 | 22 | 2.72 ms |
| Express | updated | 0/0 | 0/2 | 0/0 | 0/0 | 18 | 3.90 ms |

The added file-write candidate accounts for the improved recall. Excluding Juice Shop's shipped code-fix snippets removes 337 irrelevant application candidates; the remaining reduction comes from masking comments, strings and method names such as `RegExp.exec`. The remaining connected-pair miss is Juice Shop's Express route, which passes through upload middleware and an async wrapper. This should remain unresolved until wrapper semantics are independently checked; treating it as a direct call would risk a false chain. Source scan time rose because the scanner now masks comments and strings and evaluates intermediate capability patterns.

Two **bounded pilot runs** used `free01/gpt-6-sol`, an earlier extension revision, static verification, and only read/search plus `sec_*` tools. Express used two rounds and took 82.28 s: zero findings, three observations, goal open. Juice Shop used four rounds and took 346.92 s: one located, authenticated SSRF-to-file-write intermediate finding, eight observations, RCE goal open. The Juice Shop report explicitly kept the possible file-write-to-execution step unproven. Both commands ended at the imposed round limit; their snapshots still showed `running` because final-round settlement did not apply the cap. That state bug is fixed in the updated extension and covered by a regression test. These runs do not measure complete audit time or whole-project recall. The source-check runner leaves `modelAuditMs` null for that reason. A broader corpus and completed runs are needed before reporting vulnerability precision or general miss rates.

## Goal handoff pilot

Run `npm run benchmark:handoff -- /absolute/project/root [run-name]` against an existing `.pi-loopsec` goal run. The evaluator reads its append-only log and reports research rounds, handoff submissions, cited evidence, current source freshness, the next recorded round kind, goal tally, scope status, observed wall and active time, and the task card a paused run would receive on resume. It keeps `completeAuditMs` null for a paused run. These metrics measure adoption and continuity; judging whether the model chose the *right* security question still needs labeled cases or manual review.

For a small fully reviewed project, pass `--label=/absolute/path/label.json` to score goal-matched terminal sites, unexpected goal claims, and explicitly labeled impossible links. Missing sites count as false negatives only after the run reaches `complete`; a paused run keeps them unknown. The source fixtures are [`goal-positive`](fixtures/goal-positive) and [`goal-negative`](fixtures/goal-negative); their answer keys live separately in [`labels`](labels). Copy only a source fixture into a fresh temporary directory, then run `npm run benchmark:goal-audit -- /absolute/copy 'audit objective' [model] [maxRounds] [timeoutMs]`. Never copy a label into the audited directory: it would give the model the expected answer. This RPC driver keeps Pi alive across extension-generated rounds, supplies exact tool names (required by the installed Pi release), and reports elapsed time and settled status. Labels for these tiny projects measure the full audited fixture; the eight pinned external repositories above remain source-check benchmarks, so their figures must not be presented as complete model-audit precision or recall.

A three-round static pilot on [`fixtures/handoff-flask/app.py`](fixtures/handoff-flask/app.py) with `free01/gpt-6-sol` took 402.77 s. Round 1 was silent, round 2 declared the goal, and round 3 was the only research round. It submitted one handoff with four located evidence IDs (`1/1` research rounds). The run paused at the explicit `maxRounds=3` cap with goal `0/1` and five scope items pending; this is not a completed audit. The handoff proposed closing the conclusion early. The task-card guard now defers that proposal and instead asks for the still-pending `app.py:5` entry review. One tiny run cannot establish general handoff quality, but it revealed a concrete premature-closure proposal and supplied a repeatable check for it.

## Labeled end-to-end fixtures

The following two **model-driven full-fixture runs** used `free01/gpt-6-sol`, static verification, the same extension source digest `036a97d8bbb60151`, and only `app.py` in each audited directory. The answer keys stayed outside those directories in [`labels`](labels). Both runs reached `complete`, reviewed every scope item, and had no malformed log lines.

For a local environment integration run, set `GOALSEC_BENCH_FULL_ENV=1` when invoking `benchmark:goal-audit`. This omits the isolated runner's `--no-extensions` and fixed `--tools` list so Pi loads its configured packages, skills and tools. Use a clean writable copy of the target with prior audit reports, `.pi-loopsec`, recon notes, PoCs and labels removed. The result JSON marks `fullEnvironment: true`; a capped or paused run is a pilot, not a whole-project accuracy measurement.

Set `GOALSEC_BENCH_MAX_ROUND_MS`, `GOALSEC_BENCH_MAX_ROUND_TOKENS`, or `GOALSEC_BENCH_MAX_ROUND_TOOL_CALLS` to positive values for optional per-round limits in a pilot. A wall-clock timeout terminates Pi, pauses the run, clears the in-flight claim and regenerates the report before emitting the result JSON. This prevents an incomplete pilot from remaining marked as running.

| Fixture | Rounds | Active audit time | Expected terminal sites matched | Accepted false goal findings | Explicitly labeled wrong links accepted |
|---|---:|---:|---:|---:|---:|
| [RCE positive](fixtures/goal-positive/app.py) ([result](results/goal-positive.json)) | 3 | 443.558 s | 1/1 (`app.py:9`) | 0 | 0/1 |
| [RCE negative](fixtures/goal-negative/app.py) ([result](results/goal-negative.json)) | 3 | 287.920 s | 0/0 | 0 | 0/0 |

The positive path was source-checked from `app.py:8` request binding to `app.py:9` shell execution; its final combination round rejected an unrelated extra chain. The negative route passed `key` only into a fixed dictionary lookup and ended with the RCE goal unmet. Research handoffs were submitted in all research rounds (`1/1` positive, `2/2` negative). An earlier trial copied `label.json` into the audited project and was invalidated because the model could see the answer key; those numbers are excluded here. One tiny positive and one tiny negative do not establish general vulnerability precision, recall or timing. The eight pinned external repositories remain source-check controls; the current run found 17/17 labeled candidate sites, left 1/8 known connected edges unverified, and accepted 0/6 labeled unrelated edges. Full model-driven runs on reviewed real projects remain a separate evaluation task.
