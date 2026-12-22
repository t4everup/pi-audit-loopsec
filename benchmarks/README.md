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

A three-round static pilot on [`fixtures/handoff-flask/app.py`](fixtures/handoff-flask/app.py) with `free01/gpt-6-sol` took 402.77 s. Round 1 was silent, round 2 declared the goal, and round 3 was the only research round. It submitted one handoff with four located evidence IDs (`1/1` research rounds). The run paused at the explicit `maxRounds=3` cap with goal `0/1` and five scope items pending; this is not a completed audit. The handoff proposed closing the conclusion early. The task-card guard now defers that proposal and instead asks for the still-pending `app.py:5` entry review. One tiny run cannot establish general handoff quality, but it revealed a concrete premature-closure proposal and supplied a repeatable check for it.
