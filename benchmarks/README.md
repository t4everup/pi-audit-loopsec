# Real-project source-check benchmark

`real-projects.json` pins eight upstream repositories and labels source locations. Juice Shop and Express cover JavaScript/TypeScript. For Kotlin, Ruby and Rust there is one repository with intentional vulnerable code and one with labeled negative controls. A negative label applies to the cited site or function pair only; it does not claim that a repository or its dependencies are vulnerability-free.

Clone the repositories and check out the exact revisions in `real-projects.json`. Then run:

```sh
npm run benchmark:real -- juice-shop=/absolute/path/to/juice-shop express=/absolute/path/to/express \
  kotlin-http4k-webgoat=/absolute/path/to/http4k-webgoat kotlin-spring-guide=/absolute/path/to/gs-spring-boot \
  ruby-railsgoat=/absolute/path/to/railsgoat ruby-sinatra=/absolute/path/to/sinatra \
  rust-axum-vuln-lab=/absolute/path/to/axum_vuln_lab rust-web-example=/absolute/path/to/rust-web-example
```

The runner checks each revision, scans each tree five times, reports the median scan time, and checks labeled sites, chain edges and terminal operations. `candidateRecall` counts labeled relevant sites found. `candidateReviewNoise` counts labeled irrelevant sites still shown as *review prompts*; it is not a vulnerability-report false-positive rate. `chainMisses` counts known connections left unverified. `chainMisconnections` counts unrelated pairs incorrectly marked supported. `terminalMisses` counts labeled effect sites left unknown; `terminalOverclaims` counts creation-only or safe sites marked as effects. `verificationMs` is the wall time for the labeled path and terminal checks. The corpus is small and intentionally selected, so these ratios are regression signals, not general accuracy estimates. `modelAuditMs: null` means a complete model-driven `/goalsec` run was not timed.

The Kotlin case includes an http4k route closure; the Ruby case includes a Rails model call and a decoded `Marshal.load`; the Rust case includes both `sh -c` and a fixed `ping` variant. These stress framework wrappers, expression flow, and multi-line calls. The safe controls include a Spring greeting controller, Sinatra framework source, and a Rust `sqlx::query` constructed from a fixed string with bind parameters. The SQL query builder is expected to stay unknown as a terminal effect until an execution is located.

The following source-check measurements used the pinned snapshots on one machine. The scanner changes in this revision recover the three Kotlin candidate sites and the Rust command and route candidates. A bounded local-module Axum binding closes the labeled Rust route pair; Kotlin and Ruby framework and expression cases remain open.

| Project | Relevant sites found | Irrelevant sites prompted | Connected pairs missed | Unrelated pairs misconnected | Effects missed | Effects overclaimed | Candidates | Median scan |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Juice Shop | 3/3 | 3/3 | 1/1 | 0/1 | 0/0 | 0/0 | 153 | 101.56 ms |
| Express | 0/0 | 0/2 | 0/0 | 0/0 | 0/0 | 0/0 | 18 | 4.08 ms |
| Kotlin http4k WebGoat | 3/3 | 0/0 | 1/1 | 0/1 | 3/3 | 0/0 | 14 | 0.36 ms |
| Kotlin Spring guide | 1/1 | 0/1 | 0/0 | 0/0 | 0/0 | 0/0 | 4 | 0.83 ms |
| Ruby RailsGoat | 3/3 | 0/0 | 1/1 | 0/1 | 3/3 | 0/1 | 19 | 18.87 ms |
| Ruby Sinatra | 0/0 | 0/2 | 0/0 | 0/0 | 0/0 | 0/0 | 86 | 17.20 ms |
| Rust Axum lab | 2/2 | 1/1 | 0/1 | 0/1 | 1/1 | 0/1 | 46 | 1.64 ms |
| Rust web example | 0/0 | 1/1 | 0/0 | 0/0 | 0/0 | 0/1 | 73 | 4.55 ms |

The measured misses point to the next binding work: Kotlin http4k route closures and JDBC calls, Ruby instance/class methods plus decoded expressions and file handles, and Rust multi-line process builders. Each needs scoped syntax and symbol binding before it may turn an unknown edge into supported. Candidate hits are only review prompts; the verifier must not infer a chain from adjacent candidates.

The following measurements used the same pinned checkouts on one machine. The baseline implementation is commit `2ff267a`.

| Project | Version | Relevant sites found | Irrelevant sites prompted | Connected pairs missed | Unrelated pairs misconnected | All review candidates | Median source scan |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Juice Shop | baseline | 2/3 | 3/3 | 1/1 | 0/1 | 568 | 56.20 ms |
| Juice Shop | updated | 3/3 | 3/3 | 1/1 | 0/1 | 148 | 97.46 ms |
| Express | baseline | 0/0 | 2/2 | 0/0 | 0/0 | 22 | 2.72 ms |
| Express | updated | 0/0 | 0/2 | 0/0 | 0/0 | 18 | 3.90 ms |

The added file-write candidate accounts for the improved recall. Excluding Juice Shop's shipped code-fix snippets removes 337 irrelevant application candidates; the remaining reduction comes from masking comments, strings and method names such as `RegExp.exec`. The remaining connected-pair miss is Juice Shop's Express route, which passes through upload middleware and an async wrapper. This should remain unresolved until wrapper semantics are independently checked; treating it as a direct call would risk a false chain. Source scan time rose because the scanner now masks comments and strings and evaluates intermediate capability patterns.

Two **bounded pilot runs** used `free01/gpt-6-sol`, the current extension, static verification, and only read/search plus `sec_*` tools. Express used two rounds and took 82.28 s: zero findings, three observations, goal open. Juice Shop used four rounds and took 346.92 s: one located, authenticated SSRF-to-file-write intermediate finding, eight observations, RCE goal open. The Juice Shop report explicitly kept the possible file-write-to-execution step unproven. Both commands ended at the imposed round limit; their snapshots still showed `running` because final-round settlement did not apply the cap. That state bug is fixed in the updated extension and covered by a regression test. These runs do not measure complete audit time or whole-project recall. The source-check runner leaves `modelAuditMs` null for that reason. A broader corpus and completed runs are needed before reporting vulnerability precision or general miss rates.
