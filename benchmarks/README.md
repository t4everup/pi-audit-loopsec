# Real-project source-check benchmark

`real-projects.json` pins two upstream repositories and labels a small set of source locations. Juice Shop supplies known SSRF and server-side evaluation paths plus a response-to-file-write step. Express supplies a production framework with two route-looking expressions in a comment and an error string. The Express case is **negative for the labeled expressions and target sink scan only**; it makes no claim that every Express version or dependency is free of vulnerabilities.

Clone the repositories and check out the exact revisions in `real-projects.json`. Then run:

```sh
npm run benchmark:real -- juice-shop=/absolute/path/to/juice-shop express=/absolute/path/to/express
```

The runner checks the revisions, scans each tree five times, reports the median scan time, and checks the labeled source sites and function pairs. `candidateRecall` is the number of labeled relevant sites found. `candidateReviewNoise` counts labeled irrelevant sites that still appear as *review prompts*; it is not a vulnerability-report false-positive rate. `chainMisses` counts known connections left unverified by the conservative direct-call checker. `chainMisconnections` counts unrelated function pairs incorrectly marked supported. The corpus is deliberately small, so its ratios are a regression signal, not a general accuracy estimate. `modelAuditMs: null` means a complete model-driven `/goalsec` run was not timed by this source-check runner.

The following measurements used the same pinned checkouts on one machine. The baseline implementation is commit `2ff267a`.

| Project | Version | Relevant sites found | Irrelevant sites prompted | Connected pairs missed | Unrelated pairs misconnected | All review candidates | Median source scan |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Juice Shop | baseline | 2/3 | 3/3 | 1/1 | 0/1 | 568 | 56.20 ms |
| Juice Shop | updated | 3/3 | 3/3 | 1/1 | 0/1 | 148 | 97.46 ms |
| Express | baseline | 0/0 | 2/2 | 0/0 | 0/0 | 22 | 2.72 ms |
| Express | updated | 0/0 | 0/2 | 0/0 | 0/0 | 18 | 3.90 ms |

The added file-write candidate accounts for the improved recall. Excluding Juice Shop's shipped code-fix snippets removes 337 irrelevant application candidates; the remaining reduction comes from masking comments, strings and method names such as `RegExp.exec`. The remaining connected-pair miss is Juice Shop's Express route, which passes through upload middleware and an async wrapper. This should remain unresolved until wrapper semantics are independently checked; treating it as a direct call would risk a false chain. Source scan time rose because the scanner now masks comments and strings and evaluates intermediate capability patterns.

Two **bounded pilot runs** used `free01/gpt-6-sol`, the current extension, static verification, and only read/search plus `sec_*` tools. Express used two rounds and took 82.28 s: zero findings, three observations, goal open. Juice Shop used four rounds and took 346.92 s: one located, authenticated SSRF-to-file-write intermediate finding, eight observations, RCE goal open. The Juice Shop report explicitly kept the possible file-write-to-execution step unproven. Both commands ended at the imposed round limit; their snapshots still showed `running` because final-round settlement did not apply the cap. That state bug is fixed in the updated extension and covered by a regression test. These runs do not measure complete audit time or whole-project recall. The source-check runner leaves `modelAuditMs` null for that reason. A broader corpus and completed runs are needed before reporting vulnerability precision or general miss rates.
