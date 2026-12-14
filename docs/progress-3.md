# Historical regression experiments

This report describes the retired fixture runner and an earlier arithmetic
experiment. See [the current evaluation](libc-evaluation.md) for the current
per-function design and measurements.

The prototype now has two experiments. One checks the existing fixed suite
across historical musl revisions. The other measures scheduling and detection
on small arithmetic functions with known answers. The former commands have been retired.

## Historical changes

Each comparison uses the parent and child of a musl commit and the same local
glibc 2.38 worker. Both sides passed the existing policy for all 18 fixtures
(14 matches and four expected differences). Normalized results were unchanged.
The audit checks that merging newly computed rows with unaffected parent rows
reproduces the full child output. It ignores raw crypt errno as the checker does.

| musl commit | Selection | Full worker | Selection plus selective worker |
| --- | --- | ---: | ---: |
| 5ce37379, header cleanup | Both APIs, conservative fallback | 16.0 ms | 19.5 ms |
| 99d5098a, Blowfish prefix support | crypt, cold analysis | 16.5 ms | 409.4 ms |
| 99d5098a, repeated audit | crypt, warm analysis | 14.8 ms | 77.8 ms |

These are individual observations excluding builds and initial baseline creation.
Clang dependency lists cover a small explicit inventory of translation units.
The analysis uses both revisions and falls back to both groups on unknown
changes or missing dependency information. Cache keys include revision,
analysis and build scripts, Clang version, source list and generated headers.
The archives are assumed immutable. The reference snapshot is shared within a
run. Skipping six inexpensive numeric fixtures did not offset analysis time.
The SHA fixtures do not exercise the changed Blowfish behavior. Neither commit
has a labelled regression in these fixtures, so they give no recall estimate.

## Controlled comparison

The three APIs compute a capped score, a bucket, and parity for a single byte.
The before implementation, candidate and independent reference are compiled
with AFL++ native instrumentation and UBSan. The three changes are an
equivalent parity rewrite, an incorrect cap affecting score and bucket, and
a parity error at 10. A separate exhaustive test checks the affected API sets
over all 256 values. Defect labels are used for scoring only.

The selector compares function source ranges from Clang ASTs and takes the
transitive closure of callers in both versions. Unsupported directives,
indirect calls and unknown callees trigger full selection. This analysis is
limited to the bundled single-file examples. Cache keys include source and
tool versions for graphs, plus the reference object digest, driver, flags,
API mask and exact bytes for replay results. AFL++ executes all three versions
on each new byte. Exit 86 records a functional disagreement. The evaluator
replays the saved queue and disagreements and records the observed values.
Previously failing inputs are retained for future runs. Failing seeds are
scored in replay and omitted from AFL++ startup.

In a fresh run with seed 42, full and incremental policies started with bytes
0, 1 and 255. Each policy received one second of AFL++ time per change.

| Policy | API selections across changes | AFL++ executions | Check time | Detected API regressions | Missed | False alarms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Full | 9 | 10,970 | 3.163 s | 3 | 0 | 0 |
| Incremental | 4 | 10,839 | 3.283 s | 3 | 0 | 0 |

Each policy detected both injected defects. Time includes selection, replay,
AFL++ startup and execution, and output checking. It excludes shared compilation.
Policies ran in table order and shared caches, so later policies could benefit
from earlier work. Fixed time budgets, a single trial and three small interfaces
limit interpretation. There is no measured speedup or detection advantage.
The historical audit and arithmetic campaigns remain separate from the existing
strtol coverage runner. These results do not establish general incremental
selection or detection rates for arbitrary library changes.
