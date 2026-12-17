# Per-function differential evaluation

## Three-function demonstration

We chose three functions with high coverage in the earlier 12-function audit.
This is a proof of concept on that subset. All runs used musl 122d67f8 and
glibc 36f2487f, with musl 04e18b61 as the historical baseline.

| Function | Full pool | Calls with early stopping | Batches used | musl branches | glibc branches |
|---|---:|---:|---:|---:|---:|
| strlen | 47 | 12 | 3 | 8/8 | 14/14 |
| strspn | 48 | 28 | 7 | 12/12 | 20/20 |
| strcspn | 48 | 32 | 8 | 10/10 | 18/18 |
| Total | 143 | 72 | 18 | 30/30 | 52/52 |

The full pool, a common eight-batch cap (95 comparisons) and per-function
early stopping all reached the same measured branches with zero differences.
The early-stop run used 49.7% fewer comparisons than the full pool. Each
shortened trace matched the corresponding prefix of the full run. Only the
generic C units contribute to coverage. The result gives no guarantee about
untested inputs, assembly implementations or other functions.

## Online string batch selection

The string runner covers strlen, strnlen, strcmp, strncmp, memcmp, strchr,
strrchr, memchr, strstr, strspn, strcspn and strpbrk. It uses 12 finite
batches per function and never mutates inputs. Each batch contains up to
four distinct calls after removing duplicate argument tuples. Strings are
NUL-terminated and memory lengths fit the 96-byte zero-padded arrays.

The first four batches sample short strings, words, repeated text and phrases.
The next batch comes from the family whose last batch added the most branches,
summing the two independent counts. Ties favor fewer past batches and then
declaration order. For memcmp the first repeated-text batch added 12 glibc
branches and zero musl branches. It earned the fifth slot. An exhaustive
schedule changes only order. At five batches the priority changes membership.

Each batch starts fresh processes. GCC gcov counts branches in the generic C
implementation unit for each API, including memrchr for the strrchr wrapper.
These percentages exclude optimized assembly and other library dependencies.
Private symbols isolate the measured calls from profiling and startup.
Each side checks the profiled results against calls to its installed static
library. The original musl revision supplies baseline outputs only. Comparisons
use sign for ordering, offsets or null for searches, and exact lengths.
Branch IDs are local to a function, library and build.

The 12-job audit used musl 04e18b61 to 122d67f8 and glibc 36f2487f.
Clangd and object references selected strstr from the changed strstr and
memmem units. The full and incremental strstr traces matched exactly.

| Scope | Calls compared | musl branches | glibc branches | Differences |
|---|---:|---:|---:|---:|
| Full, 12 batches | 571 | 153/164 | 225/420 | 0 |
| Incremental, 12 batches | 48 | 73/84 | 33/104 | 0 |
| Full, 5 batches | 236 | 143/164 | 181/420 | 0 |
| Incremental, 5 batches | 20 | 65/84 | 27/104 | 0 |

Standalone wall times include process startup, worker compilation, execution
and reporting. Both historical libc installs already existed. Execution
includes collecting gcov reports and comparing native outputs.

| Policy | Runs | Analysis (s) | Execution (s) | End to end (s) |
|---|---:|---:|---:|---:|
| Full | 3, median | — | 0.270 | 1.424 |
| Incremental, refreshed analysis | 1 | 0.700 | 0.074 | 1.550 |
| Incremental, cached analysis | 3, median | 0.009 | 0.081 | 0.903 |

Refreshed dependency analysis outweighed the execution savings on this small
pool. Cached timings assume reuse of the same revision pair. This optimization
commit produced no behavioral differences, so it cannot measure recall for
regressions. The two coverage denominators differ by scope and library.

## What was compared

Each job names one function. The runner compiles the same indexed input table
for each implementation and compares records for the same function and index.
Each observation uses a fresh process, a private directory, UTC and the C locale.
Initialization and cleanup helpers do not count as extra targets.

On the pinned Linux x86-64 builds, 739 functions had 2,473 indexed examples.
The symbol inventory contained 1,456 shared lowercase-leading function names
from the installed libc, libm, libcrypt, libresolv, librt and libpthread static
archives. The resulting 50.8% names ratio includes aliases. It says nothing
about the fraction of branches reached. The previous fixture counts included
single-library extensions and grouped assertions and cannot be compared with
these measurements.

These libc inputs are finite conformance examples. Only the separate byte
arithmetic experiment evaluates per-function coverage-directed mutation
across three versions. The existing strtol runner has its own two-worker
coverage experiments.

## Output comparison

The primary comparison uses exact equality of serialized observations.
For numeric returns the records contain values, for searches they contain
offsets, and for conversions they also capture input consumption and ERANGE
where relevant. Buffers can contribute output bytes. Process-specific addresses
and opaque handles are represented by properties such as nullness or identity.
Some outputs are therefore intentionally normalized before serialization.

The secondary comparison interprets sign-only ordering, nonzero predicates and
the success convention of fputs. Math components use an experimental tolerance
of 2e-6 for single precision and 2e-13 otherwise, multiplied by the largest
of 1 and the two absolute values. This tolerance is a reporting choice.
The exact result remains available. Neither a difference nor agreement
identifies which implementation is correct.

| Pinned musl 1.2.5 and glibc 2.38 | Equal | Different |
| --- | ---: | ---: |
| Serialized observations | 2,238 | 235 |
| After secondary comparison | 2,458 | 15 |

Eight secondary differences involved the long-double complex functions catanl
and catanhl. Seven involved the four posix_spawnattr scheduling policy and
parameter getters and setters. The musl calls returned ENOSYS and glibc
returned success. No worker failed. The 235 rows are input observations, not
235 separate bugs. The command reports differences with exit code 1.

Serial and parallel output rows were identical after excluding timings.
One execution of the same workload took 2.177 s with one job and 0.398 s
with 12 jobs (5.47x). These times cover worker execution, scheduling and
comparison. They exclude compilation, reporting and branch accounting.

## Coverage

A separate GCC gcov replay checked the six strtol examples against their
original outputs. It counted a branch outcome once when its execution count
was positive. Each build has its own denominator.

| Implementation objects | Taken | Total | Fraction |
| --- | ---: | ---: | ---: |
| musl strtol.o and intscan.o | 52 | 104 | 50.0% |
| glibc strtol.o and strtol_l.o | 45 | 110 | 40.9% |

These optimized translation units can include inlined code and paths shared
with other entry points. Counts are specific to this compiler and build.
The other registered functions have no measured branch denominator. The
separate trace-PC transition counts cannot substitute for branch coverage.
No run established complete coverage.

## Musl history

The parent 4724793f96b163e95cb15e1b7374ff2b0434ed15 and child
b928c7234f62c35a9b4927586ff4c3cbf6e513b5 were compared against the same
glibc reference. The runner derives the change classification from the
observations without a commit-specific expected result.

Clangd identified wmemcmp in both revisions. The selector also follows
undefined-symbol references back through compiled objects to include callers
and aliases. The union selected wmemcmp, wcsstr and wcswcs (10 inputs).
The full run executed 739 functions (2,473 inputs). The audit found no
omitted changes. The two resolved exact differences were both in wmemcmp.

| Input | Parent | Child | Reference | Interpretation |
| --- | ---: | ---: | ---: | --- |
| WCHAR_MIN vs WCHAR_MAX | 1 | -1 | -1 | Corrected ordering |
| First two characters of ABC vs abc | -32 | -1 | -1 | Same ordering |

| Audit | Analysis | Selected execution | Full execution |
| --- | ---: | ---: | ---: |
| Recomputed analysis and all three observations | 729.80 ms | 26.58 ms | 570.61 ms |
| Cached analysis, parent and reference | 6.22 ms | 20.75 ms | 190.87 ms |

The audit runs selected work first, incurring pool startup. In a separate
incremental-only run with those caches the selection took 6.48 ms and the
selected execution took 9.86 ms. Total time including setup was 175 ms.
Reusing an identical pair is a favorable case. New source changes can require
fresh analysis, which cost more than full execution here.

Non-C changes, uncertain definitions and empty selections fall back to the
requested scope. Object-level analysis can overselect and can miss dynamic
dependencies. The full audit is the default for historical comparisons.
The reported sample is one historical fix. It cannot establish a general
detection rate or speedup.

## History matrix

Run `hist-20261216-211453`, reproduced with
`python3 -B scripts/evaluate-history.py --manifest experiments/history.json`
(manifest SHA-256 in the report). The compact evidence is in
[experiments/evidence/hist-20261216-211453.md](../experiments/evidence/hist-20261216-211453.md)
and `.json`; the full report, raw rows, corpora and command log stay under
`build/history/hist-20261216-211453/`. Machine: AMD Ryzen 5 5600X, 12 usable
CPUs, 32 GB, GCC 16.2.1, 12 jobs, glibc 36f2487f. The run was accepted:
no contract gaps, no incomplete runs, every finding replayed on all three
workers outside the timed windows and every labeled expectation held.

Two denominators are kept apart. The fixture audit covers all 739 catalog
APIs and 2,473 examples (older revisions exclude functions they do not
export; each pair lists them with reasons). Mutation campaigns cover only the
16 adapter APIs; fixture-only APIs are never counted as fuzzed.

| Pair (parent → child) | Label | Selected adapters | Fixture changes | Fuzz changes (3 seeds, both policies) |
| --- | --- | --- | --- | --- |
| 4724793f → b928c723 wmemcmp | known fix | wmemcmp, wcsstr, wcswcs | wmemcmp | wmemcmp resolved |
| 786fda87 → 809ff8cf strtol base 1 | known fix | strtol | none | strtol resolved |
| b287cd74 → 086542fb shgetc | caller impact | strtol (via `__intscan`) | none | none |
| 04e18b61 → 122d67f8 strstr | control | strstr | none | none |
| b67d56c7 → c53e9b23 strstr comment | control | strstr | none | none |
| 8cd738bb → 4d0a8217 memmove aliasing | fallback | all 16 (unit not compiled on x86-64) | none | none |
| 6be76895 → 725e17ed header | fallback | all 16 (header change) | none | none |
| 4486c579 → 593caa45 strstr overflow | unlabeled | strstr | none | none |

Fixed-count campaigns used 10,000 inputs per API with seeds 42, 43 and 44.
On every shared API the full and incremental runs produced identical ordered
input and outcome digests, and no full run found a change outside the
selection (0 confirmed misses, 0 skipped changes, 0 false alarms on labeled
pairs). Two distinct changes were found. The wmemcmp fix produced about
1,100 triggering inputs per seed; a separate `magnitude-only` key counts
inputs whose sign stayed the same while the musl magnitude changed (for
example −32 → −1), which are not ordering changes. The strtol base-1 fix was
found by every campaign (199 triggering inputs per seed) although no fixture
example uses base 1. The fixed-time campaigns (1 s per API) found the same
two changes; overshoot stayed below 6 ms per API.

`pthread_mutexattr_getprotocol` fails identically (status 3) in both old
revisions of two pairs; the audit reports it as an unresolved execution error
in a skipped function, not as a change.

Timings are medians of five repeats with alternating policy order. Each
repeat starts from its own cache snapshot. Measured time is analysis plus
campaign execution; end-to-end time adds worker preparation and process
startup.

| Pair | Cache | Full measured (s) | Incremental measured (s) | Paired speedup median [min, max] | End-to-end full / incr. (s) |
| --- | --- | ---: | ---: | --- | --- |
| wmemcmp | cold | 1.574 | 1.432 | 1.10 [1.09, 1.13] | 11.45 / 11.21 |
| wmemcmp | reuse | 1.639 | 1.427 | 1.14 [1.10, 1.43] | 5.79 / 5.58 |
| wmemcmp | warm | 1.597 | 0.747 | 2.14 [2.12, 2.34] | 2.04 / 1.19 |
| strstr shift | warm | 1.822 | 0.722 | 2.52 [2.50, 2.53] | 2.27 / 1.17 |
| memmove fallback | warm | 1.851 | 1.884 | 0.99 [0.97, 1.02] | 2.32 / 2.34 |

Cold means an empty worker cache and fresh dependency analysis; reuse keeps
the parent and glibc objects but rebuilds the child and recomputes analysis;
warm reuses everything for an identical pair. The roughly 0.7 s dependency
analysis dominates the incremental cost unless it is cached, so the cold and
reuse gains are small and fallbacks are as slow as the full run. Worker
preparation (5-10 s cold) is outside the measured window. All timings apply
to this machine and workload; eight pairs cannot establish a general
detection rate or speedup.

Earlier fixture-only results in the previous section remain as historical
context. They include the case where fresh analysis cost more than full
execution. The former presentation figures of 43 min 10 s and 41.8 s had no
recorded raw run and have been replaced by the measurements above.

## Controlled arithmetic experiment

The independent byte experiment uses Clang SanitizerCoverage and UBSan.
With three jobs, seed 42, a fresh corpus and 10,000 inputs per function,
the full policy made 90,000 comparisons across three candidate changes.
The selected policy made 40,000. Both detected three affected functions
from two injected calculation errors with zero misses and zero false alarms.
A separate 0.05 s budget per function yielded the same detection results.
Repeated inputs are possible in a domain of only 256 byte values. The two
policies share their timing window and their input stream. Their elapsed
times cannot establish an independent speedup.
