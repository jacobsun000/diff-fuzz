# Incremental Differential Fuzzing

The repository has a parallel libc differential runner, a standalone
coverage-guided byte arithmetic experiment and a separate strtol runner.
See the [proposal](docs/proposal.md), [pinned versions](references/README.md)
and [measured results](docs/libc-evaluation.md).

## Build

Use Linux x86-64 with GCC, GNU make, binutils, Python 3.10+, gawk, bison,
Linux development headers and Rust/Cargo. History selection uses clangd
and the musl Git history. Branch reports use GCC with freestanding gcov
serialization, gcov and gcov-tool. Local installs stay under build/.
The scripts never replace the host libc.

```sh
mkdir -p build/logs
bash scripts/build-libs.sh musl > build/logs/musl.log 2>&1
bash scripts/build-libs.sh glibc > build/logs/glibc.log 2>&1
```

## Three-function coverage demonstration

```sh
python3 -B scripts/string-suite.py --mode full --jobs 3 --stop-when-covered \
    --function strlen --function strspn --function strcspn
```

Each function stops after both generic C profiles reach all measured branches
or the batch budget runs out. Omit the flag to compare the entire pool.
See [the paired measurements](docs/libc-evaluation.md#three-function-demonstration).

## Online selection for 12 string interfaces

Run from the repository root after building the libraries. The default audit
uses musl 122d67f8 and its parent against the pinned glibc. It independently
runs full and incremental schedules and checks their shared traces.

```sh
python3 -B scripts/string-suite.py --jobs 12 --refresh-analysis
python3 -B scripts/string-suite.py --mode full --batches 5
python3 -B scripts/string-suite.py --mode incremental --history 122d67f8^ 122d67f8
python3 -B scripts/string-suite.py --function strlen --function strcmp --batches 6
python3 -B tests/test_string_suite.py
```

Each function has 12 predefined batches. After sampling four families, the
scheduler uses new gcov branches from both implementations to choose the
next batch. With a smaller budget this also changes which examples run.
The printed output directory contains the input tables, normalized results,
per-batch new branch IDs and timings. See [scope and measurements](docs/libc-evaluation.md#online-string-batch-selection).
This separate entry point leaves the broader interface suite unchanged.

## Libc differential comparisons

```sh
python3 scripts/libc-suite.py --list
bash scripts/compare.sh --function strlen --function strcmp
python3 scripts/libc-suite.py --module string --cases 3
python3 scripts/libc-suite.py --function sqrt --seconds 0.1
python3 scripts/libc-suite.py --jobs 12 --branches
python3 scripts/libc-suite.py --function wmemcmp --index 0 --history b928c723^ b928c723
python3 scripts/libc-suite.py --history b928c723^ b928c723 --refresh-analysis
```

The default runs all registered shared targets. Repeat --function (alias
--interface) or --module to take their union. The list shows module,
function and available input count. Each function is an independent job.
Jobs default to CPU affinity. The same C inputs are compiled into the
different workers. No target uses an expected-value smoke assertion.

For libc, --cases caps distinct predefined examples per function and
--seconds limits per-function wall time. At least one example runs. A
started comparison finishes on every side before checking the time again.
Exhaustion stops the job. Neither option duplicates inputs to fill a budget.
--index selects one zero-based input for replay.

With --history the roles are before, after and glibc. Otherwise after is
the pinned musl. The default history mode is audit. Use --mode full to
skip selection or --mode incremental to skip the full audit. Audit checks
individual records and extends differing time-limited prefixes outside the
timed phases. Extra replay rows are logged in summary.json.

Use BASELINE to point at the printed directory of a full or audited history
run. Reuse requires the same parent and reference worker checksums, matching
input identities, a valid saved digest and enough observations. For example:

```sh
python3 scripts/libc-suite.py --history b928c723^ b928c723 --mode incremental --baseline "$BASELINE"
```

Comparison rules live in `rules/libc.json`, one entry per registered API
(function, reference, compare, expected). `--rules FILE` loads another
catalog; the runner rejects duplicates, unregistered or missing functions and
any rule that disagrees with the comparator. `rules/wmemcmp-rules.json` is a
single-object rule for the recorded wmemcmp playback (`scripts/suite.py`).
Old revisions can lack newer functions; `--skip-unavailable` excludes
functions that the revision does not export and lists them with reasons.

Use trusted local revisions and immutable build trees. Worker cache keys
cover the generated source, linker script, installed headers and archives,
and compiler version. Analysis uses object references and clangd symbols
from both snapshots. Rebuild revision directories after toolchain changes.

Runs under build/suite/run-*/ contain the generated source, binaries,
inventory.json, summary.json, differences.json and per-phase result rows.
The exact field compares serialized results, and classification adds
interface-specific interpretation. An old difference can persist, disappear
or change. Exit 0 means no new exact discrepancy, 1 means a two-way difference
or new/changed three-way discrepancy, and 2 indicates an execution or audit
failure. Known cross-library differences are reported. For --branches,
the pinned strtol implementation units are replayed separately with gcov.
This is the only measured branch denominator. If the build paths or compiler
change, regenerate the instrumentation manifest with scripts/build-coverage.py.

## Coverage-guided history campaigns

`--workload fuzz` replaces the fixture examples with coverage-guided
campaigns for the 16 APIs that have validated adapters: strtol, strlen,
strnlen, strcmp, strncmp, memcmp, strchr, strrchr, memchr, strstr, strspn,
strcspn, strpbrk, wmemcmp, wcsstr and wcswcs. Other catalog APIs stay
fixture-only and are never counted as fuzzed. Fixture mode, its options and
its exit codes are unchanged.

```sh
python3 -B scripts/libc-suite.py --history 4724793f b928c723 --workload fuzz
python3 -B scripts/libc-suite.py --history 4724793f b928c723 --workload fuzz \
    --mode incremental --seed 43 --fuzz-seconds 1
python3 -B scripts/evaluate-history.py --manifest experiments/history.json
```

Each campaign runs three persistent workers (musl before, musl after, glibc)
under the same environment (`LC_ALL=C`, `TZ=UTC`, CPU, address-space and
core limits). The Rust driver `target/release/fuzz-campaign` owns
generation, mutation, feedback, replay and shrinking; Python only schedules.
Every worker links the native library function plus a trace-PC copy of the
same implementation units, renamed per API, revision and library. An input
is retained when any worker reaches a new transition. glibc's x86-64 string
functions are optimized assembly selected by ifunc; their feedback comes
from the generic C units and the report says so. Differential results
always use the native function. A worker whose instrumented copy has no
transitions, or reaches files outside the intended units, is an execution
error.

Results keep the raw outputs and a semantic view separately: ordering APIs
compare signs, and strtol compares value, consumed length and ERANGE (the
glibc endptr is unset on EINVAL; musl reports EINVAL on an empty subject).
The fuzz worker defines `_DEFAULT_SOURCE` rather than `_GNU_SOURCE`, so glibc
links the classic `strtol`; with `_GNU_SOURCE` glibc 2.38 redirects to the C23
`__isoc23_strtol`, which also accepts `0b` prefixes. The fixture worker still
uses `_GNU_SOURCE`.
A sign-preserving magnitude change between the musl revisions is reported as
`magnitude-only`, not as an ordering change. Crashes, timeouts, malformed
output and invalid inputs are counted per worker. The default `--mode audit`
runs both policies and fails if the incremental run omits a change found by
the full run or disagrees on a shared API stream.

The per-API stream depends only on `--seed`, the API name, the batch size and
the frozen corpus. `--corpus DIR` names a corpus that is read but never
written; `scripts/evaluate-history.py` freezes a copy of its persistent
store per pair, runs both policies from it and merges new inputs only after
both finish. Worker builds are cached under `build/suite/fuzz-cache` by
compiler arguments, source digests, compiler version and layout.

`scripts/evaluate-history.py` runs the matrix in `experiments/history.json`:
the fixture audit, fixed-count campaigns (10,000 inputs per API, seeds 42-44),
fixed-time campaigns (1 s per API), five timing repeats under cold, reused
and warm caches with alternating policy order, out-of-window replay and
minimization of every distinct finding, and the byte arithmetic check. It
writes `build/history/<run-id>/report.{json,md}` and a compact copy under
`experiments/evidence/`. See [the measured results](docs/libc-evaluation.md#history-matrix).

## Controlled coverage-guided differential fuzzing

See [the byte arithmetic experiment](experiments/byte_ops/README.md).
It supports exact counts, timed campaigns, per-function corpora, parallel
workers and simultaneous three-version comparisons on synthetic functions.

```sh
python3 -B experiments/byte_ops/evaluate.py --cases 10000 --jobs 3 --seed 42 --fresh
python3 -B experiments/byte_ops/evaluate.py --seconds 0.05 --jobs 3 --fresh
```

## External `strtol` cases

Put the base on the first line and the bytes to parse immediately after it.
Use one or two ASCII digits for the base (0 or 2–36), followed by LF. The
remaining bytes can be empty and can contain whitespace or newlines. NUL
bytes are rejected. Both workers receive a snapshot of the same file.

```sh
printf '10\n -17tail' > /tmp/strtol-case
bash scripts/compare.sh --strtol /tmp/strtol-case
```

The comparator checks the returned value, consumed byte count, and whether
the call reported `ERANGE`. On failure, the script prints a replay command and
keeps the original input, both workers' output, stderr, and exit statuses
under `build/results/strtol/`.

## Deterministic strtol campaigns

Build the libraries once using the instructions above, then run:

```sh
bash scripts/fuzz-strtol.sh --seed 42 --cases 10000 --max-len 1024
# Enable at most 200 shrinking attempts on the first failure:
bash scripts/fuzz-strtol.sh --seed 42 --cases 10000 --shrink 200
```

The wrapper compiles both workers once, checks static linkage, builds the Rust
runner offline, and starts the campaign. The runner has no external Rust
package dependencies. To reuse existing binaries, invoke
`target/debug/fuzz-strtol` directly. `--help` lists all options.

The first 648 cases cross 18 boundary inputs with all 36 legal bases (0 and
2–36). Cases include empty input, signs, whitespace, prefixes, signed 64-bit
limits, overflow, suffixes, and non-ASCII bytes. Remaining cases use SplitMix64
to generate digit strings, mixed ASCII, or arbitrary nonzero bytes. The same
seed, generator version, case count, and length limit produce the same sequence.
The case count includes boundary cases; a smaller count runs their prefix.
`--max-len` bounds the payload, excluding the base line, and truncates boundary
inputs too. Its maximum is 1048576 bytes; zero tests empty payloads only.

Each case uses two fresh processes with `LC_ALL=C` and `TZ=UTC`. Output is
file-backed to avoid pipe deadlocks. `--timeout-ms` defaults to 1000 per worker;
timed-out children are killed and reaped. The workers must not fork children.
The runner checks value, consumed bytes, and ERANGE, rejects invalid output or
out-of-bounds consumed offsets, and distinguishes mismatches, protocol errors,
nonzero exits, signals, timeouts, and spawn errors. Two failing workers do not
count as a match. It stops at the first failing case and exits nonzero.

Each campaign creates a unique directory under `build/results/strtol/` (override
with `--output`). Successful runs retain metadata and a summary. Failures retain
`input`, both raw TSV outputs, stderr, exit statuses, metadata, and `replay.txt`.
Metadata includes the generator and policy versions, seed, parameters, zero-based
failing case index, project revision/status, library revisions, and worker SHA-256
checksums. Run from the repository root for source revision discovery. Worker
binaries are not archived: retain the binaries matching these checksums when
exact reproduction across source changes matters.

Replay without recompiling using the printed command, for example:

```sh
target/debug/fuzz-strtol --replay build/results/strtol/run-EXAMPLE/input
```

`--workers DIR` selects an existing pair of executables named `musl` and `glibc`.
`--shrink N` uses up to N paired executions to delete payload chunks and simplify
bytes while preserving the failure category (including differing result fields
or failing worker identities). The base line is preserved. `minimized.input`
and `shrink.txt` supplement the original evidence; no global minimality is
claimed. Timeout and environment failures are not shrunk. Shrinking can take up
to approximately twice the attempt budget times the per-worker timeout.

## Validation

```sh
cargo test --offline
cargo fmt --check
cargo clippy --offline --all-targets -- -D warnings
bash -n scripts/build-libs.sh scripts/build-workers.sh scripts/compare.sh scripts/fuzz-strtol.sh scripts/fuzz-coverage.sh
python3 -B -m unittest discover -s tests
python3 -B experiments/byte_ops/test_evaluate.py
python3 scripts/check-coverage.py
bash scripts/fuzz-strtol.sh --seed 42 --cases 10000 --max-len 1024
```

Generator tests check reproducibility, seed variation, length bounds, and valid
input framing. Integration tests use controlled workers to exercise value,
offset, and ERANGE differences, malformed output, invalid offsets, crashes,
nonzero exits, timeouts, spawn errors, simultaneous failures, successful runs,
replay, and bounded shrinking. Signal tests use SIGKILL to avoid waiting
for the host core-dump handler.

The seed-42 campaign above completed with 10000 matches and no failures in
approximately 24.7 seconds on the development machine. This command performs deterministic random differential testing. The coverage
mode below adds feedback-driven exploration; neither proves equivalence.

## Library-internal coverage-guided strtol fuzzing

With the baseline libraries built, run:

```sh
bash scripts/fuzz-coverage.sh --seed 42 --cases 10000 --max-len 1024 --shrink 200
python3 scripts/check-coverage.py
```

This is a small in-repository coverage-guided engine, not a LibAFL/AFL++
integration. It uses GCC's [`-fsanitize-coverage=trace-pc`](https://gcc.gnu.org/onlinedocs/gcc/Instrumentation-Options.html)
to instrument the original library implementation objects. The scope is:

- musl: `src/stdlib/strtol.c` and `src/internal/intscan.c`, including inlined
  code from their headers.
- glibc: the x86-64/wordsize-64 `strtol.c` and `strtol_l.c` translation units,
  which include the corresponding `stdlib` implementations.

`build-coverage.py` obtains the original compiler commands from the configured
builds with make dry runs, changes their output/dependency paths, and adds debug
information and coverage instrumentation. It leaves the original archives and
objects intact. `build-workers.sh` links these replacement objects before each
original library archive into separate static, non-PIE workers under
`build/coverage/workers/`. Compiler commands and GCC version are retained in
`build/coverage/instrumentation.json` and copied into campaign records.
This workflow requires the configured source/build trees, GCC, Python 3, make,
and binutils (`nm`, `readelf`, `addr2line`), in addition to baseline prerequisites.

The worker and coverage runtime are not instrumented. The runtime enables
collection only around the external `strtol` call and records exact consecutive
callback-PC pairs, separately for each library. These are observed execution
transitions, including entry and cross-function transitions, not a full static
CFG edge count or line/branch coverage percentage. Non-instrumented callees,
assembly, other libc APIs, and unreachable paths are outside this measurement.
PC identities are only comparable for the same worker binary checksums. Each
case clears coverage; missing, malformed, empty, or overflowing coverage is a
failure. The runtime supports 4096 distinct transitions per call and the current
single-threaded, non-forking workers.

After the 648 boundary cases, 90% of scheduling choices mutate a uniformly
selected retained input; the remaining choices generate fresh random inputs.
Mutations change bases, insert/delete/replace bytes, duplicate bytes, and insert
numeric boundary tokens, while preserving the legal input protocol and size
bound. An input joins the corpus if it adds a transition to **either** library.
Musl and glibc identities are never merged. This implementation has no hit-count
buckets, comparison tracing, persistent workers, or adaptive energy scheduling.

Additional campaign artifacts:

- `coverage.tsv`: per-case origin, new transitions, cumulative transitions, and
  corpus size.
- `corpus/*.input`: coverage-increasing inputs, with both raw coverage traces.
- `musl.edges`, `glibc.edges`: aggregate transition sets.
- `musl.sources.txt`, `glibc.sources.txt`: observed PCs mapped to functions and
  source lines with `addr2line` (return PCs are adjusted to the call instruction).
- `instrumentation.json`: exact compilation commands for the instrumented units.

Reuse the built workers or import a previous corpus with:

```sh
target/debug/fuzz-strtol --coverage --workers build/coverage/workers --cases 10000
target/debug/fuzz-strtol --coverage --workers build/coverage/workers \
  --corpus build/results/strtol/run-EXAMPLE/corpus --cases 10000
```

Imported `.input` files are sorted, validated, copied into `imported/`, and
executed before boundary cases. They count toward `--cases`; choose a budget
large enough to execute all seeds and mutations. Coverage is recomputed using
the current workers rather than trusting previous PC identities. The same
binaries, seed, options, and imported inputs produce the same schedule, assuming
no timeout or other environmental failure. Failure replay commands retain
`--coverage`; original inputs, outputs, and traces remain available when shrinking.
Shrinking preserves failure categories, not coverage, and skips coverage failures.

Validation on the development machine: seed 42, 10000 cases, and maximum payload
1024 completed with no differential failures in approximately 27.9 seconds.
The corpus retained 31 inputs and observed 126 musl / 87 glibc transitions.
Boundary fixtures alone reached 125 / 83; two mutation-generated inputs added
1 / 4 transitions. There were 8405 mutation executions. This demonstrates that
feedback changes the corpus and explores beyond the initial fixtures; it does
not establish a detection-rate or performance advantage over random testing.

`check-coverage.py` compares 54 inputs per library against uninstrumented workers
and verifies that every observed callback PC maps to the intended library source
units or inline headers. Unit/integration tests cover deterministic valid
mutations, independent coverage namespaces, novelty retention, malformed traces,
and rejection of workers without instrumentation. Two 1500-case campaigns were
also checked for identical coverage curves and saved corpus bytes; corpus import
was verified by recomputing the same aggregate transition counts.
