# Incremental Differential Fuzzing

The initial prototype builds the pinned musl and glibc sources and compares
18 hard-coded cases using two statically linked C workers and a Rust checker.
See [the proposal](docs/proposal.md) and [reference versions](references/README.md).

## Build and run

The current scripts target Linux x86-64 with GCC, GNU make, binutils, Python 3,
gawk, bison, Linux development headers, and Rust/Cargo. glibc also uses standard
Unix build utilities; its configure output identifies missing prerequisites.
No Rust package dependencies are required. Run from the repository root:

```sh
mkdir -p build/logs
bash scripts/build-libs.sh musl > build/logs/musl.log 2>&1
bash scripts/build-libs.sh glibc > build/logs/glibc.log 2>&1
bash scripts/compare.sh
```

`JOBS=4` is the default build parallelism and may be overridden. Builds and
installations stay under `build/`; the host libc is not replaced. musl is built
static-only, and glibc enables its bundled libcrypt with `--enable-crypt`.
glibc uses `--disable-werror` to allow warnings from newer host compilers.

The comparison script explicitly links glibc's installed startup objects,
headers, libc archive, and libcrypt archive. Host include directories are searched
last for Linux kernel headers needed by glibc's installed headers. musl uses its installed compiler
wrapper. Link maps are saved in `build/workers/`. The script checks that neither
worker has a dynamic interpreter, fixes `LC_ALL=C` and `TZ=UTC`, and applies a
30-second timeout per worker. Worker failures, timeouts, malformed output, and
unexpected results produce a nonzero exit status.

## Hard-coded cases and comparison policy

- Six `strtol` cases: decimal, whitespace/sign plus suffix, hexadecimal, octal,
  positive overflow, and negative overflow. Each worker checks independently
  specified values and consumed offsets before the Rust checker compares them.
  `errno` is compared only for specified range errors.
- Twelve `crypt` cases: SHA-256/SHA-512, each with passwords consisting of `a`
  repeated 0, 1, 255, 256, 257, or 1024 times. Salts specify 1000 rounds. The
  checker expects matching hashes through 256 bytes. At 257 and 1024 bytes,
  pinned musl returns `*` and pinned glibc returns a hash: four expected
  differences. Raw errno is recorded but is not used as an equality oracle.
- A local caller model records whether the result equals a stored `*` field.
  This demonstrates the unsafe comparison for musl's error marker; it does not
  run SSH or reproduce the complete SSH authentication flow.

Expected summary:

```text
PASS: 18 cases, 14 matches, 4 expected differences; raw results in build/results/
```

Raw TSV files contain kind, case name, value/hash, consumed offset/errno, and
range-error classification/unsafe caller match. Replay the checker with
`cargo run --offline --quiet`; rerun the actual workers with
`bash scripts/compare.sh`. The fixed-suite expectations apply to these fixtures
and library versions. There is no fuzzing or coverage collection
yet, and these smoke checks do not replace either library's upstream test suite.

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
under `build/results/strtol/`. The default invocation runs the fixed suite.

## Verified baseline

On Linux x86-64 with GCC 16.2.1, both pinned libraries built and installed
successfully, and all 18 cases met the policy above. `file`, ELF program headers,
and linker maps confirmed static linkage to the local library builds. An
intentionally changed decimal result was rejected by the checker, after which
the original result file was restored. Rust formatting, Clippy with warnings
denied, and shell syntax checks also passed.
