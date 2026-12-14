# Repository Guidelines

## Project Structure & Module Organization

- `src/main.rs`: Rust comparator for saved external strtol outputs.
- `src/lib.rs`: shared external result parser.
- `src/coverage.rs`: per-library transition feedback, corpus retention, and source reports.
- `src/bin/fuzz-strtol.rs`: deterministic campaigns, failure recording, replay, and shrinking.
- `tests/fuzz_runner.rs`: controlled-worker integration tests.
- `tests/coverage_runtime.c`: target-scoped GCC trace-PC collection.
- `tests/libc_worker.c`: C worker for external `strtol` inputs.
- `scripts/libc-suite.py` and `scripts/suite/`: function-level comparison, input tables, history analysis and branch reports.
- `scripts/`: local library builds and comparison execution.
- `references/`: pinned musl and glibc checkouts; see its README for cloning instructions. Library sources are excluded from the parent repository.
- `docs/`: proposal and progress report.
- `build/`: generated libraries, workers, link maps, logs, and TSV results. `target/` contains Rust build artifacts. Both directories are ignored.

## Build, Test, and Development Commands

Run from the repository root on Linux x86-64 with GCC and the prerequisites listed in `README.md`:

```sh
bash scripts/build-libs.sh musl   # Build and install local musl
bash scripts/build-libs.sh glibc  # Build glibc with bundled libcrypt
bash scripts/compare.sh --function strlen
python3 -B tests/test_libc_suite.py
python3 -B experiments/byte_ops/test_evaluate.py
cargo test --offline
bash scripts/fuzz-strtol.sh --seed 42 --cases 10000 --max-len 1024
bash scripts/fuzz-coverage.sh --seed 42 --cases 10000 --max-len 1024
python3 scripts/check-coverage.py
cargo fmt --check
cargo clippy --offline --all-targets -- -D warnings
bash -n scripts/build-libs.sh scripts/build-workers.sh scripts/compare.sh scripts/fuzz-strtol.sh scripts/fuzz-coverage.sh
```

Set `JOBS=8` to override the default four build jobs. Keep installations under `build/`; never replace the host libc.

## Coding Style & Naming Conventions

Use English for code comments, documentation, and commit messages. Format Rust with `cargo fmt`; use four-space indentation in Rust and C. Match existing shell indentation, quote paths, and retain `set -euo pipefail`. Use descriptive `snake_case` identifiers and short, descriptive case names such as `overflow` or `sha256-257`.

## Testing Guidelines

Run `scripts/compare.sh` for per-function comparisons and `cargo test --offline` for generator and controlled-worker tests. Deterministic random campaigns are available through `scripts/fuzz-strtol.sh`; targeted library-internal coverage-guided campaigns use `scripts/fuzz-coverage.sh`. No coverage percentage threshold is configured. Preserve separate library coverage namespaces; retain inputs that add coverage to either side. Validate real instrumented workers with `scripts/check-coverage.py`. The pinned libraries have known differences. Check exact and semantic classifications in the reports. When adding a function, update the corresponding vector table and comparison rules. Compare specified behavior, preserve raw outputs, and document expected differences. For comparator changes, verify that an unexpected result is rejected. Run formatting, lint, and shell syntax checks for relevant changes.

## Commit & Pull Request Guidelines

Use Conventional Commits, matching history: `feat:`, `docs:`, or `chore:`. Commit only changes within the requested scope. Pull requests should describe the change, its purpose, commands run, and any changed comparison expectations. Link related issues when applicable. Exclude generated builds and cloned libraries.

## Agent Instructions

Report final summaries to the user in simplified Chinese. Keep repository content in English unless explicitly requested otherwise.
