# Repository Guidelines

## Project Structure & Module Organization

- `src/main.rs`: Rust comparator for the two workers' outputs.
- `tests/libc_worker.c`: shared C worker with hard-coded `strtol` and `crypt` cases.
- `scripts/`: local library builds and comparison execution.
- `references/`: pinned musl and glibc checkouts; see its README for cloning instructions. Library sources are excluded from the parent repository.
- `docs/`: proposal and progress report.
- `build/`: generated libraries, workers, link maps, logs, and TSV results. `target/` contains Rust build artifacts. Both directories are ignored.

## Build, Test, and Development Commands

Run from the repository root on Linux x86-64 with GCC and the prerequisites listed in `README.md`:

```sh
bash scripts/build-libs.sh musl   # Build and install local musl
bash scripts/build-libs.sh glibc  # Build glibc with bundled libcrypt
bash scripts/compare.sh          # Compile workers, run cases, compare outputs
cargo run --offline --quiet      # Recheck existing build/results/*.tsv
cargo fmt --check
cargo clippy --offline -- -D warnings
bash -n scripts/build-libs.sh scripts/compare.sh
```

Set `JOBS=8` to override the default four build jobs. Keep installations under `build/`; never replace the host libc.

## Coding Style & Naming Conventions

Use English for code comments, documentation, and commit messages. Format Rust with `cargo fmt`; use four-space indentation in Rust and C. Match existing shell indentation, quote paths, and retain `set -euo pipefail`. Use descriptive `snake_case` identifiers and short, descriptive case names such as `overflow` or `sha256-257`.

## Testing Guidelines

The current integration test is `scripts/compare.sh`; no fuzzing framework or coverage threshold is configured. Expect 18 cases: 14 matches and four known long-password differences. When adding cases, update both the C worker and Rust comparison rules. Compare specified behavior, preserve raw outputs, and document expected differences. For comparator changes, verify that an unexpected result is rejected. Run formatting, lint, and shell syntax checks for relevant changes.

## Commit & Pull Request Guidelines

Use Conventional Commits, matching history: `feat:`, `docs:`, or `chore:`. Commit only changes within the requested scope. Pull requests should describe the change, its purpose, commands run, and any changed comparison expectations. Link related issues when applicable. Exclude generated builds and cloned libraries.

## Agent Instructions

Report final summaries to the user in simplified Chinese. Keep repository content in English unless explicitly requested otherwise.
