#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
python3 scripts/build-coverage.py
DIFF_COVERAGE=1 bash scripts/build-workers.sh build/coverage/workers
cargo build --offline --quiet --bin fuzz-strtol
exec target/debug/fuzz-strtol --workers build/coverage/workers --coverage "$@"
