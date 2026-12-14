#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
bash scripts/build-workers.sh
cargo build --offline --quiet --bin fuzz-strtol
exec target/debug/fuzz-strtol "$@"
