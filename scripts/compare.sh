#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
if [[ ${1:-} != --strtol ]]; then
  exec python3 "$root/scripts/libc-suite.py" "$@"
fi
if [[ $# != 2 || ! -f $2 ]]; then
  echo "Usage: $0 --strtol INPUT_FILE" >&2
  exit 2
fi
input=$2
if [[ $input != /* ]]; then
  input="$PWD/$input"
fi
cd "$root"
mkdir -p build/workers
workers=$(mktemp -d build/workers/strtol.XXXXXXXX)
trap 'rm -rf -- "$workers"' EXIT
bash scripts/build-workers.sh "$workers"

mkdir -p build/results/strtol
run=$(mktemp -d build/results/strtol/case.XXXXXXXX)
cp -- "$input" "$run/input"
worker_failed=0
for library in musl glibc; do
  status=0
  LC_ALL=C TZ=UTC timeout 30s "$workers/$library" --strtol \
    < "$run/input" > "$run/$library.tsv" 2> "$run/$library.stderr" || status=$?
  printf '%s\n' "$status" > "$run/$library.status"
  if (( status != 0 )); then
    printf '%s worker exited with status %s\n' "$library" "$status" >&2
    cat "$run/$library.stderr" >&2
    worker_failed=1
  fi
done
status=1
if (( ! worker_failed )); then
  status=0
  cargo run --offline --quiet -- --strtol "$run" 2> "$run/comparator.stderr" || status=$?
  cat "$run/comparator.stderr" >&2
fi
if (( status != 0 )); then
  printf 'Saved failure in %s\nReplay: bash scripts/compare.sh --strtol %q\n' \
    "$run" "$run/input" >&2
  exit "$status"
fi
rm -- "$run"/{input,*.tsv,*.stderr,*.status}
rmdir -- "$run"
