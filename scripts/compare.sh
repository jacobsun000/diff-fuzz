#!/usr/bin/env bash
set -euo pipefail
input=
if (( $# != 0 )); then
  if (( $# != 2 )) || [[ $1 != --strtol || ! -f $2 ]]; then
    echo "Usage: $0 [--strtol INPUT_FILE]" >&2
    exit 2
  fi
  input=$2
  if [[ $input != /* ]]; then
    input="$PWD/$input"
  fi
fi
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
mkdir -p build/workers build/results
workers=build/workers
if [[ -n $input ]]; then
  workers=$(mktemp -d build/workers/strtol.XXXXXXXX)
  trap 'rm -rf -- "$workers"' EXIT
fi
common=(-std=c11 -O2 -Wall -Wextra -Werror -static -fno-pie -no-pie)
build/install/musl/bin/musl-gcc "${common[@]}" tests/libc_worker.c \
  -Wl,-Map,"$workers/musl.map" -o "$workers/musl"

# Explicit startup objects, headers and archives prevent host libc/libxcrypt use.
prefix="$root/build/install/glibc"
gcc "${common[@]}" -nostdinc -isystem "$prefix/include" \
  -isystem "$(gcc -print-file-name=include)" -idirafter /usr/include \
  -idirafter /usr/include/x86_64-linux-gnu -nostdlib -nostartfiles \
  "$prefix/lib/crt1.o" "$prefix/lib/crti.o" "$(gcc -print-file-name=crtbeginT.o)" \
  tests/libc_worker.c -Wl,--start-group "$prefix/lib/libcrypt.a" \
  "$prefix/lib/libc.a" -lgcc -lgcc_eh -Wl,--end-group \
  "$(gcc -print-file-name=crtend.o)" "$prefix/lib/crtn.o" \
  -Wl,-Map,"$workers/glibc.map" -o "$workers/glibc"
for library in musl glibc; do
  if readelf -l "$workers/$library" | grep -q INTERP; then
    echo "Unexpected dynamic interpreter: $library" >&2
    exit 1
  fi
done

if [[ -z $input ]]; then
  for library in musl glibc; do
    LC_ALL=C TZ=UTC timeout 30s "$workers/$library" > "build/results/$library.tsv"
  done
  cargo run --offline --quiet
  exit
fi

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
