#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
workers=${1:-build/workers}
mkdir -p "$workers"
common=(-std=c11 -O2 -Wall -Wextra -Werror -static -fno-pie -no-pie)
musl_extra=()
glibc_extra=()
if [[ ${DIFF_COVERAGE:-0} == 1 ]]; then
  common+=(-DDIFF_COVERAGE)
  musl_extra=(tests/coverage_runtime.c build/coverage/musl/strtol.o build/coverage/musl/intscan.o)
  glibc_extra=(tests/coverage_runtime.c build/coverage/glibc/strtol.o build/coverage/glibc/strtol_l.o)
fi
build/install/musl/bin/musl-gcc "${common[@]}" tests/libc_worker.c "${musl_extra[@]}" \
  -Wl,-Map,"$workers/musl.map" -o "$workers/musl"

# Explicit startup objects, headers and archives prevent host libc/libxcrypt use.
prefix="$root/build/install/glibc"
gcc "${common[@]}" -nostdinc -isystem "$prefix/include" \
  -isystem "$(gcc -print-file-name=include)" -idirafter /usr/include \
  -idirafter /usr/include/x86_64-linux-gnu -nostdlib -nostartfiles \
  "$prefix/lib/crt1.o" "$prefix/lib/crti.o" "$(gcc -print-file-name=crtbeginT.o)" \
  tests/libc_worker.c "${glibc_extra[@]}" -Wl,--start-group "$prefix/lib/libcrypt.a" \
  "$prefix/lib/libc.a" -lgcc -lgcc_eh -Wl,--end-group \
  "$(gcc -print-file-name=crtend.o)" "$prefix/lib/crtn.o" \
  -Wl,-Map,"$workers/glibc.map" -o "$workers/glibc"
for library in musl glibc; do
  if readelf -l "$workers/$library" | grep -q INTERP; then
    echo "Unexpected dynamic interpreter: $library" >&2
    exit 1
  fi
done

