#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
mkdir -p build/workers build/results
common=(-std=c11 -O2 -Wall -Wextra -Werror -static -fno-pie -no-pie)
build/install/musl/bin/musl-gcc "${common[@]}" tests/libc_worker.c \
  -Wl,-Map,build/workers/musl.map -o build/workers/musl

# Explicit startup objects, headers and archives prevent host libc/libxcrypt use.
prefix="$root/build/install/glibc"
gcc "${common[@]}" -nostdinc -isystem "$prefix/include" \
  -isystem "$(gcc -print-file-name=include)" -idirafter /usr/include \
  -idirafter /usr/include/x86_64-linux-gnu -nostdlib -nostartfiles \
  "$prefix/lib/crt1.o" "$prefix/lib/crti.o" "$(gcc -print-file-name=crtbeginT.o)" \
  tests/libc_worker.c -Wl,--start-group "$prefix/lib/libcrypt.a" \
  "$prefix/lib/libc.a" -lgcc -lgcc_eh -Wl,--end-group \
  "$(gcc -print-file-name=crtend.o)" "$prefix/lib/crtn.o" \
  -Wl,-Map,build/workers/glibc.map -o build/workers/glibc
for library in musl glibc; do
  if readelf -l "build/workers/$library" | grep -q INTERP; then
    echo "Unexpected dynamic interpreter: $library" >&2
    exit 1
  fi
  LC_ALL=C TZ=UTC timeout 30s "build/workers/$library" > "build/results/$library.tsv"
done
cargo run --offline --quiet
