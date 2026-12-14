#!/usr/bin/env bash
set -euo pipefail
src=$1
out=$2
prefix=$3
shift 3
common=(-std=gnu11 -DLIBC_MUSL=0 -O0 -static -fno-builtin -fno-pie -no-pie -Werror=implicit-function-declaration -Werror=incompatible-pointer-types)
if [[ -x $prefix/bin/musl-gcc ]]; then
  "$prefix/bin/musl-gcc" "${common[@]}" -ULIBC_MUSL -DLIBC_MUSL=1 "$src" "$@" -o "$out"
else
  gcc "${common[@]}" -nostdinc -isystem "$prefix/include" \
    -isystem "$(gcc -print-file-name=include)" -idirafter /usr/include \
    -idirafter /usr/include/x86_64-linux-gnu -nostdlib -nostartfiles \
    "$prefix/lib/crt1.o" "$prefix/lib/crti.o" "$(gcc -print-file-name=crtbeginT.o)" \
    "$src" "$@" -Wl,--start-group "$prefix/lib/libm.a" "$prefix/lib/libresolv.a" \
    "$prefix/lib/libcrypt.a" "$prefix/lib/libc.a" -lgcc -lgcc_eh -Wl,--end-group \
    "$(gcc -print-file-name=crtend.o)" "$prefix/lib/crtn.o" -o "$out"
fi
if readelf -l "$out" | grep -q INTERP; then exit 1; fi
