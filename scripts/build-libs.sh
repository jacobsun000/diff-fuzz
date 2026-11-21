#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
library=${1:?Usage: build-libs.sh musl|glibc}
jobs=${JOBS:-4}
case "$library" in
  musl|glibc) ;;
  *) echo "Unknown library: $library" >&2; exit 2 ;;
esac
mkdir -p "$root/build/$library" "$root/build/install/$library"
cd "$root/build/$library"
if [[ "$library" == musl ]]; then
  "$root/references/musl/configure" \
    --prefix="$root/build/install/musl" \
    --syslibdir="$root/build/install/musl/lib" --disable-shared
else
  "$root/references/glibc/configure" \
    --prefix="$root/build/install/glibc" --enable-crypt --disable-werror
fi
make -j"$jobs"
make install
