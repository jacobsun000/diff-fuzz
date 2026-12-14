#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
rev=$(git -C references/musl rev-parse --verify --end-of-options "$1^{commit}")
dir="$PWD/build/suite/revisions/$rev"
mkdir -p "$dir"
if [[ ! -f "$dir/ready" ]]; then
  tree=$(mktemp -d "$dir/tree.XXXXXXXX")
  git -C references/musl archive "$rev" | tar -x -C "$tree"
  (
    cd "$tree"
    CC=gcc ./configure --disable-shared --prefix="$tree/install"
    make -j"$2"
    make install
  ) > "$dir/log" 2>&1
  printf '%s\n' "$tree" > "$tree/ready"
  mv "$tree/ready" "$dir/ready"
fi
cat "$dir/ready"
