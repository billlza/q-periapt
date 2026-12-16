#!/bin/sh
set -eu
shasum -a 256 -c SHA256SUMS
scratch=$(mktemp)
trap 'rm -f "$scratch"' EXIT
for host in pr-*/linux-*; do
    for mode in compact full; do
        python3 -I -S -B replay.py "$host/$mode" > "$scratch"
        diff -u "$host/$mode.txt" "$scratch"
    done
done
echo "SDK fixture summaries matched"
