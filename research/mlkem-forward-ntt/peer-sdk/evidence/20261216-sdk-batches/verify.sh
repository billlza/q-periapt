#!/bin/sh
set -eu
shasum -a 256 -c SHA256SUMS
scratch=$(mktemp)
trap 'rm -f "$scratch"' EXIT
for host in pr-255/linux-* pr-256/linux-*; do
    for mode in compact full; do
        python3 -I -S -B replay.py "$host/$mode" > "$scratch"
        diff -u "$host/$mode.txt" "$scratch"
    done
done
for platform in arm64 x86_64; do
    cpu=$platform
    if [ "$cpu" = arm64 ]; then cpu=aarch64; fi
    python3 -I -S -B compact/replay.py "compact/linux-$platform/raw.log" > "$scratch"
    diff -u "compact/linux-$platform/results.txt" "$scratch"
    python3 -I -S -B short/replay.py "short/linux-$platform" "$cpu" > "$scratch"
    diff -u "short/linux-$platform/results.txt" "$scratch"
done
echo "SDK, table and short-batch summaries matched"
