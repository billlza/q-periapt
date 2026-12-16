#!/bin/sh
set -eu
shasum -a 256 -c SHA256SUMS
temp=$(mktemp -d)
trap 'rm -f "$temp/recomputed"; rmdir "$temp"' EXIT
replay() {
    python3 -I -B -S "$1" "$2" > "$temp/recomputed"
    diff -u "$3" "$temp/recomputed"
}
for host in linux-arm64 linux-x86_64 macos-arm64; do
    replay replay-fold.py "$host/fold.log" "$host/fold.txt"
    replay replay-public.py "$host/public.log" "$host/public.txt"
    if [ -f "$host/integrated.log" ]; then
        replay replay-integrated.py "$host/integrated.log" "$host/integrated.txt"
        replay order.py "$host/integrated.log" "$host/order.txt"
    fi
done
for host in linux-arm64 linux-x86_64; do
    for mode in compact full; do
        replay replay-fixtures.py "$host/$mode" "$host/$mode.txt"
    done
done
echo "All recorded summaries matched"
