#!/usr/bin/env bash
set -euo pipefail
driver=$(cd "$(dirname "$0")" && pwd)
o=$1
shift
for pair in "$@"; do
    a=${pair%-*}
    b=${pair#*-}
    cmp "$o/$a/test-source.sha256" "$o/$b/test-source.sha256"
    for direction in AB BA; do
        sub="$o/$pair-$direction"
        mkdir "$sub"
        if [[ $direction = AB ]]; then x=$a; y=$b; else x=$b; y=$a; fi
        cp -r "$o/$x" "$sub/A"
        cp -r "$o/$y" "$sub/B"
        sha256sum -c "$sub"/{A,B}/{release,comparison}.sha256
        taskset -c "$CPU" python3 -ISB "$driver/sync.py" run "$sub"
        python3 -ISB "$driver/analyze.py" "$sub" | tee "$sub/summary.log"
        sha256sum -c "$sub"/{A,B}/{release,comparison}.sha256
    done
done
