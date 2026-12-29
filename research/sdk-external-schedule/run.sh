#!/bin/bash
set -euo pipefail
E=$(cd "$(dirname "$0")" && pwd)
W="$RUNNER_TEMP/sdk-schedule"
(cd "$W" && sha256sum -c "$E/binaries.sha256")
mkdir -p "$E/raw"
echo "trial,position,variant,provider,start_utc" >"$E/order.csv"
for trial in 1 2 3; do
  case "$trial" in
    1) seq=(baseline-default pq-aws trad-default baseline-aws pq-default trad-aws) ;;
    2) seq=(pq-default trad-aws baseline-default pq-aws trad-default baseline-aws) ;;
    3) seq=(trad-default baseline-aws pq-default trad-aws baseline-default pq-aws) ;;
  esac
  pos=0
  for name in "${seq[@]}"; do
    pos=$((pos+1))
    echo "$trial,$pos,${name%-*},${name#*-},$(date -u '+%Y-%m-%dT%H:%M:%SZ')" >>"$E/order.csv"
    "$W/bin/$name" --ignored --exact tests::local_keygen_abba_8a0b2664 --nocapture --test-threads=1 >"$E/raw/$name-$trial.log" 2>&1
    grep -q "test result: ok. 1 passed" "$E/raw/$name-$trial.log"
  done
done
sh artifact/python-run.sh "$E/analyze.py"
