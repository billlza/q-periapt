#!/bin/bash
set -euo pipefail
out="$RUNNER_TEMP/sdk-schedule"
src=crates/q-periapt-sdk/src
mkdir -p "$out/bin" "$EXP/checks"
cp "$src/lib.rs" "$src/tests.rs" "$out/"
restore_source() {
  cp "$out/lib.rs" "$out/tests.rs" "$src/"
}
trap restore_source EXIT
for flavor in baseline pq trad; do
  restore_source
  if [ "$flavor" != baseline ]; then
    sh artifact/python-run.sh "$EXP/install.py" "$flavor"
    git diff --check -- "$src"
    git diff -- "$src" >"$EXP/$flavor.patch"
    test -s "$EXP/$flavor.patch"
  fi
  cargo fmt --check -p q-periapt-sdk
  for provider in default aws; do
    features=parallel-keygen
    if [ "$provider" = aws ]; then features=parallel-keygen,aws-lc-sdk; fi
    opts=(--locked --release -p q-periapt-sdk --features "$features")
    label="$flavor-$provider"
    echo "Checking $label"
    cargo clippy "${opts[@]}" --lib --tests -- -D warnings 2>&1 | tee "$EXP/checks/$label-clippy.log"
    cargo test "${opts[@]}" --lib 2>&1 | tee "$EXP/checks/$label-unit.log"
    cp "$src/tests.rs" "$out/untimed.rs"
    sh artifact/python-run.sh "$EXP/timing.py"
    cargo test "${opts[@]}" --lib --no-run --message-format=json >"$out/build.jsonl"
    binary=$(sh artifact/python-run.sh -c 'import json,sys; paths=[r["executable"] for r in map(json.loads,sys.stdin) if r.get("executable") and r["target"]["name"]=="q_periapt_sdk"]; assert len(paths)==1; print(paths[0])' <"$out/build.jsonl")
    cp "$binary" "$out/bin/$label"
    cp "$out/untimed.rs" "$src/tests.rs"
  done
done
restore_source
git diff --exit-code -- "$src"
(cd "$out" && sha256sum bin/*) >"$EXP/binaries.sha256"
