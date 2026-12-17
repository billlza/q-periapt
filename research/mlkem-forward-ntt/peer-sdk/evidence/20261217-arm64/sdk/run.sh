#!/usr/bin/env bash
set -euo pipefail
d=research/mlkem-forward-ntt/peer-sdk/arm-sdk
out="$RUNNER_TEMP/portable-sdk"
mkdir "$out"
git rev-parse HEAD HEAD^{tree} | tee "$out/revisions.txt"
lscpu | tee "$out/cpu.txt"
rustc -vV | tee "$out/rustc.txt"
export RUSTFLAGS='-D warnings'
mode=neon
if grep -qw sha3 /proc/cpuinfo; then mode=sha3; fi
echo "PROFILE $mode" | tee "$out/profile"
for compiler in gcc clang; do
  echo "TRIAL $compiler $mode"
  tmp=$(mktemp -d "$RUNNER_TEMP/qp-sdk.XXXXXX")
  export CARGO_TARGET_DIR="$tmp/target"
  "$compiler" --version | tee "$out/$compiler.txt"
  python3 -ISB "$d/stage.py" "$tmp" "$compiler" "$mode" | tee "$out/$compiler.inputs"
  cargo test --manifest-path "$tmp/fixture/Cargo.toml" --locked --release --lib --no-run --message-format=json-render-diagnostics > "$tmp/build.jsonl"
  exe=$(jq -ers '[.[] | select(.reason=="compiler-artifact" and .target.name=="qp_comparison" and .profile.test and .executable!=null) | .executable] | if length==1 then .[0] else error("unexpected SDK executable count") end' "$tmp/build.jsonl")
  sha256sum "$exe" | tee "$out/$compiler.binary"
  "$exe" tests::portable_trial::portable_sdk --exact --nocapture | tee "$out/$compiler.log"
  sha256sum --check "$out/$compiler.binary"
  (cd "$tmp"; sha256sum --check "$out/$compiler.inputs")
  python3 -ISB "$d/replay.py" "$out/$compiler.log" | tee "$out/$compiler-summary.txt"
done
git diff --exit-code HEAD
(cd "$out"; sha256sum -- * > SHA256SUMS)
