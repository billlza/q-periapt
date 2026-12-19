#!/usr/bin/env bash
# Compare three feature sets at the same revision. Supply a clean B checkout.
set -euo pipefail
test -d B/crates
w="$PWD"
export CC_x86_64_unknown_linux_gnu="$COMPILER" CARGO_BUILD_JOBS=4 RUSTFLAGS="-D warnings"
test "$(rustc --version | cut -d' ' -f2)" = "1.98.1"
test "$(git -C B rev-parse HEAD)" = 859850f7b10f5c17c25c0c8d7b6b41003521334f
d=research/mlkem-forward-ntt/peer-sdk/provider-comparison
mkdir -p modes
for mode in candidate portable native
do
 (
  cd B
  git diff --exit-code HEAD -- crates Cargo.toml Cargo.lock "$d"
  git rev-parse HEAD HEAD^{tree} > "$w/modes/revision.txt"
  build="$w/build-$mode"
  mkdir -p "$build"
  if ! test -e "$build/repo"; then ln -s "$PWD" "$build/repo"; fi
  test "$(readlink "$build/repo")" = "$PWD"
  export CARGO_TARGET_DIR="$build/target"
  features=prepared-peer
  if [[ $mode == native ]]; then features+=,linux-x86_64-avx512; fi
  side="$w/modes/$mode/A"
  if [[ $mode == candidate ]]; then
    features+=,portable-one-shot
    side="$w/results-gcc/B"
  fi
  mkdir -p "$side"
  echo "$features" > "$side/features.txt"
  example=crates/q-periapt-sdk/examples/qp_receipt.rs
  test ! -e "$example"
  mkdir -p "$(dirname "$example")"
  (set -C; cat "$d/release.rs.in" > "$example")
  trap 'rm -f "$example"' EXIT
  cargo build --release --locked --features "$features" -p q-periapt-sdk --example qp_receipt
  exe="$CARGO_TARGET_DIR/release/examples/qp_receipt"
  sha256sum "$exe" > "$side/release.sha256"
  "$exe" | tee "$side/release.log"
  rm "$example"
  trap - EXIT
  if ! test -d "$build/fixture"; then
    python3 -ISB "$d/stage.py" "$build/fixture"
    sed -i '/^\[features\]$/a portable-one-shot = ["q-periapt-backends/portable-one-shot"]' "$build/fixture/Cargo.toml"
    python3 -ISB "$w/paired-sdk/sync.py" stage "$build/fixture/src/tests.rs"
  fi
  sha256sum "$build/fixture/src/tests.rs" > "$side/test-source.sha256"
  test "$(cut -d ' ' -f1 "$side/test-source.sha256")" = d02d06e788a4f5a94f8d2f4ccde7f0ce1d19d97917c496174f5b170e46541097
  cargo test --manifest-path "$build/fixture/Cargo.toml" --locked --release --features "$features" --lib --no-run --message-format=json-render-diagnostics > "$build/test.jsonl"
  bench=$(python3 -ISB - "$build/test.jsonl" <<'PY'
import json,sys
with open(sys.argv[1]) as f:
    bench,=[x["executable"] for x in map(json.loads,f) if x["reason"]=="compiler-artifact" and x["target"]["name"]=="qp_comparison" and x["profile"]["test"] and x["executable"]]
print(bench)
PY
  )
  "$COMPILER" --version > "$side/compiler.txt"
  if [[ "$mode" == candidate ]]; then
    nm -a "$bench" > "$side/symbols.txt"
    grep -E ' t qpn_public_permute_vl(\.|$)' "$side/symbols.txt"
    grep -E ' t qpn_peer_products_wide(\.|$)' "$side/symbols.txt"
  fi
  sha256sum "$bench" > "$side/comparison.sha256"
  find "$CARGO_TARGET_DIR" -path '*/release/build/q-periapt-mlkem-native-sys-*/out/*-mlkem_bridge_portable.o' -type f -print0 | xargs -0 -r readelf -p .comment > "$side/objects.txt"
  git diff --exit-code HEAD -- crates Cargo.toml Cargo.lock "$d"
 )
done
for mode in native portable; do
  out=modes/$mode
  mkdir -p "$out/B"
  cp results-gcc/B/* "$out/B"
  sha256sum -c "$out"/{A,B}/{comparison,release}.sha256
  taskset -c "$CPU" python3 -ISB paired-sdk/sync.py run "$out"
  sha256sum -c "$out"/{A,B}/{comparison,release}.sha256
  python3 -ISB analyze-modes.py "$out" | tee "$out/summary.log"
  (cd "$out" && sha256sum */*.log */*.csv *.csv *.txt */*.sha256 */*.txt > checksums)
done
