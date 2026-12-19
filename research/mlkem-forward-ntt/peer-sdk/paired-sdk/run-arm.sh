#!/usr/bin/env bash
# Supply clean sibling checkouts A and B at the revisions below.
# Requires the locked toolchain, Python 3.11+, git, binutils and taskset.
set -euo pipefail
test "$(uname -m)" = aarch64
w="$PWD"
cc=${1:-gcc}
o="$w/results-$cc"
mkdir -p "$o"
export CC_aarch64_unknown_linux_musl="$cc" CARGO_BUILD_JOBS=4 RUSTFLAGS="-D warnings"
test "$(rustc --version | cut -d' ' -f2)" = "1.98.1"
rustc -vV > "$o/rustc.txt"
"$cc" --version > "$o/compiler.txt"
head -n 25 /proc/cpuinfo > "$o/cpu.txt"
d=research/mlkem-forward-ntt/peer-sdk/provider-comparison
test "$(git -C A rev-parse HEAD)" = 859850f7b10f5c17c25c0c8d7b6b41003521334f
test "$(git -C B rev-parse HEAD)" = 6c3fffd2fa621bc98802e3759115ce7219e99148
cmp A/Cargo.lock B/Cargo.lock
diff -qr A/$d B/$d
diff -qr -x prepared_peer.h A/crates B/crates
for side in A B; do
 (
  cd "$side"
  git diff --exit-code HEAD -- crates Cargo.toml Cargo.lock "$d"
  git rev-parse HEAD HEAD^{tree} > "$o/$side.txt"
  sha256sum crates/q-periapt-mlkem-native-sys/src/{prepared_peer,aarch64_one_shot,portable_one_shot,peer_inverse,peer_pack}.h >> "$o/$side.txt"
  build="$w/build-$cc-$side"
  mkdir -p "$build" "$o/$side"
  test ! -e "$build/repo" || test "$(readlink "$build/repo")" = "$PWD"
  if ! test -e "$build/repo"; then ln -s "$PWD" "$build/repo"; fi
  export CARGO_TARGET_DIR="$build/target"
  example=crates/q-periapt-sdk/examples/qp_receipt.rs
  test ! -e "$example"
  mkdir -p "$(dirname "$example")"
  (set -C; cat "$d/release.rs.in" > "$example")
  trap 'rm -f "$example"' EXIT
  cargo build --release --locked --features prepared-peer,portable-one-shot -p q-periapt-sdk --example qp_receipt
  exe="$CARGO_TARGET_DIR/$CARGO_BUILD_TARGET/release/examples/qp_receipt"
  sha256sum "$exe" > "$o/$side/release.sha256"
  "$exe" | tee "$o/$side/release.log"
  rm "$example"
  trap - EXIT
  if ! test -d "$build/fixture"; then
    python3 -ISB "$d/stage.py" "$build/fixture"
    sed -i '/^\[features\]$/a portable-one-shot = ["q-periapt-backends/portable-one-shot"]' "$build/fixture/Cargo.toml"
    python3 -ISB "$w/paired-sdk/sync.py" stage "$build/fixture/src/tests.rs"
  fi
  sha256sum "$build/fixture/src/tests.rs" > "$o/$side/test-source.sha256"
  test "$(cut -d ' ' -f1 "$o/$side/test-source.sha256")" = d02d06e788a4f5a94f8d2f4ccde7f0ce1d19d97917c496174f5b170e46541097
  cargo test --manifest-path "$build/fixture/Cargo.toml" --locked --release --features prepared-peer,portable-one-shot --lib --no-run --message-format=json-render-diagnostics > "$build/test.jsonl"
  bench=$(python3 -ISB - "$build/test.jsonl" <<'PY'
import json,sys
with open(sys.argv[1]) as f:
    bench,=[x["executable"] for x in map(json.loads,f) if x["reason"]=="compiler-artifact" and x["target"]["name"]=="qp_comparison" and x["profile"]["test"] and x["executable"]]
print(bench)
PY
  )
  sha256sum "$bench" > "$o/$side/comparison.sha256"
  find "$CARGO_TARGET_DIR" -path '*/release/build/q-periapt-mlkem-native-sys-*/out/*.o' -type f -print0 | xargs -0 -r readelf -p .comment > "$o/$side/objects.txt"
  nm -a "$bench" > "$o/$side/symbols.txt"
  if [[ "$cc" == musl-clang ]]; then grep -qi 'clang version 18' "$o/$side/objects.txt"
  else grep -q 'GCC:' "$o/$side/objects.txt"; fi
  if [[ "$side" == B ]]; then
    grep 'qpn_public_sha3_pair' "$o/$side/symbols.txt"
    for obj in "$bench" "$exe"; do
      objdump -d "$obj" | awk '/^[[:xdigit:]]+ <.*>:/ {fn=$0} /[[:space:]](bcax|rax1|xar|eor3)[[:space:]]/ && /v[0-9]+\.16b|v[0-9]+\.2d/ && fn ~ /qpn_public_sha3_pair/ {print fn,$0}' > "$o/$side/$(basename "$obj").asm"
      grep -q 'bcax' "$o/$side/$(basename "$obj").asm"
    done
  fi
  shopt -s nullglob
  archives=("$CARGO_TARGET_DIR/$CARGO_BUILD_TARGET"/release/build/q-periapt-mlkem-native-sys-*/out/libq_periapt_mlkem_native.a)
  test "${#archives[@]}" -gt 0
  lib=crates/q-periapt-mlkem-native-sys
  for archive in "${archives[@]}"; do
    sha256sum "$archive" >> "$o/$side/archive.sha256"
    musl-gcc -static -O3 -Wall -Wextra -Werror -Wconversion -pedantic-errors -std=c99 -I"$lib/src" -I"$lib/vendor/mlkem-native" \
      research/mlkem-forward-ntt/peer-sdk/check_archive.c "$archive" -o "$build/check"
    "$build/check" < "$w/arm-test/inputs.bin" | tee -a "$o/$side/archive.log"
  done
  git diff --exit-code HEAD -- crates Cargo.toml Cargo.lock "$d"
 )
done
test "$(cut -d' ' -f1 "$o"/A/test-source.sha256)" = "$(cut -d' ' -f1 "$o"/B/test-source.sha256)"
sha256sum -c "$o"/{A,B}/{release,comparison}.sha256
taskset -c "$CPU" python3 -ISB "$w/paired-sdk/sync.py" run "$o"
python3 -ISB "$w/paired-sdk/analyze.py" "$o" | tee "$o/summary.log"
sha256sum -c "$o"/{A,B}/{release,comparison}.sha256
