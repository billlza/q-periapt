#!/usr/bin/env bash
# From the parent of the source, with absolute output paths.
set -euo pipefail
src=$(realpath "$1")
cc=$2
out=$(realpath -m "$3")
work=$(realpath -m "$4")
driver=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$work" "$out"
export CC_x86_64_unknown_linux_gnu="$cc" RUSTFLAGS="-D warnings"
export CARGO_TARGET_DIR="$work/target"
case "${5:?profile}" in
  generic) ;;
  scalar)
    grep -qw bmi2 /proc/cpuinfo
    grep -qw adx /proc/cpuinfo
    export RUSTFLAGS="-D warnings -C target-feature=+bmi2,+adx" ;;
  *) exit 2 ;;
esac
echo "$RUSTFLAGS" > "$out/rustflags.txt"
rustc --print cfg $RUSTFLAGS > "$out/target.txt"
cd "$src"
test "$(uname -m)" = x86_64
test "$(rustc --version | cut -d' ' -f2)" = 1.98.1
rustc -vV > "$out/rustc.txt"
"$cc" --version > "$out/cc.txt"
grep -F "clang version ${cc#clang-}." "$out/cc.txt"
git rev-parse HEAD HEAD^{tree} > "$out/revision.txt"
d=research/mlkem-forward-ntt/peer-sdk/provider-comparison
git diff --exit-code HEAD -- crates Cargo.toml Cargo.lock "$d"
ln -s "$src" "$work/repo"
example=crates/q-periapt-sdk/examples/qp_receipt.rs
test ! -e "$example"
mkdir -p "$(dirname "$example")"
(set -C; cat "$d/release.rs.in" > "$example")
trap 'rm -f "$example"' EXIT
cargo build --release --locked --features prepared-peer,portable-one-shot -p q-periapt-sdk --example qp_receipt
exe="$CARGO_TARGET_DIR/release/examples/qp_receipt"
sha256sum "$exe" > "$out/release.sha256"
"$exe" | tee "$out/release.log"
rm "$example"
trap - EXIT
fixture="$work/fixture"
python3 -ISB "$d/stage.py" "$fixture"
sed -i '/^\[features\]$/a portable-one-shot = ["q-periapt-backends/portable-one-shot"]' "$fixture/Cargo.toml"
python3 -ISB "$driver/sync.py" stage "$fixture/src/tests.rs"
python3 -ISB - "$fixture" <<'PY'
import sys
from pathlib import Path
src = Path(sys.argv[1]) / "src/tests.rs"
old = "rt.encapsulate_using::<_, _, StreamingSha3_256Xof>("
new = "rt.encapsulate_using::<_, _, crate::prepared::Digest256>("
body = src.read_text()
fixed = "rt.encapsulate_using::<_, _, crate::DirectHash>("
sdk = src.with_name("lib.rs").read_text()
if body.count(old) == 1 and "type Hash = prepared::Digest256;" in sdk:
    src.write_text(body.replace(old, new))
elif (body.count(fixed) == 1 and "type DirectHash = prepared::Digest256;" in sdk
      and "self.encapsulate_using::<_, _, DirectHash>" in sdk):
    src.write_text(body.replace(fixed, new))
else:
    raise ValueError("unexpected Direct fixture or hash")
PY
(cd "$fixture" && sha256sum src/tests.rs Cargo.toml Cargo.lock > "$out/test-source.sha256")
cargo test --manifest-path "$fixture/Cargo.toml" --locked --release --features prepared-peer,portable-one-shot --lib --no-run --message-format=json-render-diagnostics > "$work/test.jsonl"
bench=$(python3 -ISB - "$work/test.jsonl" <<'PY'
import json,sys
with open(sys.argv[1]) as f:
    bench,=[x["executable"] for x in map(json.loads,f) if x["reason"]=="compiler-artifact" and x["target"]["name"]=="qp_comparison" and x["profile"]["test"] and x["executable"]]
print(bench)
PY
)
cp "$bench" "$work/paired"
sha256sum "$work/paired" > "$out/comparison.sha256"
find "$CARGO_TARGET_DIR" -path '*/release/build/q-periapt-mlkem-native-sys-*/out/*.o' -type f -print0 | xargs -0 -r readelf -p .comment > "$out/objects.txt"
grep -F "clang version ${cc#clang-}." "$out/objects.txt"
find "$CARGO_TARGET_DIR" -path '*/release/build/q-periapt-mlkem-native-sys-*/out/*.o' -type f -print0 | xargs -0 -r sha256sum > "$out/object-hashes.txt"
nm -a "$bench" | grep -E ' [tT] qpn_(public|peer|decode|sha3)' > "$out/symbols.txt"
git diff --exit-code HEAD -- crates Cargo.toml Cargo.lock "$d"
