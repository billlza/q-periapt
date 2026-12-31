#!/usr/bin/env bash
# Run from a clean CI checkout. Keep the oracle-only dependency graph outside it.
set -euo pipefail
dir=research/mlkem-forward-ntt/peer-sdk/provider-comparison
root=$PWD
host=$(rustc -vV | awk '/^host:/ {print $2}')
case "$#:$host:${1-}" in
    0:aarch64-apple-darwin:) profiles=(apple) ;;
    0:aarch64-unknown-linux-gnu:) profiles=(linux-arm) ;;
    0:x86_64-unknown-linux-gnu:) profiles=(portable dispatch) ;;
    1:x86_64-unknown-linux-gnu:--portable-one-shot) profiles=(portable-one-shot) ;;
    1:x86_64-unknown-linux-gnu:--split) profiles=(split) ;;
    *) echo "Unsupported host or arguments: $host $*" >&2; exit 1 ;;
esac
# Keep both builds parallel. Pin only the release check and timed comparison.
# Bash 3.2 treats an empty array as unbound under nounset. The function's
# positional arguments always contain the command, even without affinity.
run_provider_command() {
    if [[ -n "${QP_PROVIDER_CPU:-}" ]]; then
        set -- taskset -c "$QP_PROVIDER_CPU" "$@"
    fi
    "$@"
}
if [[ -n "${QP_PROVIDER_CPU:-}" ]]; then
    [[ "$host" == x86_64-unknown-linux-gnu && "$QP_PROVIDER_CPU" =~ ^[0-9]+$ ]]
    run_provider_command python3 -ISB -c 'import os; assert os.sched_getaffinity(0) == {int(os.environ["QP_PROVIDER_CPU"])}'
fi
temp=$(mktemp -d "${RUNNER_TEMP:?}/qp-providers.XXXXXX")
ln -s "$root" "$temp/repo"
(cd "$temp" && python3 -ISB "$root/$dir/stage.py")
example=crates/q-periapt-sdk/examples/qp_receipt.rs
mkdir -p "$(dirname "$example")"
test ! -e "$example" && test ! -L "$example" || exit 1
( set -C; cat "$dir/release.rs.in" > "$example" )
trap 'rm -f "$example"' EXIT
export RUSTFLAGS='-D warnings'
export CARGO_TARGET_DIR="$temp/target"
for mode in "${profiles[@]}"; do
    out="$RUNNER_TEMP/results/$mode"
    mkdir -p "$out"
    features=prepared-peer
    if [[ "$mode" == dispatch ]]; then features=prepared-peer,linux-x86_64-avx512; fi
    if [[ "$mode" == portable-one-shot ]]; then features=prepared-peer,portable-one-shot; fi
    if [[ "$mode" == split ]]; then features=prepared-peer,linux-x86_64-split; fi
    echo "$features" > "$out/features.txt"
    shasum -a 256 Cargo.lock crates/q-periapt-sdk/src/{lib,tests,prepared/compact}.rs \
        crates/q-periapt-mlkem-native-sys/src/raw.rs "$dir"/stage.py "$dir"/*.in "$example" > "$out/inputs.sha256"
    if [[ "$mode" == portable-one-shot || "$mode" == split ]]; then
        shasum -a 256 artifact/evidence_io.py "$dir"/{run.sh,verify.py} crates/q-periapt-{sdk,backends,mlkem-native-sys}/Cargo.toml \
            crates/q-periapt-mlkem-native-sys/{build.rs,src/lib.rs,src/mlkem_bridge.c,src/*.h} \
            >> "$out/inputs.sha256"
    fi
    cargo build --release --locked --features "$features" -p q-periapt-sdk --example qp_receipt
    bin="$CARGO_TARGET_DIR/release/examples/qp_receipt"
    shasum -a 256 "$bin" > "$out/release.sha256"
    run_provider_command "$bin" | tee "$out/release.log"
    shasum -a 256 -c "$out/release.sha256"
    cargo test --manifest-path "$temp/fixture/Cargo.toml" --locked --release --features "$features" \
        --lib --no-run --message-format=json-render-diagnostics > "$temp/build.jsonl"
    bench=$(python3 -ISB - "$temp/build.jsonl" <<'PY'
import json,sys
with open(sys.argv[1]) as f:
    paths=[x["executable"] for x in map(json.loads,f)
           if x["reason"]=="compiler-artifact" and x["target"]["name"]=="qp_comparison"
           and x["profile"]["test"] and x["executable"]]
if len(paths)!=1:
    raise ValueError("expected one comparison executable")
print(paths[0])
PY
    )
    shasum -a 256 "$bench" > "$out/comparison.sha256"
    run_provider_command "$bench" tests::comparison::compare_providers --exact --nocapture | tee "$out/pairs.log"
    shasum -a 256 -c "$out/comparison.sha256" "$out/release.sha256" "$out/inputs.sha256"
    python3 -ISB "$dir/verify.py" "$out" "$mode" | tee "$out/summary.txt"
    (cd "$out"; shasum -a 256 *.txt *.log *.sha256 > SHA256SUMS)
done
rm "$example"
trap - EXIT
git diff --exit-code HEAD -- Cargo.lock crates/q-periapt-sdk crates/q-periapt-mlkem-native-sys
