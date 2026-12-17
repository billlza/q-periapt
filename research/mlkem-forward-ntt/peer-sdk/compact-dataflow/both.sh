#!/usr/bin/env bash
set -euo pipefail
p=research/mlkem-forward-ntt/peer-sdk/compact-dataflow
t="$RUNNER_TEMP/bounded"
lib=crates/q-periapt-sdk/src/lib.rs
examples=crates/q-periapt-sdk/examples
receipt=research/mlkem-forward-ntt/peer-sdk/provider-comparison/release.rs.in
mkdir -p "$t/home" "$examples"
test ! -e "$examples/qp_receipt.rs"
test ! -e "$examples/qp_guard.rs"
git diff --exit-code HEAD -- Cargo.toml Cargo.lock crates
cp "$lib" "$t/stock.rs"
export RUSTFLAGS="-D warnings"
features=prepared-peer
if [[ "$(uname -m)" == x86_64 ]]; then features+=,portable-one-shot; fi
function check_functional {
    (
        side=$1
        export CARGO_TARGET_DIR="$RUNNER_TEMP/target-$side"
        trap 'cp "$t/stock.rs" "$lib"; rm -f "$examples/qp_guard.rs" "$examples/qp_receipt.rs"' EXIT
        cargo tree --locked --features "$features" -p q-periapt-sdk --prefix none | grep -F 'curve25519-dalek v5.1.0' | sort -u >"$t/$side-selected.txt"
        if grep -F '(/' "$t/$side-selected.txt"; then exit 1; fi
        cp "$receipt" "$examples/qp_receipt.rs"
        cargo build --release --locked --features "$features" -p q-periapt-sdk --example qp_receipt
        rm "$examples/qp_receipt.rs"
        python3 -ISB - "$lib" "$p/functional.rs.in" <<'PY'
from pathlib import Path
import sys
lib, tail = map(Path,sys.argv[1:])
s = lib.read_bytes()
if not s.endswith(b"\n}\n") or s.count(b"mod prepared {")!=1:
    raise ValueError("unexpected SDK")
lib.write_bytes(s[:-2]+tail.read_bytes())
PY
        cp "$p/example.rs.in" "$examples/qp_guard.rs"
        cargo build --release --locked --features "$features" -p q-periapt-sdk --example qp_guard
        cd "$CARGO_TARGET_DIR/release/examples"
        sha256sum qp_receipt qp_guard > "$t/$side-executables.txt"
        ./qp_receipt | tee "$t/$side-receipt.log"
        ./qp_guard > "$t/$side.log"
        sha256sum -c "$t/$side-executables.txt"
        cd - >/dev/null
    )
    git diff --exit-code HEAD -- Cargo.toml Cargo.lock crates
}
cp crates/q-periapt-sdk/src/prepared/compact.rs "$t/compact.rs"
rustfmt --edition 2021 "$t/compact.rs"
cp "$t/compact.rs" "$t/compact.txt"
cargo clippy --locked -p q-periapt-sdk --features prepared-peer --all-targets -- -D warnings 2>&1 | tee "$t/clippy.log"
cargo test --locked -p q-periapt-sdk --features prepared-peer --lib | tee "$t/tests.log"
grep -F 'test prepared::compact::compact_rows_match_repeated_addition ... ok' "$t/tests.log"
check_functional width
bash "$p/run.sh"
python3 -ISB "$p/reference.py" "$RUNNER_TEMP/compact/verify.log" | tee "$t/independent.log"
cargo test --release --locked -p q-periapt-sdk --features prepared-peer --lib | tee "$t/release.log"
git diff --exit-code HEAD -- Cargo.toml Cargo.lock crates
python3 -ISB "$p/functional.py" "$RUNNER_TEMP" | tee "$t/functional.log"
