#!/usr/bin/env bash
set -euo pipefail
p=research/mlkem-forward-ntt/peer-sdk/compact-dataflow
t="$RUNNER_TEMP/bounded"
mkdir -p "$t" "$t/home"
export CARGO_HOME="$t/home"
curl -fsS --retry 3 --proto '=https' https://static.crates.io/crates/curve25519-dalek/curve25519-dalek-5.1.0.crate -o "$t/dalek.crate"
python3 -ISB "$p/entry.py" . "$t/dalek.crate" >"$t/entry.log"
python3 -ISB "$p/bounds.py" . "$t/dalek.crate" >"$t/bounds.log"
python3 -ISB "$p/prepare.py" "$t/dalek.crate" "$t" | tee "$t/identity.txt"
dep="$t/curve25519-dalek-5.1.0"
printf 'paths = ["%s"]\n' "$dep" > "$CARGO_HOME/config.toml"
cargo tree --locked --features prepared-peer -p q-periapt-sdk --prefix none | grep -F "curve25519-dalek v5.1.0 ($dep)" | tee "$t/selected.txt"
export RUSTFLAGS="-D warnings"
cargo test --locked -p q-periapt-sdk --features prepared-peer --lib | tee "$t/tests.log"
grep -F 'test prepared::compact_rows_match_repeated_addition ... ok' "$t/tests.log"
bash "$p/run.sh"
python3 -ISB "$p/reference.py" "$RUNNER_TEMP/compact/verify.log" | tee "$t/independent.log"
cargo test --release --locked -p q-periapt-sdk --features prepared-peer --lib | tee "$t/release.log"
git diff --exit-code HEAD -- Cargo.toml Cargo.lock crates
