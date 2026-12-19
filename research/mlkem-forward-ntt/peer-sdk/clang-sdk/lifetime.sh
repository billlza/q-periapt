#!/usr/bin/env bash
set -euo pipefail
work=$1
dest=$2
cc=$3
h=$(cd "$(dirname "$0")" && pwd)
export CC_x86_64_unknown_linux_gnu="$cc" RUSTFLAGS="-D warnings" CARGO_TARGET_DIR="$work/target"
cd "$work/repo"
cp -R "$work/fixture" "$work/setup-fixture"
python3 -ISB "$h/setup-build.py" "$work/setup-fixture"
(cd "$work/setup-fixture" && sha256sum src/tests.rs src/lib.rs > "$dest/setup-source.sha256")
cargo test --manifest-path "$work/setup-fixture/Cargo.toml" --release --locked --lib --no-run --features prepared-peer,portable-one-shot --message-format=json-render-diagnostics > "$work/setup.jsonl"
bench=$(python3 -ISB - "$work/setup.jsonl" <<'PY'
import json,sys
with open(sys.argv[1]) as f:
    bench,=[x["executable"] for x in map(json.loads,f) if x["reason"]=="compiler-artifact" and x["target"]["name"]=="qp_comparison" and x["profile"]["test"] and x["executable"]]
print(bench)
PY
)
cp "$bench" "$work/lifetime"
sha256sum "$work/lifetime" > "$dest/setup.sha256"
