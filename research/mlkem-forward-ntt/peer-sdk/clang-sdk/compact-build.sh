#!/usr/bin/env bash
set -euo pipefail
h=$(cd "$(dirname "$0")" && pwd)
label=$1
cd "$2"
export CARGO_TARGET_DIR=$3 CC_aarch64_unknown_linux_gnu=clang-${label: -2}
export RUSTFLAGS='-D warnings'
dest=$4
mkdir -p "$dest"
f=crates/q-periapt-sdk/examples/qp_consumer.rs
mkdir -p "$(dirname "$f")"
git diff --exit-code HEAD -- Cargo.toml Cargo.lock crates
test ! -e "$f"
(set -C;cat "$h/compact.rs" > "$f")
trap 'rm -f "$f"' EXIT
cargo build --locked --release -p q-periapt-sdk --features prepared-peer,aarch64-one-shot --example qp_consumer
cp "$CARGO_TARGET_DIR/release/examples/qp_consumer" "$dest/$label"
{
  git rev-parse HEAD HEAD^{tree}
  echo "$RUSTFLAGS"
  "$CC_aarch64_unknown_linux_gnu" --version
  sha256sum "$f" "$dest/$label"
  rustc -vV
} > "$5/$label.build"
