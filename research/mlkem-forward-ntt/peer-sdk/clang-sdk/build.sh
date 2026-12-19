#!/usr/bin/env bash
set -euo pipefail
h=$(cd "$(dirname "$0")" && pwd)
export CC_x86_64_unknown_linux_gnu=clang-23 RUSTFLAGS='-D warnings'
src=$1
dest=$2
export CARGO_TARGET_DIR=$3
out=$4
mkdir -p "$dest" "$out"
cd "$src"
test "$(git rev-parse HEAD^{tree})" = 97d1c2b851c9025a5e6c5655e9af01ce66f0f905
git diff --exit-code HEAD -- Cargo.toml Cargo.lock crates
f=crates/q-periapt-sdk/examples/qp_sdk_profile.rs
mkdir -p "$(dirname "$f")"
test ! -e "$f"
(set -C;cat "$h/consumer.rs" > "$f")
trap 'rm -f "$f"' EXIT
for label in default23 oneshot23 peer23 both23;do
  case "$label" in
    default23) args=() ;;
    oneshot23) args=(--features portable-one-shot) ;;
    peer23) args=(--features prepared-peer) ;;
    both23) args=(--features prepared-peer,portable-one-shot) ;;
  esac
  cargo build --locked --release -p q-periapt-sdk "${args[@]}" --example qp_sdk_profile
  cp "$CARGO_TARGET_DIR/release/examples/qp_sdk_profile" "$dest/$label"
  {
    git rev-parse HEAD HEAD^{tree}
    echo "$RUSTFLAGS ${args[*]}"
    clang-23 --version
    sha256sum "$f" "$dest/$label"
    rustc -vV
  } > "$out/$label.build"
done
git diff --exit-code HEAD -- Cargo.toml Cargo.lock crates
