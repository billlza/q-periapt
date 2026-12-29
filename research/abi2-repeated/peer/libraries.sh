#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
set -euo pipefail
root=$PWD
src=$(cd "$1" && pwd)
shift
mkdir -p libs
export CARGO_TARGET_DIR="$root/target"
export CARGO_TERM_COLOR=never
export QPERIAPT_PYTHON="$(command -v python3)"
cd "$src"
if [[ $(uname -s) == Darwin ]]; then
  ffi=libq_periapt_ffi.2.dylib
  file=libq_periapt_ffi_abi2.dylib
  platform=macos
  flags=(-C "link-arg=-Wl,-install_name,@rpath/$ffi" -C "link-arg=-Wl,-compatibility_version,2.0.0" -C link-arg=-Wl,-x -C "link-arg=-Wl,-current_version,2.0.0")
else
  ffi=libq_periapt_ffi.so.2
  file=libq_periapt_ffi_abi2.so
  platform=linux
  flags=(-C "link-arg=-Wl,-soname,$ffi")
fi
cargo fmt --check -p q-periapt-sdk -p q-periapt-ffi
for p in "$@"; do
  for mode in compact basic direct enabled; do
    opt=
    case "$mode" in
      compact) opt=repeated-peer-compact;;
      basic) opt=repeated-peer;;
      enabled) opt=q-periapt-sdk/prepared-peer;;
    esac
    if [[ $p == aws ]]; then opt="${opt:+$opt,}aws-lc-sdk"; fi
    args=(-p q-periapt-ffi --release --locked)
    if [[ -n $opt ]]; then args+=(--features "$opt"); fi
    dst=$root/libs/$p/$mode
    mkdir -p "$dst"
    echo "Building $p $mode $opt"
    cargo rustc "${args[@]}" --crate-type cdylib -- "${flags[@]}"
    cp "$CARGO_TARGET_DIR/release/$file" "$dst/$ffi"
    sh artifact/python-run.sh artifact/c_abi_contract.py --platform "$platform" --library "$dst/$ffi"
    wc -c "$dst/$ffi"
    if [[ "$mode" != enabled ]]; then
      cargo test "${args[@]}" --lib
      cargo clippy "${args[@]}" --all-targets -- -D warnings
    fi
  done
done
for opt in repeated-peer repeated-peer-compact repeated-peer-compact,aws-lc-sdk; do
  cargo test -p q-periapt-sdk --locked --release --lib --features "$opt"
  cargo clippy -p q-periapt-sdk --locked --release --lib --features "$opt" -- -D warnings
done
