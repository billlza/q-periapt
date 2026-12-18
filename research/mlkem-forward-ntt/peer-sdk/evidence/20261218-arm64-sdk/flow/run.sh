#!/usr/bin/env bash
# Verify the unchanged archive used by the public release API consumer.
set -euo pipefail
export LC_ALL=C
p=research/mlkem-forward-ntt/peer-sdk
d="$p/archive-dataflow"
src=crates/q-periapt-mlkem-native-sys
out="$RUNNER_TEMP/peer-flow"
mkdir "$out"
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
git diff --exit-code HEAD -- crates Cargo.lock Cargo.toml
git rev-parse HEAD HEAD^{tree} > "$out/revisions.txt"
rustc -vV > "$out/rustc.txt"
grep -Fx 'release: 1.98.1' "$out/rustc.txt"
valgrind --version > "$out/memcheck.txt"
lscpu > "$out/cpu.txt"
profile=${1:?expected release profile}
wanted=portable-c+qp-768-one-shot
features=prepared-peer,portable-one-shot
case "$profile/$(uname -m)" in
    gcc/x86_64|clang-23/x86_64)
        export CC_x86_64_unknown_linux_gnu=$profile ;;
    arm-musl/aarch64)
        export CARGO_BUILD_TARGET=aarch64-unknown-linux-musl
        export CC_aarch64_unknown_linux_musl=musl-gcc
        export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc
        rustup target add "$CARGO_BUILD_TARGET" --toolchain 1.98.1 ;;
    arm-native/aarch64)
        features=prepared-peer
        wanted=aarch64-native-arith+fips202-v8a-scalar ;;
    *) exit 2 ;;
esac
printf '%s\n' "$profile" "$features" "${CARGO_BUILD_TARGET:-host}" > "$out/profile.txt"
export CARGO_TARGET_DIR="$RUNNER_TEMP/peer-build" RUSTFLAGS="-D warnings"
example=crates/q-periapt-sdk/examples/qp_receipt.rs
mkdir -p "$(dirname "$example")"
test ! -e "$example" && test ! -L "$example"
( set -C; cat "$p/provider-comparison/release.rs.in" > "$example" )
trap 'rm -f "$example"' EXIT
cargo build --locked --release -p q-periapt-sdk --features "$features" --example qp_receipt
rm "$example"
trap - EXIT
target="$CARGO_TARGET_DIR/${CARGO_BUILD_TARGET:+$CARGO_BUILD_TARGET/}release"
archives=("$target"/build/q-periapt-mlkem-native-sys-*/out/libq_periapt_mlkem_native.a)
test "${#archives[@]}" -eq 1
archive=${archives[0]}
test -s "$archive"
readelf -p .comment "$archive" > "$out/compiler.txt"
if [[ $profile == clang-23 ]]; then grep -qi 'clang version 23\.' "$out/compiler.txt"; fi
ar t "$archive" > "$out/objects.txt"
sha256sum "$archive" "$target/examples/qp_receipt" > "$out/release.sha256"
sha256sum "$src"/src/{peer_inverse,prepared_peer,portable_one_shot}.h Cargo.lock "$p"/{provider-comparison/release.rs.in,compact-dataflow/mark.c} "$d"/{driver.c,run.sh} > "$out/sources.sha256"
"$target/examples/qp_receipt" | tee "$out/receipt.log"
grep -Fx "RELEASE,mlkem-native-2.1.0/$wanted,16,512,256,768" "$out/receipt.log"
sha256sum -c "$out/release.sha256"
# The musl profile links exactly the Cargo-built Arm object into a glibc
# driver so that the Linux Memcheck runtime and its mark controls are shared.
cc -O2 -std=c11 -Wall -Wextra -Werror -I"$src/src" -I"$src/vendor/mlkem-native" \
    "$d/driver.c" "$p/compact-dataflow/mark.c" "$archive" -o "$out/probe"
sha256sum "$out/probe" > "$out/probe.sha256"
sh artifact/python-run.sh - <<'PY' > "$out/fixtures.bin"
from pathlib import Path
import json, sys
cases = json.loads(Path("crates/q-periapt-backends/vectors/acvp-ml-kem-768.json").read_bytes())["encap"]
if len(cases) != 25:
    raise ValueError("vector count")
for case in cases:
    for field, size in (("ek",1184),("m",32),("c",1088),("k",32)):
        value = bytes.fromhex(case[field])
        if len(value) != size:
            raise ValueError(field)
        sys.stdout.buffer.write(value)
PY
test "$(wc -c < "$out/fixtures.bin")" = 58400
sha256sum "$out/fixtures.bin" > "$out/fixtures.sha256"
opts=(--tool=memcheck --leak-check=no --track-origins=yes --expensive-definedness-checks=yes --default-suppressions=no --error-limit=no)
for mode in control direct prepared; do
    rc=0
    log="$out/$mode.log"
    sha256sum -c "$out"/{fixtures,release,probe}.sha256
    valgrind "${opts[@]}" --error-exitcode=99 "$out/probe" "$mode" <"$out/fixtures.bin" >"$log" 2>&1 || rc=$?
    echo "$mode $rc" >> "$out/status.txt"
    tail -n 12 "$log"
    sha256sum -c "$out"/{fixtures,release,probe}.sha256
    test "$(grep -c 'ERROR SUMMARY:' "$log")" = 1
    if [[ $mode == control ]]; then
        test "$rc" -eq 99
        grep -Fx 'CONTROL marked=32' "$log"
        grep -F 'Uninitialised byte(s) found during client check request' "$log"
        grep -E '^==[0-9]+== ERROR SUMMARY: 1 errors from 1 contexts \(suppressed: 0 from 0\)$' "$log"
    else
        test "$rc" -eq 0
        grep -Fx "MATCH mode=$mode vectors=25 marked=32 result_flow=25" "$log"
        grep -E '^==[0-9]+== ERROR SUMMARY: 0 errors from 0 contexts \(suppressed: 0 from 0\)$' "$log"
    fi
done
sha256sum -c "$out/sources.sha256"
git diff --exit-code HEAD -- crates Cargo.toml Cargo.lock
rm "$out/probe" "$out/fixtures.bin"
(cd "$out" && sha256sum *.txt *.sha256 *.log > SHA256SUMS)
