#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
d=$(cd "$(dirname "$0")" && pwd)
o="$RUNNER_TEMP/compact"
mkdir "$o"
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
git rev-parse HEAD HEAD^{tree} > "$o/revisions.txt"
rustc -vV > "$o/compiler.txt"
grep -Fx 'release: 1.98.1' "$o/compiler.txt"
case "$(uname -m)" in
  x86_64|aarch64) uname -m > "$o/platform.txt";;
  *) exit 2;;
esac
valgrind --version >> "$o/platform.txt"
cc -O2 -std=c11 -Wall -Wextra -Werror -c "$d/mark.c" -o "$o/mark.o"
ar rcs "$o/libfixture_mark.a" "$o/mark.o"
lib=crates/q-periapt-sdk/src/lib.rs
example=crates/q-periapt-sdk/examples/compact_dataflow.rs
git diff --exit-code HEAD -- crates Cargo.toml Cargo.lock
test ! -e "$example" && test ! -L "$example"
mkdir -p "$(dirname "$example")"
sha256sum "$lib" Cargo.lock "$d/"{driver.rs.in,boundary.rs.in,mark.c,run.sh} > "$o/sources.txt"
cp "$lib" "$o/original.rs"
cp "$d/driver.rs.in" "$example"
trap 'cp "$o/original.rs" "$lib"; rm -f "$example"' EXIT
python3 -ISB - "$lib" "$d/boundary.rs.in" <<'PY'
from pathlib import Path
import sys
p,f=map(Path,sys.argv[1:])
s=p.read_bytes()
if not s.endswith(b"\n}\n") or s.count(b"mod prepared {") != 1:
    raise ValueError("unexpected SDK layout")
p.write_bytes(s[:-2]+f.read_bytes())
PY
sha256sum "$lib" "$example" "$o/mark.o" > "$o/overlay.txt"
case "$COMPACT_PROFILE" in
  workspace) args=() ;;
  diagnostic)
    # One-factor attribution only. Never use this as the workspace gate.
    args=(--config 'profile.release.package.curve25519-dalek.overflow-checks=false') ;;
  *) exit 2 ;;
esac
printf '%s\n' "$COMPACT_PROFILE" "${args[@]}" > "$o/profile.txt"
RUSTFLAGS="-D warnings" cargo "${args[@]}" rustc --locked --release -p q-periapt-sdk --features prepared-peer --example compact_dataflow -- -L native="$o"
cp target/release/examples/compact_dataflow "$o/probe"
cp "$o/original.rs" "$lib"
rm -f "$example"
trap - EXIT
git diff --exit-code HEAD -- crates Cargo.toml Cargo.lock
sha256sum -c "$o/sources.txt"
cd "$o"
sha256sum probe > executable.sha256
opts=(--tool=memcheck --leak-check=no --track-origins=yes --expensive-definedness-checks=yes --default-suppressions=no)
rc=0
valgrind "${opts[@]}" --error-exitcode=99 ./probe control >control.log 2>&1 || rc=$?
echo "control $rc" > status.txt
cat control.log
test "$rc" -eq 99
grep -Fx 'COMPACT_CONTROL bytes=32' control.log
grep -F 'Uninitialised byte(s) found during client check request' control.log
test "$(grep -c 'ERROR SUMMARY:' control.log)" -eq 1
grep -E '^==[0-9]+== ERROR SUMMARY: 1 errors from 1 contexts \(suppressed: 0 from 0\)$' control.log
sha256sum -c executable.sha256
rc=0
valgrind "${opts[@]}" --error-exitcode=97 ./probe verify >verify.log 2>&1 || rc=$?
echo "verify $rc" >> status.txt
tail -n 16 verify.log
test "$rc" -eq 0
test "$(grep -c 'COMPACT_PASS' verify.log)" -eq 1
grep -Fx 'COMPACT_PASS scalars=64 matches=64 marked_bytes=32 output_flow=64' verify.log
test "$(grep -c 'ERROR SUMMARY:' verify.log)" -eq 1
grep -E '^==[0-9]+== ERROR SUMMARY: 0 errors from 0 contexts \(suppressed: 0 from 0\)$' verify.log
sha256sum -c executable.sha256
sha256sum *.log *.txt executable.sha256 > SHA256SUMS
