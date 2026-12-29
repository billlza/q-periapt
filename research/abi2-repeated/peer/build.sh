#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
set -euo pipefail
if [ "$#" -lt 4 ]; then echo "usage: build.sh SOURCE LIBRARIES FRESH_OUTPUT default [aws]" >&2; exit 2; fi
here=$(cd "$(dirname "$0")" && pwd -P)
src=$(cd "$1" && pwd -P)
libs=$(cd "$2" && pwd -P)
mkdir "$3"
root=$(cd "$3" && pwd -P)
shift 3
cd "$root"
unset LD_LIBRARY_PATH LD_PRELOAD DYLD_LIBRARY_PATH DYLD_INSERT_LIBRARIES JAVA_TOOL_OPTIONS _JAVA_OPTIONS JDK_JAVA_OPTIONS
export LC_ALL=C
mkdir fixture results classes
case "$(uname -s)" in
  Darwin)
    java_home=$(/usr/libexec/java_home -v 21)
    platform=darwin
    ext=dylib
    ffi=libq_periapt_ffi.2.dylib
    shared=(-dynamiclib)
    linker=(-Wl,-rpath,@executable_path)
    { uname -sm; /usr/sbin/system_profiler SPHardwareDataType | grep -E "Chip:|Model Identifier:|Total Number of Cores:|Memory:"; sw_vers; } >results/host.txt
    ;;
  Linux)
    java_home=${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")}
    platform=linux
    ext=so
    ffi=libq_periapt_ffi.so.2
    shared=(-shared -Wl,-z,defs)
    linker=(-Wl,-rpath,'$ORIGIN')
    { uname -sm; lscpu; } >results/host.txt
    ;;
  *) echo "Expected Darwin or Linux" >&2; exit 2 ;;
esac
java="$java_home/bin/java"
printf '%s\n' "$java" >java-path
"$java" -version >>results/host.txt 2>&1
cc --version >>results/host.txt 2>&1
python3 --version >>results/host.txt 2>&1
java_source="$src/bindings/android/src/main/java/dev/qperiapt/android"
inc="$src/crates/q-periapt-ffi/include"
alias_name="libq_periapt_ffi_abi2.$ext"
jni="libqperiapt_jni_abi2.$ext"
printf '%s\n' "$@" >results/providers
for p in "$@"; do
    case "$p" in default|aws) ;; *) echo "bad provider" >&2; exit 2 ;; esac
    for arm in direct enabled basic compact; do
        d="$root/$p/$arm"
        mkdir -p "$d"
        from="$libs/$p/$arm/$alias_name"
        if [ ! -f "$from" ]; then from="$libs/$p/$arm/$ffi"; fi
        test -f "$from"
        cp -L "$from" "$d/$ffi"
        cmp "$from" "$d/$ffi"
        ln -s "$ffi" "$d/$alias_name"
    done
done
python3 -IB - "$src" <<'PY'
import json,sys,re
from pathlib import Path
s=Path(sys.argv[1])/'bindings'
v=json.loads((s/'signed-policy-vectors.json').read_text())
h=(s/'c/signed_policy_fixture.h').read_text()
for name in ['policy_toml','signature','verification_key']:
    val=v[name].encode() if name=='policy_toml' else bytes.fromhex(v[name])
    text=h.split('QP_TEST_'+name.upper()+'[] = {')[1].split('}')[0]
    assert val==bytes(int(x,16) for x in re.findall(r'0x([0-9a-fA-F]{2})',text))
    Path('fixture',name.removesuffix('_toml')).write_bytes(val)
PY
"$java_home/bin/javac" --release 11 -encoding UTF-8 -Xlint:all -Werror -d classes "$java_source"/*.java "$here/PeerCycles.java"
common=(-std=c11 -O3 -Wall -Wextra -Werror "-I$inc")
cc "${common[@]}" -Wpedantic -I"$src/bindings/c" "$here/cycle.c" \
    -L"$1/direct" -lq_periapt_ffi_abi2 "${linker[@]}" -o cycle
cc "${common[@]}" -fPIC -fvisibility=hidden "${shared[@]}" \
    -I"$java_home/include" -I"$java_home/include/$platform" \
    "$src/bindings/android/jni/qperiapt_jni.c" -L"$1/direct" -lq_periapt_ffi_abi2 \
    "${linker[@]}" -o "$jni"
for p in "$@"; do
    for arm in direct enabled basic compact; do
        cp cycle "$jni" "$root/$p/$arm/"
    done
done
python3 -IB "$here/measure.py" check "$root"
