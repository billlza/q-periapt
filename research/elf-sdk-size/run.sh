#!/usr/bin/env bash
set -euo pipefail
unset LD_LIBRARY_PATH LD_PRELOAD
export LC_ALL=C
ffi=libq_periapt_ffi.so.2
jni=libqperiapt_jni_abi2.so
src="$PWD"
testdir="$src/target/bench/research/elf-sdk-size"
bench="$testdir"
dir="$src/bindings/android"
package="q-periapt-c-abi2-0.2.1-$EXPECTED_TARGET"
file="$src/target/qperiapt-c-abi2/$package"
orig="$src/target/$EXPECTED_TARGET/release/libq_periapt_ffi_abi2.so"
llvm="$(rustc --print sysroot)/lib/rustlib/$EXPECTED_TARGET/bin/llvm-strip"
mkdir -p target/compare/results
cd target/compare
ln -s "$src" src
pkg=dev/qperiapt/android
class=dev.qperiapt.android.QPeriaptSDKTest
original="$dir/src/test/java/$pkg/QPeriaptSDKTest.java"
java="$dir/src/main/java/$pkg"
fixture="$PWD/src/bindings/signed-policy-vectors.json"
inc="$PWD/src/crates/q-periapt-ffi/include"
mkdir -p base trimmed classes tests
{ lscpu | tee results/cpu.txt; "$llvm" --version; cc --version; java -version; git -C src rev-parse HEAD; } >results/host.txt 2>&1
grep -E 'Model name' results/cpu.txt || true
cp "$orig" "base/$ffi"
tar -xOzf "$file.tar.gz" "$package/lib/$ffi" > "trimmed/$ffi"
cmp "trimmed/$ffi" "$file/lib/$ffi"
"$llvm" --discard-all -o check.so "$orig"
cmp check.so "trimmed/$ffi"
sha256sum "$file.tar.gz" "base/$ffi" "trimmed/$ffi" | tee results/input.txt
python3 -I "$testdir/inspect_elf.py" compare
{
  sed '/^    public static void main(/,$d' "$original"
  cat "$bench/full.java.inc"
  sed -n '/^    public static void main(/,/QPeriaptSDKTest test = new QPeriaptSDKTest(Files.readString(Path.of(args\[0\])));/p' "$original"
  printf '        test.full();\n    }\n}\n'
} >QPeriaptSDKTest.java
javac --release 11 -encoding UTF-8 -Xlint:all -Werror -d classes "$java"/*.java QPeriaptSDKTest.java
javac --release 11 -encoding UTF-8 -Xlint:all -Werror -d tests "$java"/*.java "$original"
cc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -fvisibility=hidden -shared \
   -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/linux" -I"$inc" \
   "$dir/jni/qperiapt_jni.c" -Lbase -l:"$ffi" -Wl,-z,defs -Wl,-rpath,'$ORIGIN' -o "$jni"
for app in smoke sdk_smoke; do
  cc -std=c11 -Wall -Wextra -Wpedantic -Werror -I"$inc" -I"$PWD/src/bindings/c" \
    "src/bindings/c/$app.c" -Lbase -l:"$ffi" -Wl,-rpath,'$ORIGIN' -o "$app"
done
for role in base trimmed; do
  d="$PWD/$role"
  ln -s "$ffi" "$d/libq_periapt_ffi_abi2.so"
  cp "$jni" smoke sdk_smoke "$d/"
  for exe in smoke sdk_smoke "$jni"; do
    ldd "$d/$exe" | tee "results/$role-$exe.ldd" | grep -F "$ffi => $d/$ffi "
    if [[ "$exe" != "$jni" ]]; then "$d/$exe" | tee "results/$role-$exe.txt"; fi
  done
  java -Xcheck:jni -Djava.library.path="$d" -cp tests "$class" "$fixture" > "results/$role-host.txt" 2>&1
  grep -Fx "SDK_ANDROID_JNI_HOST_PASS cases=8" "results/$role-host.txt"
done
python3 -I "$testdir/measure.py" run
python3 -I "$testdir/measure.py" replay | diff -u results/summary.csv -
(cd results && sha256sum *.txt *.csv *.ldd > SHA256SUMS)
