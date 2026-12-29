#!/usr/bin/env bash
set -euo pipefail
bench="$PWD/research/sdk-jni-e2e"
out="$RUNNER_TEMP/results"
build="$RUNNER_TEMP/sdk-build"
mkdir -p "$out" "$build"
test "$(git -C ../base rev-parse HEAD)" = "$(git rev-parse HEAD~2)"
test "$(git -C ../candidate rev-parse HEAD)" = "$(git rev-parse HEAD~1)"
cmp ../base/Cargo.lock ../candidate/Cargo.lock
cmp ../base/bindings/signed-policy-vectors.json ../candidate/bindings/signed-policy-vectors.json
{
    git rev-parse HEAD HEAD~1 HEAD~2
    lscpu
    rustc -vV
    cargo --version
    gcc --version
    clang --version
    "$JAVA_HOME/bin/java" -version
    "$JAVA_HOME/bin/javac" -version
    sha256sum "$bench"/* ../base/Cargo.lock ../base/bindings/signed-policy-vectors.json
} 2>&1 | tee "$out/host.txt"

pkg=dev/qperiapt/android
class=dev.qperiapt.android.QPeriaptSDKTest
ffi=libq_periapt_ffi_abi2.so
jni=libqperiapt_jni_abi2.so
unset LD_LIBRARY_PATH LD_PRELOAD
for role in base candidate; do
    src=$(cd "../$role" && pwd)
    d="$build/$role"
    mkdir -p "$d/classes" "$d/test"
    original="$src/bindings/android/src/test/java/$pkg/QPeriaptSDKTest.java"
    java="$src/bindings/android/src/main/java/$pkg"
    # Build the stock smoke and a separate copy with only the entry point changed.
    {
        sed '/^    public static void main(/,$d' "$original"
        cat "$bench/full.java.inc"
        sed -n '/^    public static void main(/,/QPeriaptSDKTest test = new QPeriaptSDKTest(Files.readString(Path.of(args\[0\])));/p' "$original"
        printf '        test.full();\n    }\n}\n'
    } >"$d/QPeriaptSDKTest.java"
    "$JAVA_HOME/bin/javac" --release 11 -Xlint:all -Werror -d "$d/classes" "$java"/*.java "$d/QPeriaptSDKTest.java"
    "$JAVA_HOME/bin/javac" --release 11 -Xlint:all -Werror -d "$d/test" "$java"/*.java "$original"
    cp "$bench/repeated_root.rs" "$src/crates/q-periapt-ffi/examples/"
    export CARGO_TARGET_DIR="$d/target"
    for provider in default aws; do
        dist="$d/$provider"
        mkdir -p "$dist"
        args=(--release --locked -p q-periapt-ffi)
        if [[ "$provider" = aws ]]; then args+=(--features aws-lc-sdk); fi
        (
            cd "$src"
            cargo build "${args[@]}" --lib --example repeated_root
            cargo test "${args[@]}" --lib
        ) 2>&1 | tee "$out/$role-$provider.log"
        cp "$CARGO_TARGET_DIR/release/$ffi" "$dist/"
        cp "$CARGO_TARGET_DIR/release/examples/repeated_root" "$dist/"
        sha256sum "$dist/$ffi" "$dist/repeated_root" >> "$out/builds.txt"
        stat -c '%s %n' "$dist/$ffi" >> "$out/sizes.txt"
        for cc in gcc clang; do
            lib="$dist/$cc"
            mkdir -p "$lib"
            cp "$dist/$ffi" "$lib/"
            "$cc" -O3 -std=c11 -Wall -Wextra -Werror -fPIC -fvisibility=hidden -shared \
                -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/linux" -I"$src/crates/q-periapt-ffi/include" \
                "$src/bindings/android/jni/qperiapt_jni.c" -L"$lib" -lq_periapt_ffi_abi2 \
                -Wl,-z,defs -Wl,-rpath,'$ORIGIN' -o "$lib/$jni"
            sha256sum "$lib/$ffi" "$lib/$jni" >> "$out/builds.txt"
            stat -c '%s %n' "$lib/$jni" >> "$out/sizes.txt"
            ld="$out/$role-$provider-$cc.ldd"
            ldd "$lib/$jni" > "$ld"
            grep -F "$ffi => $lib/$ffi " "$ld"
            check="$out/$role-$provider-$cc.smoke"
            "$JAVA_HOME/bin/java" -Xcheck:jni -Djava.library.path="$lib" -cp "$d/test" \
                "$class" "$src/bindings/signed-policy-vectors.json" >"$check" 2>&1
            grep -Fx 'SDK_ANDROID_JNI_HOST_PASS cases=8' "$check"
        done
    done
done
cmp "$build/base/QPeriaptSDKTest.java" "$build/candidate/QPeriaptSDKTest.java"
sh artifact/python-run.sh "$bench/measure.py" "$out" "$build"
sh artifact/python-run.sh "$bench/measure.py" "$out" | diff -u "$out/summary.csv" -
(cd "$out" && sha256sum *.csv *.txt *.log *.smoke *.ldd > SHA256SUMS)
