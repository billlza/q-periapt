#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
pair="$here/../compact-pairs"
test "$(uname -m)" = arm64
test "$(uname -s)" = Darwin
work=$(mktemp -d)
printf 'Temporary build directory %s\n' "$work"
mkdir -p "$work/build/src"
if [[ $# == 2 ]]; then
    cp "$1" "$work/control-sdk.rs"
    cp "$2" "$work/candidate-sdk.rs"
else
    git show 47dc63113b5e5a846f072eac0fea76dab309c3c1:crates/q-periapt-sdk/src/lib.rs > "$work/control-sdk.rs"
    git show e8cd1aa9130f826fe3525fee7722504d5fbd26cb:crates/q-periapt-sdk/src/lib.rs > "$work/candidate-sdk.rs"
fi
cd "$work"
shasum -a 256 control-sdk.rs candidate-sdk.rs
cp "$pair/Cargo.toml.txt" build/Cargo.toml
cp "$pair/Cargo.lock.txt" build/Cargo.lock
python3 -I -S -B "$here/independent.py" control-sdk.rs candidate-sdk.rs . > inputs.txt
diff -u "$here/input-hashes.txt" inputs.txt
export RUSTFLAGS="-D warnings"
for name in control candidate; do
    cp "$name.rs" build/src/main.rs
    (cd build && cargo +1.98.1 rustc --locked --release -- -C save-temps)
    cp build/target/release/compact-validation "$name"
    "./$name"
    objects=(build/target/release/deps/compact_validation-*.compact_validation.*.rcgu.o)
    test "${#objects[@]}" = 1
    cp "${objects[0]}" "$name.o"
done
python3 -I -S -B "$here/identity.py"
