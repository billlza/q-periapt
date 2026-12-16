# Native dispatcher and source census on Apple Silicon

Source revision [2f851475](https://github.com/billlza/q-periapt/commit/2f851475dce0df4e64c2813886f956e13bdda3ed), rustc 1.98.1 (48a229cea), LLVM 22.1.8, aarch64-apple-darwin. The local source fixture uses the PR's 1,270 Rust files, workspace manifests, Cargo.lock, sys package and three ACVP files. The sys build used a private offline cache with the crates.io index entry for the pinned fips204 0.5.1 dependency. That dependency is outside this sys target. No lock or source changes were made to resolve dependencies. Logs substitute $ROOT for the checkout.

The old checkout's six failures in [job 153154126250](https://github.com/billlza/q-periapt/actions/runs/49717893135/job/153154126250) reproduced on the original Rust file inventory. The dispatcher is now a Cargo example. Exactly 1,269 other Rust paths and Git blobs are unchanged. The 68 paper snapshots still require exact source identities. The five focused suites passed 54 + 11 + 20 + 13 + 8 tests. Removing the example from the extracted path set is covered by a negative test. Real hosted CodeQL extraction is separate.

The release sys library passed all 29 unit tests, Clippy with warnings denied, and 180 exact-output ACVP operations. The ACVP runner checks all 188 Git blob identities in apple-files.json before loading local vectors. The dispatcher independently exercised 32 public fixtures at each of three levels and selected `mlkem-native-2.1.0/aarch64-native-arith+fips202-v84a`. These are correctness checks on native Arm.

| Input or output | SHA-256 |
| --- | --- |
| Cargo.lock | 80dbdc3fcf0edea0974cf9742ee4985a2f031e9777a37352f15da630b698551f |
| Release sys rlib | 431c8422595e21add7d53f3c3fb8a9f8eab377d58d3c961d8d2b7d4d23a5be95 |
| Dispatcher executable | afeb1405bdd2b98b87eb75201296533ba2ff06028136aa8a1f8c787494bb30bb |

Use this evidence directory as EVIDENCE and run from a clean source checkout. Use the release profile's ThinLTO flags for direct rustc linkage. Local build paths and tool versions can affect output hashes.

```sh
cargo +1.98.1 build --offline --release --locked -p q-periapt-mlkem-native-sys
cargo +1.98.1 test --offline --release --locked -p q-periapt-mlkem-native-sys
cargo +1.98.1 clippy --offline --locked --release -p q-periapt-mlkem-native-sys --all-targets -- -D warnings
python3 -I -S "$EVIDENCE/check_apple.py.txt" .
rustc +1.98.1 --edition=2021 -Dwarnings -C opt-level=3 -C lto=thin -C codegen-units=1 -C overflow-checks=yes \
  -L dependency=target/release/deps --extern q_periapt_mlkem_native_sys=target/release/libq_periapt_mlkem_native_sys.rlib \
  crates/q-periapt-backends/examples/archive_dispatch.rs -o target/release/dispatch
target/release/dispatch
```
