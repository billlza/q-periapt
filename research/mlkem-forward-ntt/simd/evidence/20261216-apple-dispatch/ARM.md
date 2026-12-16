# AArch64 build comparison

Both locked builds use rustc 1.98.1 on the same Apple Silicon machine and the same ML-KEM dispatcher fixture from [#252](https://github.com/billlza/q-periapt/pull/252). Source inputs are the sys subtree, dependency manifests, root lock and release profiles at [75a04e75](https://github.com/billlza/q-periapt/commit/75a04e7553f487fe1d5c35f0fcc4716a910bcbbd) (parent) and [2f851475](https://github.com/billlza/q-periapt/commit/2f851475dce0df4e64c2813886f956e13bdda3ed) (accept). The two independent ACVP runs each passed all 180 comparisons.

Both builds selected Armv8.4-A and produced the same native C archive. All 14 file-backed Mach-O sections of the linked dispatcher executables matched byte for byte at identical addresses and offsets. The instruction section contains 325,048 bytes. File hashes differ, including distinct Mach-O UUIDs. This comparison covers the dispatcher executable built here, without making a speed estimate or a claim about x86. See section-report.json for each digest and the corresponding section boundaries.

For replay, check out the two revisions as parent and accept. Build the sys crate in each as described in README.md. For the parent ACVP run, use parent-files.json in place of apple-files.json in the runner. From the directory containing both trees, run the following with the reference data directory as EVIDENCE.

```sh
for lane in parent accept; do
  (
    cd "$lane" || exit 1
    rustc +1.98.1 --edition=2021 -Dwarnings -C opt-level=3 -C lto=thin -C codegen-units=1 -C overflow-checks=yes \
      -L dependency=target/release/deps --extern q_periapt_mlkem_native_sys=target/release/libq_periapt_mlkem_native_sys.rlib \
      ../accept/crates/q-periapt-backends/examples/archive_dispatch.rs -o "../$lane-dispatch"
  )
done
python3 -I -S "$EVIDENCE/compare_apple.py.txt"
```
