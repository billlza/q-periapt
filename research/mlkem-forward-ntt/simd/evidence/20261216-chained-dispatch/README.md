# ML-KEM x86-64 bridge qualification, 16 December 2026

Source [5b7af717](https://github.com/billlza/q-periapt/commit/5b7af7178ce5c2340f1cb25b44c0137bf468ad07). These are standalone GCC 14.2 and GNU ar measurements on a Xeon Platinum 8573C, CPU 8. Each archive links portable, AVX2 and chained AVX-512 together. The CPUID and OS admission test runs before the C calls. The same Python adapter calls each C implementation directly, bypassing Rust dispatch. The common FFI overhead is included. Hosted Cargo archives are separate evidence.

Each tier passed 180 ACVP operations and 150 canonical-key checks, including 75 noncanonical cases. Each pair uses all three tiers in seeded random order. For each level and operation, compute 100 × (1 − 1 / median(control time / chained time)) over 31 batches of 512 calls. The two seeds use the same CPU. They measure short-run variation within one host. The AVX2 control uses its original Keccak implementation. The isolated sampler comparison lives in the sibling public-sampler directory.

The linked operator comparison covers nine entry points and their read-only data with relocations resolved at equal addresses. Constant-time coverage of the active implementation is a separate property. No production key material is used.

## Replay

Use a clean source checkout at the commit above and set EVIDENCE to the absolute directory containing these files. From the repository root run the following commands on a supported Linux host.

```sh
set -eu
python3 "$EVIDENCE/recompute.py.txt"
tmp=$(mktemp -d)
(cd crates/q-periapt-mlkem-native-sys && sh "$EVIDENCE/build.sh" "$tmp/release")
(cd crates/q-periapt-mlkem-native-sys && sh "$EVIDENCE/build.sh" "$tmp/checked" -fsanitize=undefined -fno-sanitize-recover=all)
scripts=research/mlkem-forward-ntt/simd/matched
python3 "$scripts/check_objects.py" --archive "$tmp/release/libq_periapt_mlkem_native.a"
python3 "$scripts/verify_archive.py" --archive "$tmp/checked/libq_periapt_mlkem_native.a" --ubsan
for seed in 203032 203033; do
    python3 "$scripts/verify_archive.py" --archive "$tmp/release/libq_periapt_mlkem_native.a" --seed "$seed"
done
```
