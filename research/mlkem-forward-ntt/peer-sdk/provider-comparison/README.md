# Same-worker comparison of ML-KEM-768 providers

Run `bash research/mlkem-forward-ntt/peer-sdk/provider-comparison/run.sh` from a clean, disposable checkout with RUNNER_TEMP pointing at an empty temporary directory. Use the workflow toolchain. The runner first builds a public-API consumer against the repository lock in release mode. It records the executable and input SHA-256 digests and checks them again after the run. Sixteen independently generated recipients each execute 16 Compact, 16 Full and 16 Compact encapsulation and decapsulation round trips using system randomness. The signed policy is a fixture. No keys or protocol outputs are logged.

The provider identity comes from the descriptor used for expansion and encapsulation. The consumer checks this value against the runtime selector and reads back the table after each change. On Linux x86-64 the script runs the portable profile and an additional dispatch build. Read the provider name in each record before making an ISA claim. A portable result under dispatch only qualifies portable execution. The receipt establishes executable identity and functional coverage. It makes no constant-time claim.

## Optional Linux x86-64 one-shot run

Use a fresh checkout and a fresh `RUNNER_TEMP` on an x86-64 GNU/Linux runner.
Run the following at the repository root with the same compiler for both builds.

```sh
dir=research/mlkem-forward-ntt/peer-sdk/provider-comparison
bash "$dir/run.sh" --portable-one-shot
out="$RUNNER_TEMP/results/portable-one-shot"
(cd "$out" && shasum -a 256 -c SHA256SUMS)
python3 -ISB "$dir/verify.py" "$out" portable-one-shot
```

Both builds select `prepared-peer,portable-one-shot` without native dispatch.
The release example adds 16 public-API Direct round trips with system randomness
before reporting `ONE_SHOT`. Both that receipt and the two measurement seeds must
report `mlkem-native-2.1.0/portable-c+qp-768-one-shot`. The build selects that ID
alongside the header that routes ordinary 768 encapsulation through
`qpn_portable_one_shot`. The ID does not identify the CPU instructions executed.
Only `kem_*` and `direct_*` time the ordinary path. The three prepared cases
remain separate controls. The original no-argument run keeps its previous modes.

## Split Linux x86-64 run

Use a fresh checkout and an empty runner directory, as above.

```sh
dir=research/mlkem-forward-ntt/peer-sdk/provider-comparison
bash "$dir/run.sh" --split
out="$RUNNER_TEMP/results/split"
(cd "$out" && shasum -a 256 -c SHA256SUMS)
python3 -ISB "$dir/verify.py" "$out" split
```

The SDK and comparison fixture both enable `prepared-peer,linux-x86_64-split`.
The release example must complete 16 Direct round trips and 768 prepared
round trips. Both seed records and both release records must identify
`mlkem-native-2.1.0/x86_64-avx2+qp-768-one-shot`. Classify the host using
the recorded CPU flags. The provider name alone cannot establish that the
machine lacks AVX-512VL. The paired timings measure encapsulation within
the same SDK. Key generation and decapsulation are covered by the release
checks and timed separately by sdkbench.

## Paired measurements

A temporary package copies the current SDK source, inserts one test-only generic adapter and adds two independent ML-KEM implementations. It has its own lock to keep the normal SDK dependencies and the existing expanded-key oracle intact. The release and measurement executables have separate hashes. Both use optimization level 3, thin LTO, one codegen unit and overflow checks.

- `kem_rc` and `kem_lc` compare ordinary ML-KEM-768 encapsulation from encoded public keys with RustCrypto ml-kem 0.3.8 and libcrux-ml-kem 0.0.8. All arms validate the public key. The libcrux build enables simd128 on arm64 and simd256 on x86-64 and uses its runtime API.
- `direct_rc` and `direct_lc` change only the ML-KEM provider inside the same one-shot ContextBound SDK. Both arms use the SDK's private `DirectHash` selector. On Linux x86-64 with `prepared-peer`, that selects the native incremental SHA3-256. Other targets retain the Rust streaming hash. Older Linux x86-64 runs that used different hashes on the two arms include that difference in the provider comparison. The comparison covers the ML-KEM adapters within this SDK.
- `warm_rc`, `compact_rc` and `full_rc` compare pre-expanded native and RustCrypto public keys, using the same ordinary, Compact or Full X25519 path respectively. Setup is excluded. The prepared cases use the same digest implementation and table on both sides.

Each seed runs a warm-up and 32 measured blocks per case. Within each block all four passes receive identical publicly derived bytes. The two providers alternate between outer and inner positions (ABBA and BAAB). The timer excludes random-byte generation, allocation of the enclosing result vector, equality checks and final result disposal. It includes the SDK's entropy-buffer copies. Every ciphertext and shared secret must match across all four passes. There are 18,432 workload-input pairs and 73,728 timed operations per profile. Some workloads deliberately share input bytes.

Run `python3 -ISB verify.py <extracted-profile-directory> <portable|dispatch|linux-arm|apple|portable-one-shot|split>` from this directory. Each row gives case, seed, median native and comparison microseconds per call, median paired percentage reduction, native-outer and native-inner reductions, wins and blocks. A negative value means the comparison implementation was faster. The reviewer should check both seeds, both orders and each architecture. The verifier enforces correctness and data completeness without a speed threshold on shared runners.
