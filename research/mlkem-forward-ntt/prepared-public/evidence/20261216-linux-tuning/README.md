# Portable-source timing on Neoverse N2 and Xeon 6975P-C

## Neoverse N2

[Job](https://github.com/billlza/q-periapt/actions/runs/49748273938/job/153253107085) · [Source](https://github.com/billlza/q-periapt/commit/e0c67d976b01f48a0ed066c451017a0b7e8dfa4f) · [Raw blocks and build records](https://github.com/billlza/q-periapt/actions/runs/49748273938/artifacts/16974838140) · [48 summaries](arm64.csv) · [Earlier V3 and Xeon](../20261216-linux-packing/)

Both sides used pre-expanded keys. RustCrypto 0.3.8 was compiled with CPU tuning and release overflow checks off for the benchmark. Baseline C used the compiler's default architecture and no ISA-specific kernels. The host variant added -mcpu=native on the same runner. The paired variant uses compiler vector extensions.

| ML-KEM-768 | Baseline C median in µs | Gap to RustCrypto | Blocks won | Host-tuned C gap | Blocks won |
|---|---:|---:|---:|---:|---:|
| Original | 9.492–9.503 | +12.56% to +12.83% | 0/64 | +15.19% to +15.46% | 0/64 |
| Direct packing | 8.234–8.241 | −2.36% to −2.04% | 64/64 | −0.35% to −0.33% | 62/64 |
| Direct and serial SHAKE | 8.056–8.057 | −4.21% to −4.18% | 64/64 | −2.99% to −2.69% | 63/64 |
| Direct and paired Keccak | 9.291–9.293 | +10.16% to +10.40% | 0/64 | +11.44% | 0/64 |

Gaps use 100 × (1 / median(RustCrypto time / Q-Periapt time) − 1) across 32 paired blocks per seed. Negative values indicate shorter time for Q-Periapt. The two seeds on this machine describe a single run. Each block timed 256 deterministic encapsulations. Tests compared the ciphertexts and secrets before measuring them. The SDK uses the direct packing change on its 64-bit portable path. Serial SHAKE and paired Keccak remain experiments. The native ARM assembly path is separate. The earlier Neoverse V3 runner favored serial over paired as well, but RustCrypto led on V3.

Run `python3 -I -S -B replay.py` for the per-seed gaps and block counts. Full job ZIP SHA-256 is `1dacb787bb162c5a36981a6a2e8951581f8e4f7428912dce7773421247a1a9bc`.

## Intel Xeon 6975P-C

[Job](https://github.com/billlza/q-periapt/actions/runs/49748273938/job/153253107448) · [72 summaries](x86_64.csv) · [Raw blocks and build records](https://github.com/billlza/q-periapt/actions/runs/49748273938/artifacts/16975223482)

The same RustCrypto configuration was used throughout. Host C adds `-march=native`. Wide also sets `-mprefer-vector-width=512`. These last two builds target this runner only. They are ineligible as portable distribution binaries.

| ML-KEM-768 | Baseline µs | Host µs | Wide µs | Wide gap to RustCrypto |
|---|---:|---:|---:|---:|
| Original | 11.444–11.496 | 7.341–7.344 | 6.872–6.902 | +89.61% to +93.96% |
| Direct | 10.201–10.204 | 6.194–6.197 | 5.739–5.753 | +60.81% to +64.19% |
| Direct and serial | 9.958–9.975 | 6.074–6.085 | 5.587–5.618 | +53.20% to +55.90% |
| Direct and paired | 9.684–9.696 | 5.445–5.460 | 4.969–5.004 | +43.93% to +45.69% |

The pair of compiler vector lanes wins among the four C variants on this host under each flag set. Its baseline binary still takes 2.80–2.83 times RustCrypto time. The remaining gap motivates testing four lanes within a single permutation, independently of the compiler's preferred width. Full job ZIP SHA-256 is `da6201522f783f97063875e0264cbbb4138729aec75f2a0349b33b104cf4fa37`.
