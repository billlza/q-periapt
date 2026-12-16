# Default and host-tuned ML-KEM-768 with pre-expanded public keys

[Driver](https://github.com/billlza/q-periapt/blob/c5fa5571274f2092cca5fd97af1dcbde52466035/research/mlkem-forward-ntt/prepared-public/cpu-tuning/combined.py) · [All ratios](results.txt) · [Arithmetic checks](../20261216-transforms/)

Each baseline row uses the C and Rust compiler defaults for its architecture. The host rows tune both compilers for the current runner. Wide adds a C vectorization preference of 512 bits to the host build. No CPU-specific binary is selected for release. The benchmark alone turns off Rust overflow checks. Both implementations reuse decoded public keys and check ciphertext and secret equality on the same deterministic inputs before timing.

| Host | Flags and variant | Median µs | Relative gap | Blocks won |
|---|---|---:|---:|---:|
| N2 | Default, serial, deferred | 7.468–7.469 | −7.02 to −6.97% | 64/64 |
| N2 | Host, serial, deferred | 7.821–7.824 | −7.21 to −7.15% | 64/64 |
| M1 Max | Default, serial, deferred | 3.194–3.224 | +7.17 to +7.52% | 2/64 |
| M1 Max | Default, paired, deferred | 2.892–2.901 | −2.51 to −1.04% | 43/64 |
| M1 Max | Host, paired, deferred | 2.936–2.942 | −1.53 to −0.71% | 43/64 |
| Xeon 6975P-C | Default, serial, deferred | 9.564–9.572 | +119.64 to +121.37% | 0/64 |
| Xeon 6975P-C | Default, paired, deferred | 9.334–9.394 | +112.93 to +114.48% | 0/64 |
| Xeon 6975P-C | Wide, four lanes, deferred | 4.467–4.468 | +25.12 to +25.46% | 0/64 |

All variants use direct packing. Serial uses standard C. The paired and four-lane schedules use compiler vector types. The deferred variants use the bounded inverse transform. Measurements use RustCrypto ml-kem 0.3.8. The control was built again for each compiler profile. Gaps use 100 × (1 / median(RustCrypto time / Q-Periapt time) − 1) per seed. Negative values favor Q-Periapt. N2's default-build control was faster than its host-tuned control, so the previously observed 11% advantage over the tuned control is specific to those flags. For the integrated SDK on native ARM, the native implementation remains selected.

Each level and seed has 32 blocks of 256 encapsulations with order balanced equally. Run `shasum -a 256 -c SHA256SUMS` and `python3 -I -S -B replay.py | diff -u results.txt -`. This checks all 204 summary rows and replays all local observations. The Linux archives retain the original blocks, compiler flags and binaries.

- [Neoverse-N2](https://github.com/billlza/q-periapt/actions/runs/49764925849/job/153308808747) · [Raw blocks](https://github.com/billlza/q-periapt/actions/runs/49764925849/artifacts/16982143173) · ZIP SHA-256 `d039df22681cbefccfeeefbf210121ff363cbfda76aaea125e1d13a9030a6424`
- [Intel(R) Xeon(R) 6975P-C](https://github.com/billlza/q-periapt/actions/runs/49764925849/job/153308809014) · [Raw blocks](https://github.com/billlza/q-periapt/actions/runs/49764925849/artifacts/16982123314) · ZIP SHA-256 `8beaeb60dd1fcb23eaf6511202a470aeb73058979deabaf51deb7a94dabb21e8`
