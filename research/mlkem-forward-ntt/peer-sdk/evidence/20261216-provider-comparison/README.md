# Native ML-KEM through the same SDK on Apple arm64

[Candidate 25aec1ea](https://github.com/billlza/q-periapt/commit/25aec1ea9047c016116934092522c4192554f73d) · [Source, lock and method](https://github.com/billlza/q-periapt/tree/25aec1ea9047c016116934092522c4192554f73d/research/mlkem-forward-ntt/peer-sdk/provider-comparison) · [Linux and macOS CI](https://github.com/billlza/q-periapt/actions/runs/49901298881)

The public release consumer checked 16 independently generated key pairs with OS randomness. All 512 Compact and 256 Full round trips succeeded. Both executables retained their SHA-256 values across execution. A separate measurement binary compared only the ML-KEM provider inside the SDK. Each case used two seeds, 64 blocks and both execution orders. All ciphertexts and secrets matched across the four passes in each block.

| Workload | Other implementation | Q-Periapt µs | Other µs | Median paired reduction | Faster blocks |
| --- | --- | ---: | ---: | ---: | ---: |
| Encoded ML-KEM-768 | RustCrypto 0.3.8 | 5.7860 | 11.9707 | 52.26% | 64/64 |
| Encoded ML-KEM-768 | libcrux 0.0.8 | 5.9588 | 9.0430 | 34.13% | 64/64 |
| One-shot ContextBound | RustCrypto 0.3.8 | 45.6289 | 51.8682 | 12.47% | 63/64 |
| One-shot ContextBound | libcrux 0.0.8 | 45.4222 | 48.4222 | 6.34% | 61/64 |
| Prepared, ordinary X25519 | RustCrypto 0.3.8 | 41.7585 | 46.4505 | 10.16% | 64/64 |
| Prepared, Compact | RustCrypto 0.3.8 | 28.5244 | 33.4313 | 15.18% | 64/64 |
| Prepared, Full | RustCrypto 0.3.8 | 23.9365 | 29.1693 | 17.76% | 64/64 |

The two direct baselines run in separate blocks, so the native time varies. The last three rows hold the table, X25519 and digest code fixed across providers and exclude preparation cost. libcrux was measured only with encoded keys. These data concern encapsulation latency on one Apple arm64 host. They do not establish side-channel resistance, end-to-end network latency or a ranking of complete third-party protocols.

## Replay

Run the commands from this directory. The result rows include order-specific estimates. pilot.log retains the first measurement before the final harness run. Binary names have been reduced to basenames in the two digest records. Only the digests are archived, not the executables.

```sh
shasum -a 256 -c SHA256SUMS
python3 -ISB verify.py . apple | diff -u summary.txt -
python3 -ISB check.py
```

The local registry lacked fips204 0.5.1. Both local builds used the upstream [v0.5.1 source](https://github.com/integritychain/fips204/tree/b7d86472455be1cd6209fc4f403f8690e1c38225) with a temporary Cargo path override. The local locks differ from the CI locks by the two fips204 registry lines shown in lock-delta.txt. The other source, profile, input and toolchain details are in inputs.sha256, compiler.txt and the candidate commit. The original release and isolated CI locks keep the registry checksum. Timing uses public deterministic fixture bytes and excludes entropy collection. The public-API receipt and the timings have separate scopes.
