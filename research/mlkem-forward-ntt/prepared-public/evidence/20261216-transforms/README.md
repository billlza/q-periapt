# Portable transforms and four-lane Keccak

[Inverse NTT code](https://github.com/billlza/q-periapt/tree/23d5dc1b323f3e9c8c49a3fe7f4c2436a229d9f7/research/mlkem-forward-ntt/prepared-public/transform) · [Keccak code](https://github.com/billlza/q-periapt/tree/34a20e53648b4c625ca30ee27a36e898719be2cb/research/mlkem-forward-ntt/prepared-public/cpu-tuning) · [All ML-KEM-768 results](results.txt)

Both sides reuse expanded encapsulation keys. Each case spans 25 public ACVP examples and 8,192 additional ciphertext and shared-secret comparisons per order seed and level. Each of the 32 timed blocks comprises 256 deterministic calls per implementation. The baseline C compiler selects its default architecture. The paired and quad variants use compiler vector extensions. RustCrypto ml-kem 0.3.8 uses target-cpu=native with release overflow checks disabled for this benchmark. The SDK has a separate build and measurement boundary.

## Deferred inverse reductions

The inverse transform centers sums only after layers three and six. Fixed-width products stay below 2,500 in magnitude, including the initial scaling of arbitrary signed 16-bit coefficients. Each three-layer interval reaches at most 20,000 before centering. Every difference fits int16_t as well. The arithmetic check covers all 65,536 signed inputs for 128 roots and the scaling factor, the entire reduction interval, and 4,096 vectors in each direction against a modular reference using independently generated roots. Both UBSan and O3 passed.

| ML-KEM-768 | Schedule | Earlier µs | Deferred µs | Deferred gap vs RustCrypto | Blocks won |
|---|---|---:|---:|---:|---:|
| Neoverse N2 | Serial | 8.058–8.066 | 7.461–7.467 | −11.25 to −11.11% | 64/64 |
| M1 Max | Serial | 3.364–3.434 | 3.146–3.157 | +5.61 to +6.01% | 3/64 |
| M1 Max | Paired | 3.178–3.252 | 2.986–2.987 | −1.44 to −0.81% | 49/64 |
| Xeon 6975P-C | Serial | 9.937–9.946 | 9.545–9.562 | +166.99 to +167.80% | 0/64 |
| Xeon 6975P-C | Paired | 9.685–9.686 | 9.310–9.320 | +167.90 to +170.61% | 0/64 |

All rows include direct packing. The `_lazy` labels change the inverse only. The `_both` experiment specializes the forward direction too. On N2 the latter measured 7.462–7.481 µs with relative gaps of −11.56 to −11.49%. Separate binaries have separate controls. Each gap is 100 × (1 / median(RustCrypto time / Q-Periapt time) − 1). Negative gaps favor Q-Periapt. These are two order seeds on a single host per row. The M1 Max result is close enough to justify further repetitions.

## Four independent Keccak states

The standard C array variant `lanes` and the explicit compiler vector variant `quad` both lost to serial SHAKE on N2. On Xeon the four-lane compiler vector with host tuning and a preference for 512-bit vectors took 4.690–4.709 µs, 32.18–37.46% longer than its paired RustCrypto control. Its generic binary took 9.833–9.857 µs. These variants are experiments. The transform measurements above do not use this host tuning.

## Records and replay

Run `python3 -I -S -B replay.py | diff -u results.txt -`. The script checks all 276 summary rows for the three key sizes. It recomputes the local rows from 28 raw CSV files and validates the two Linux grids using the original job summaries. Run `shasum -a 256 -c SHA256SUMS` within each subdirectory. The local binary fingerprints and build metadata accompany the raw blocks. The original Linux block observations, toolchains and build records are in the following job archives.

- [ntt Neoverse-N2](https://github.com/billlza/q-periapt/actions/runs/49764005626/job/153305715769) · [artifact](https://github.com/billlza/q-periapt/actions/runs/49764005626/artifacts/16982029383) · SHA-256 `e5665222deb56fa205fe1b9950ee6e7a35b7c36d3bf140ebc29c33a4c4b29571`
- [ntt Intel(R) Xeon(R) 6975P-C](https://github.com/billlza/q-periapt/actions/runs/49764005626/job/153305715886) · [artifact](https://github.com/billlza/q-periapt/actions/runs/49764005626/artifacts/16982316458) · SHA-256 `617921aa757f96b03949000cf080144939dd30220fa37dc1ac94f929d209427b`
- [quad Neoverse-N2](https://github.com/billlza/q-periapt/actions/runs/49763454819/job/153303853611) · [artifact](https://github.com/billlza/q-periapt/actions/runs/49763454819/artifacts/16982821123) · SHA-256 `95e13848b28d14769e2c586860ea9f76630a65d1142b91a4842e8cff3cf83887`
- [quad Intel(R) Xeon(R) 6975P-C](https://github.com/billlza/q-periapt/actions/runs/49763454819/job/153303853965) · [artifact](https://github.com/billlza/q-periapt/actions/runs/49763454819/artifacts/16983025708) · SHA-256 `93f3dbfc140dfefcee46ee353be2fe9cbdb8efb87bdb278cbd371bfdc9839ba4`
