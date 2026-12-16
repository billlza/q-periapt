# Portable prepared encapsulation on Apple Silicon

16 December 2026 · [Source](https://github.com/billlza/q-periapt/commit/3b2b068abbc7dc9315c0d480e43d721ff8458bb2) · [Linux x86-64, Linux arm64 and macOS comparison](https://github.com/billlza/q-periapt/actions/runs/49744626318) · [SDK integration and separate tests](https://github.com/billlza/q-periapt/tree/17fa80c1c4a9e9d390bbc0b63022b239748ee655/research/mlkem-forward-ntt/peer-sdk/evidence/20261216-portable)

Both sides start with an expanded encapsulation key. The figures below give **additional time relative to RustCrypto ml-kem 0.3.8**. Each entry shows the lower and higher observations across two order seeds in the final seven-variant run. Lower is better. The SDK uses the direct packing arithmetic in the second row on its optional 64-bit portable path. The serial schedule and compiler vectors remain separate experiments.

| Prepared path | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
|---|---:|---:|---:|
| Original portable arithmetic | 63.35–63.55% | 43.83–45.17% | 46.04–46.14% |
| Direct packing with the original SHAKE schedule | 36.47–37.33% | 16.95% | 18.84–19.45% |
| Direct packing with serial SHAKE, standard C | 24.25–26.28% | 10.43–14.25% | 18.89–20.02% |
| Direct packing with paired Keccak, compiler vectors | 17.19–19.29% | 3.10–4.30% | 7.38–8.13% |

For ML-KEM-768 the paired implementation won 12 of 64 blocks. RustCrypto remains faster by the paired median on this host. The paired Keccak implementation uses the compiler's 16-byte vector extension. None of the C builds explicitly enables an ISA-specific kernel. Rust uses target-cpu=native and release overflow checks are disabled only in this comparison. Production build profiles are unchanged.

## Arithmetic and checks

Canonical reduction uses a 32-bit unsigned multiply on x + 10q for every signed 16-bit x. Direct packing instead computes the rounded digit and discards the high bits in a single pass. For width d, compute the low d bits of floor((a x + 2^(s-d-1)) / 2^(s-d)). The parameters (s, a) are (29, 161271) for widths 4 and 5, and (37, 41285357) for widths 10 and 11. Unsigned wrap contributes a multiple of 2^d after shifting. The test compares this expression including its byte packing with division on the canonical residue, independently reading each bit. Every signed 16-bit input occurs at eight offsets for every width, giving 2,097,152 coefficient checks, in addition to 65,536 standalone reduction checks.

Each C build checks 25 ACVP cases per level, failed object replacement, invalid inputs and paired output equality with the ordinary implementation. For each Rust comparison the full set of ciphertexts and secrets is checked against RustCrypto before timing. Each level cycles across 25 keys with 8,192 deterministic inputs split across 32 blocks of 256 calls, with each implementation first 16 times. The reported gap is 100 × (1 / median(RustCrypto time / Q-Periapt time) − 1). The two seeds describe this machine only. Compiler optimizations, binary side-channel qualification and results on other machines require separate assessment.

## Replay

Run `python3 -I -S -B replay.py` from here to verify SHA-256 and reconstruct summaries from CSV. Output columns give the phase, variant, order seed and gaps for 512, 768 and 1024. The three phases contain 688,128 timed pairs in total. For a new run use `python3 -I -S -B research/mlkem-forward-ntt/prepared-public/portable/bench.py . NEW_OUTPUT` at the repository root. Exact source blob checks precede measurement. The environment file lists hardware options detected by the common harness. The measured variants are the named CSVs. The log replaces ephemeral build-directory paths with a placeholder.

- [Initial](initial/) compares the [original, serial and paired scheduling](https://github.com/billlza/q-periapt/commit/ff93fb5d7938ebe8354f8cf815e2979a72493b5a).
- [Canonical](canonical/) adds [canonical reduction](https://github.com/billlza/q-periapt/commit/f52c492c1d8aaec0ebd4ddf00d03aadc27363560).
- [Packing](packing/) reruns the controls with three direct encoders. [UBSan](ubsan/) contains the C-only checks for these seven builds. Instrumented timings are excluded from the table.
- [Screening](screening/) retains earlier exploratory C-only trials, including slower candidates. The r prefix covers Keccak width, clearing and scheduling trials, the l prefix covers fixed NTT layers and the f prefix covers message expansion or direct packing. In sr and vr suffixes, s means serial, v means compiler vectors and r means canonical reduction configured in the vendor interface. These single-seed screening rows compare one-shot and prepared work in the same build. They do not establish a cross-build ranking.
