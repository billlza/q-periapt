# Prepared SDK peers on Linux ARM64

[Job](https://github.com/billlza/q-periapt/actions/runs/49742846069/job/153235377586) · [Tested source](https://github.com/billlza/q-periapt/commit/9496ec9982becb640882e04a9e2826566e64272c) · [GitHub artifact](https://github.com/billlza/q-periapt/actions/runs/49742846069/artifacts/16974168900)

The locked build used rustc 1.98.1 and fips204 0.5.1. Both ordinary and opt-in suites passed, including 23 default SDK tests, 29 sys tests, 32 SDK tests with both features, four doctests in each SDK build, formatting and Clippy. This revision predates the portable 64-bit encoder. The native ARM path retains the same packing code.

Each of the 60,032 matched pairs checked the ciphertext and combined secret. The fixtures use the [same deterministic method and timing boundaries](../20261216-apple/) as the Apple run. With ML-KEM expansion in place, changing only the streaming digest saved 5.36–5.41% here. Adding the X25519 table saved a further 46.64–46.65% relative to the prepared path with this digest. Warm latency went from about 97.51 to 45.43 microseconds (53.42–53.44% saved). These percentages use different denominators.

Including both preparation costs, eight calls were slower by 95.48–95.63%. Savings reached 16.12–16.18% at 32 calls and 43.91–43.92% at 128. The two-use ML-KEM-only case saved 8.41–8.43%. These values describe this hosted runner and fixture.

The logs preserve all 576 block rows from the job without the CI timestamps. Run `shasum -a 256 -c SHA256SUMS` followed by `python3 -I -S -B ../../replay.py pairs | diff -u summary.txt -` here. GitHub reported SHA-256 `8e87ebb1a8768f3bf1c24c5e2506c360fee1a4b19ac21c179a171f7365bf0197` for the original ZIP.
