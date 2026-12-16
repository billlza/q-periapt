# X25519 setup and reuse in the signed-policy SDK

[Revision](https://github.com/billlza/q-periapt/commit/dd1dc864a03304aed8a26257a9ea563aeadf2826) · [CI](https://github.com/billlza/q-periapt/actions/runs/49763065540) · [API](https://github.com/billlza/q-periapt/blob/dd1dc864a03304aed8a26257a9ea563aeadf2826/crates/q-periapt-sdk/README.md) · [Test driver](https://github.com/billlza/q-periapt/blob/dd1dc864a03304aed8a26257a9ea563aeadf2826/crates/q-periapt-sdk/src/tests.rs)

A compact table stores 16 rows of 8 extended points. Row i has the first eight multiples of 16^(4i) P. Signed radix-16 recoding retains the unreduced clamped integer. Each of the four columns uses a fixed scan over 16 rows. Between columns the accumulator is doubled four times. The clamped top nibble plus carry fits the last digit even when it is +8. The full mode uses Dalek's existing basepoint table. The measured table payloads were 20,480 and 30,720 bytes respectively, in addition to 6,184 bytes for the prepared ML-KEM object. Table construction is explicit. Single-use calls are unchanged.

## End-to-end encapsulation

Each cell gives the range of median paired percentage reductions over seeds 203040 and 203041 against the ordinary SDK. A negative value denotes extra latency. Each seed has 32 blocks per setting, balanced by order. The warm case excludes setup. All numbered rows include both preparations and peer destruction, except the separate two-call diagnostic in the raw files which only prepares ML-KEM.

| Platform | Table | 8 calls | 32 calls | 128 calls | 512 calls | Warm |
|---|---|---:|---:|---:|---:|---:|
| [M1 Max](apple-m1-max/) | Compact | 23.02–23.77 | 32.19–33.64 | 35.38–35.97 | 36.78–36.86 | 36.37–36.65 |
| M1 Max | Full | −127.10 to −126.03 | 0.56–2.08 | 36.67–37.14 | 44.65–45.32 | 47.07–47.16 |
| [Linux ARM64](linux-arm64/) | Compact | 30.85–31.03 | 40.09–40.11 | 42.19–42.24 | 42.86–42.88 | 43.14–43.16 |
| Linux ARM64 | Full | −95.75 to −95.37 | 16.08–16.14 | 43.87–43.92 | 50.85–50.88 | 53.35–53.37 |
| [Linux x86-64](linux-x86_64/) | Compact | 28.95–29.05 | 38.32–38.94 | 39.31–41.74 | 42.06–42.31 | 41.82–42.41 |
| Linux x86-64 | Full | −79.80 to −77.40 | 17.51–18.24 | 43.22–43.24 | 49.66–49.68 | 51.68–51.80 |

At eight calls Compact won all 192 paired blocks across the three hosts. Full lost all 192. At 512 calls Full had the larger reduction on each machine. Each table had its own ordinary-call control. The data support a choice by expected reuse. They do not locate a universal crossover.

## Reproduction

The SDK checks both ciphertext components and the combined secret after each timed comparison. Each table on each host contributed 60,032 pairs, giving 360,192 across these six runs. The modes reuse deterministic public test fixtures. The two seeds vary ordering and input buffers, with one recipient. OS randomness, transport and decapsulation are outside these timings. See the [measurement boundaries and column definitions](../20261216-apple/). The Linux jobs used the repository lock with fips204 0.5.1. The local M1 Max run used the available offline snapshot with fips204 0.5.0 and redb 4.3.0. All three used Rust 1.98.1 release builds with overflow checks. The portable C check runs separately, including on hosts whose normal SDK selects native code.

From each platform directory run the following commands.

```sh
shasum -a 256 -c SHA256SUMS
for table in compact full; do
    python3 -I -S -B ../../../replay.py "$table" | diff -u "$table-summary.txt" -
done
```

Use the [workflow](https://github.com/billlza/q-periapt/blob/dd1dc864a03304aed8a26257a9ea563aeadf2826/.github/workflows/prepared-peer.yml) to repeat the measurements. Compact remains opt-in pending binary side-channel qualification.
