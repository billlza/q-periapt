# Reusing a recipient in the signed-policy Rust SDK

16 December 2026 · Apple Silicon · rustc 1.98.1 · thin LTO · overflow checks enabled

[Source](https://github.com/billlza/q-periapt/commit/9496ec9982becb640882e04a9e2826566e64272c) · [Cross-platform qualification](https://github.com/billlza/q-periapt/actions/runs/49742846069)

The ordinary and prepared SDK paths start from a runtime built from the same signed test policy. Inputs are public deterministic fixtures. Every pair compares both ciphertext components and the combined secret after the timer. The timed region includes SDK admission, context processing, two draws from the same deterministic fixture, encapsulation and result ownership. It excludes OS entropy acquisition, authentication, transport, decapsulation and caller disposal of the result. Preparation and destruction of the peer are charged only in the five use-count rows.

| Setting | Reduction in median paired latency across two seeds | Faster blocks |
|---|---:|---:|
| Expanded ML-KEM, unchanged hash | 8.12–8.85% | 62/64 |
| Change streaming SHA3 only after expansion | −0.08 to +1.86% | 34/64 |
| Add X25519 table to the expanded path | 42.55–43.36% | 64/64 |
| Both precomputed vs ordinary | 47.03–47.36% | 64/64 |
| 2 uses with ML-KEM preparation only | 3.34–3.45% | 48/64 |
| 8 uses including both preparations | −136.42 to −128.72% | 0/64 |
| 32 uses including both | 0.91–3.34% | 46/64 |
| 128 uses including both | 35.80–36.57% | 64/64 |
| 512 uses including both | 44.91–44.94% | 64/64 |

A new peer holds 6,184 bytes of typed ML-KEM data and one function pointer counted within those bytes on this host. Dalek's optional 30,720-byte public table uses the unreduced clamped scalar multiplication. The sign of the lift disappears in the Montgomery u-coordinate. Tests include twist inputs, non-prime-order points, the high bit convention, malformed key rejection, close, budget limits, entropy failure, thread sharing and full decapsulation. The streaming-hash-only comparison is inconclusive. The fixed-peer table accounts for the largest observed improvement.

The local offline build used the available lock snapshot (fips204 0.5.0 and redb 4.3.0). The hosted workflow retains the branch lock (0.5.1 and 4.6.0). Local signatures are fixture setup only. The test uses the same recipient for both order seeds. The ranges describe repeated observations on this host, not population confidence intervals. Default SDK operations retain their existing interface and backend. No new binary side-channel qualification is claimed here.

Run `python3 -I -S -B ../../replay.py pairs` from this directory. The columns give the seed, label, calls per block, control and candidate median microseconds per call, median paired percentage reduction, the splits by control-first and candidate-first order, and candidate wins out of 32. There are 60,032 timed pairs. Each seed has 16 blocks per order in each cell. Use `shasum -a 256 -c SHA256SUMS` to verify the packet. Build logs have local package paths removed.
