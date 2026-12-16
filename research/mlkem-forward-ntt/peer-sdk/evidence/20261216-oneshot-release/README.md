# Public SDK one-shot measurement

[Release build jobs](https://github.com/billlza/q-periapt/actions/runs/49928980308) · [Build tree](https://github.com/billlza/q-periapt/tree/943e0528f1cad92c5cc3a40246419913da34aa3f) · [Candidate](https://github.com/billlza/q-periapt/pull/261)

Two Linux x86-64 workers built the SDK in release mode with Rust 1.98.1 and the unchanged registry lock. Each worker compiled the default configuration and the same source with `portable-one-shot`. The two executables reported distinct active implementation IDs. Each passed 128 public-API round trips before the timer started. The backend, SDK and sys package tests, a dispatch configuration and Clippy also passed on both workers.

| Compiler | Control µs | Candidate µs | Reduction | Control outer | Candidate outer | Faster blocks |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| GCC | 113.5583 | 107.3464 | 5.4588% | 6.3789% | 5.0972% | 64/64 |
| Clang | 86.0026 | 80.2649 | 6.8467% | 7.1219% | 6.5557% | 64/64 |

The controller generates 4,160 distinct public keys via the control executable. The first 64 keys warm up both processes. Each remaining batch of 64 keys is used once per pass in four passes. Order alternates ABBA and BAAB. The timer covers the public `Runtime::encapsulate` call with platform randomness, ContextBound processing and collection of the returned objects. Key setup, parsing, controller I/O and destruction of the results occur outside the timer. These jobs timed 32,768 calls across both workers.

The two times in each row are medians per call. The reduction is the median of 100 × (1 − candidate time / control time) within blocks. Compare within each row. Compiler jobs ran on separate machines with independently generated corpora. No cross-host or compiler ranking follows from the absolute times.

Each record starts with its job, artifact and uploaded archive digest. It contains the timing rows from the job log and the binary and corpus digests. The corpus and random coins are regenerated on a new run. Recalculate the two summaries from this folder.

```bash
for cc in gcc clang; do
  python3 -ISB ../../one-shot-release/run.py "$cc.log" | diff -u <(grep '^RESULT ' "$cc.log") -
done
```
