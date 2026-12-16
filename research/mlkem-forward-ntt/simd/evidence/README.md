# Interpreting the 16 December results

Run `python3 -IB compare_pairs.py.txt` here to recompute [paired intervals](paired-intervals.json)
using the original order and timings. The analysis is per CPU, per operation,
per seed and per compiler. A positive percentage means lower latency.

Each batch supplies one paired ratio, control divided by candidate. Report
100 × (1 − 1 / median ratio). The 31 batches, each containing 512 calls,
are the units of analysis. The interval uses the 11th and 21st ordered ratios.
Its nominal coverage is 97.055% for independent, identically distributed
continuous block ratios. Shared runner activity and serial correlation may
change actual coverage. These are individual intervals, with no adjustment
for testing several operations. The two seeds on one runner are replications
within a host.

* [Public matrix sampling](20261216-public-sampler/) holds the transform,
  codec and Keccak schedule fixed. The small 512 changes in the hosted
  run should be treated as near parity.
* [Dispatch](20261216-chained-dispatch/) measures complete C bridge calls
  against the production AVX2 implementation. The control uses different
  arithmetic, sampling and Keccak. This larger difference cannot be
  attributed to the sampler alone.
* [Schedule review](20261216-chained-dispatch/SCHEDULE.md) covers the
  standalone GCC 14.2 binary and lists what remains outside its scope.

## Same Cargo release archive, two CPUs

[Job 153057354135](https://github.com/billlza/q-periapt/actions/runs/49688935992/job/153057354135)
built the Rust feature on Ubuntu, exercised all six native-vs-portable
differential tests, and compared nine linked operators against the matched
research builds. Its final four-package test command reported 188 passes,
including the 35 sys tests. Formatting and Clippy passed. The earlier
standalone run of those 35 tests is excluded from the total.

The [original GitHub artifact](20261216-chained-dispatch/ci-49688935992/)
and [8573C replay](20261216-chained-dispatch/cargo-replay-8573C/) use
the identical Cargo archive. The adapter was relinked on each host. The
archive compiler is GCC 13.3 on both hosts. The compiler field in each
measurement identifies the local driver that links the test adapter.
The complete operation timings include the C bridge and Python FFI.
They exclude Rust dispatch, network, transport and application overhead.

| CPU | Level | Key generation | Encapsulation | Decapsulation | Wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| Xeon 6973P-C | 512 | 16.02% / 16.18% | 15.79% / 14.61% | 13.81% / 14.25% | 186/186 |
| Xeon 6973P-C | 768 | 17.22% / 16.99% | 16.88% / 17.41% | 14.62% / 15.06% | 185/186 |
| Xeon 6973P-C | 1024 | 23.78% / 24.13% | 22.72% / 25.60% | 19.68% / 23.28% | 186/186 |
| Xeon 8573C | 512 | 33.62% / 31.70% | 29.12% / 30.16% | 25.72% / 25.38% | 185/186 |
| Xeon 8573C | 768 | 31.31% / 32.97% | 36.41% / 33.08% | 30.24% / 29.45% | 185/186 |
| Xeon 8573C | 1024 | 38.45% / 37.31% | 35.13% / 34.54% | 31.64% / 32.47% | 186/186 |

Each cell lists the two paired median reductions against the AVX2 bridge,
in seed order 203032 and 203033. The chained implementation won 1,113 of
1,116 within-host comparisons. All 36 individual intervals have positive
lower endpoints. The host models and software environments differ. These
results establish the direction of the measured change on both machines.
The measurements do not isolate the effect of the CPU from OS, scheduler
or link-driver differences. AMD and ARM require their own measurements.

The full raw artifact has SHA-256
`ed7505b333635ffbfc9ad683ce5d4fe5e49c5c83921549e6bbfaa0a2628e5dfb`.
Its archive SHA-256 is
`ee73d13c43093596918e3a159ea2efcf2df06491e4bb959f7dcc841bb054acc5`.
To replay on a qualified Linux x86-64 host, set EVIDENCE to this directory.
Use the source checkout at [5b7af717](https://github.com/billlza/q-periapt/commit/5b7af7178ce5c2340f1cb25b44c0137bf468ad07).

```sh
set -eu
zip="$EVIDENCE/20261216-chained-dispatch/ci-49688935992/mlkem-dispatch-x86-1.zip"
printf '%s  %s\n' ed7505b333635ffbfc9ad683ce5d4fe5e49c5c83921549e6bbfaa0a2628e5dfb "$zip" | sha256sum -c -
tmp=$(mktemp -d)
unzip -p "$zip" native.a > "$tmp/native.a"
printf '%s  %s\n' ee73d13c43093596918e3a159ea2efcf2df06491e4bb959f7dcc841bb054acc5 "$tmp/native.a" | sha256sum -c -
for seed in 203032 203033; do
    python3 -IB -Werror research/mlkem-forward-ntt/simd/matched/verify_archive.py --archive "$tmp/native.a" --seed "$seed"
done
```
