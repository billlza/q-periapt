# Regression record for 25aec1ea

The [bound-provider change](https://github.com/billlza/q-periapt/pull/260) passed 29 native and 35 SDK tests plus eight SDK doctests on Apple arm64 under both Rust 1.90.0 and 1.98.1 with prepared-peer and sealed-operations. The default SDK passed 23 tests and four doctests on 1.98.1. The two Rust logs retain test names and outcomes. The SDK feature tests and release documentation were also checked with warnings denied. The local builds use the upstream fips204 0.5.1 override documented in the parent directory. All 115 publication checks ran against the unmodified repository lock.

The portable C tests passed on arm64 and under x86-64 translation. Each optimization level checked 25 ACVP vectors, 12,800 paired outputs, 25 noncanonical public keys and 4,096 inverse vectors. No translated timing is included.

For the native Apple build, two deterministic seeds covered 120,064 paired operations across the standard nine workload labels and both tables. Eight encapsulations, including setup and drop, saved 27.06–27.95% with Compact against direct calls. Full increased elapsed time by 135.27–135.37% at eight calls and reduced it by 43.74–43.90% at 512 calls. These are internal reuse comparisons, independent of the external provider experiment in the parent directory.

```sh
shasum -a 256 -c SHA256SUMS
python3 -ISB replay.py compact | diff -u compact-summary.txt -
python3 -ISB replay.py full | diff -u full-summary.txt -
```
