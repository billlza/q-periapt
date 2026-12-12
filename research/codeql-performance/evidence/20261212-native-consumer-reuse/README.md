# Native CodeQL consumer build reuse

The native build stage completed in both modes with identical compiled-source
maps for all eight profile commands. The maps bind 1100
tracked Rust paths to the same SHA-256 values. The full source census contains
1,262 tracked Rust paths; compiler coverage is a target-specific subset of that
census, while full CodeQL extraction remains a separate CI gate.

| Local measurement | Independent consumer directory | Shared invocation directory |
| --- | ---: | ---: |
| Consumer preparation | 141.055 s | 189.215 s |
| Eight native profile checks and source validation | 315.511 s | 179.453 s |
| Combined measured stage | 456.566 s | 368.668 s |
| Profile artifacts rebuilt | 877 | 617 |
| Profile artifacts reported fresh | 412 | 672 |

The observed difference is 87.898 s (19.25%) in
this single local pair. Both consumer checks and every native profile command
executed. Each trial started with fresh compiler-output directories and used
the same warm package-download cache. Rust/Cargo 1.99.0, the CI-pinned protoc
3.21.12, and two Cargo jobs were fixed. Other workspace tasks could overlap
the measurement. These observations do not measure hosted CI duration,
macOS runtime, security-query performance, or cryptographic throughput.

The implementation permits reuse only for a matching native compiler and
target. It requires a fresh directory outside the checkout, rejects an
independent Cargo build-directory override, and retains metadata, lockfile,
warning, source-hash, extraction-quality and security-suite gates. The final
consumer/profile contract test run passed all 63 tests.

`SUMMARY.json` identifies the measured commit, source tree, compiler versions,
per-command counts and archive digest. `raw-evidence.tar.gz` contains the exact
benchmark script, every completed-pair command receipt and output stream,
source inventories, compiler-output source maps, protobuf bootstrap receipt,
implementation patch and final unit-test log. `FILES.json` inside the archive
binds each raw member to its byte length and SHA-256. A separately labelled
prerequisite attempt records the missing-protoc failure and is excluded from
the completed comparison.

Measured source: `47fcafc66897078207694a7399d77bc400304d7c`. Base source: `a0f4d3bccd960288c9c43040a3e429fe04bb6415`.

## Published source

The public source is [2d2b54decf9d5068f9c0e9054fceaa9249b5d074](https://github.com/billlza/q-periapt/commit/2d2b54decf9d5068f9c0e9054fceaa9249b5d074). Its complete Git tree is `330916175a77133c46bf0d129fdcf2606ec85195`, identical to the original local source recorded above. Use this public commit when checking out the source for reproduction. `published-source.json` records the mapping; original measurement and validation records retain their original local source identifiers.
