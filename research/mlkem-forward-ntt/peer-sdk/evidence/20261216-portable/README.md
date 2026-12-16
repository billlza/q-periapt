# Optional peer API on 64-bit portable C

The direct 4- and 10-bit packing equations come from [the signed-input experiment](https://github.com/billlza/q-periapt/commit/3b2b068abbc7dc9315c0d480e43d721ff8458bb2). Only the prepared ML-KEM-768 portable 64-bit path uses them. It keeps the existing SHAKE schedule. The ordinary SDK, native ARM and native x86 code paths keep their existing encoding.

Run `python3 -I -S -B research/mlkem-forward-ntt/peer-sdk/check.py .` from this revision's root. This compiles the optional SDK code against the portable bridge on every 64-bit host. Each build checks all 65,536 signed inputs in four placements for both packing widths using independent division and bit-level decoding. It checks 25 ACVP vectors, 25 invalid encodings and the full outputs of 12,800 deterministic encapsulations against the ordinary implementation. Both UBSan and optimized builds use the same public data.

The local Cargo tests and Clippy used the [offline dependency snapshot](../20261216-apple/offline-lock.txt) on Apple Silicon. Only the optional feature is affected. The earlier [end-to-end timings](../20261216-apple/) used native ARM and do not measure this change. The workflow records the branch lock results separately.
