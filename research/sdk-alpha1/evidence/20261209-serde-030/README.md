# Serde withdrawal repair on 0.3 development

The SDK repair from commit `6e0992ccc530252704a6f306996d05ccc7032213` is applied
to the dependency graph at `9708dab50abc86657f44e474d4f2c4e18a4b1101`. The four
active lockfiles advance `serde`, `serde_core` and `serde_derive` from 1.0.229 to
1.0.230. The reference application updates its exact requirement. The 0.3
branch retains its redb 4.6.0 entries and all other package records.

`VALIDATION.json` records the before/after lock hashes, package counts, unchanged
dependency edges, downloaded crate checksums and eight successful Cargo 1.98.1
metadata resolutions. Each manifest was resolved with `--locked` under both
default and all features. The downloaded archives match the lockfile checksums.

Reproduce the dependency resolution from the repository root:

```sh
for manifest in Cargo.toml \
  research/continuity-identity-candidate/Cargo.toml \
  research/continuity-openssl-peer/native/Cargo.toml \
  research/continuity-reference-app/Cargo.toml
do
  cargo +1.98.1 metadata --locked --format-version 1 --manifest-path "$manifest" > /dev/null
  cargo +1.98.1 metadata --locked --all-features --format-version 1 --manifest-path "$manifest" > /dev/null
done
```

These records cover the development dependency graph. The full hosted checks
for the original five-file repair remain attached to PR #227.
