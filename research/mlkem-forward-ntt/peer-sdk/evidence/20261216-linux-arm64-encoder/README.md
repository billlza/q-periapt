# Signed-policy SDK measurements on Linux ARM64 with the updated SDK

[Job](https://github.com/billlza/q-periapt/actions/runs/49745039064/job/153242519472) · [Tested code](https://github.com/billlza/q-periapt/commit/17fa80c1c4a9e9d390bbc0b63022b239748ee655) · [Uploaded artifact](https://github.com/billlza/q-periapt/actions/runs/49745039064/artifacts/16974954900)

This job used the locked release build, including fips204 0.5.1. Both feature configurations and Clippy passed. Each of the 60,032 deterministic comparisons checked the ciphertext and combined secret. The [timing boundaries and row definitions](../20261216-apple/) are unchanged. The logs here contain the 576 block observations stripped of CI timestamps. The two order seeds exercise the same public recipient.

The separate portable encoder checks passed both UBSan and O3, including 12,800 output comparisons, 25 ACVP vectors and 25 noncanonical inputs for each build.

Use `shasum -a 256 -c SHA256SUMS` and `python3 -I -S -B ../../replay.py pairs | diff -u summary.txt -` here. GitHub recorded SHA-256 `8d6a2812e1ad2ea7e0fc3731543ade4dbcdd2849d5eb2c57d90273589fd281da` for the ZIP.
