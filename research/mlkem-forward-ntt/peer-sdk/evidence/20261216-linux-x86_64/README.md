# Signed-policy SDK measurements on Linux x86-64

[Job](https://github.com/billlza/q-periapt/actions/runs/49742846069/job/153235377544) · [Tested code](https://github.com/billlza/q-periapt/commit/9496ec9982becb640882e04a9e2826566e64272c) · [Uploaded artifact](https://github.com/billlza/q-periapt/actions/runs/49742846069/artifacts/16974383502)

This job used the locked release build, including fips204 0.5.1. Both feature configurations and Clippy passed. Each of the 60,032 deterministic comparisons checked the ciphertext and combined secret. The [timing boundaries and row definitions](../20261216-apple/) are unchanged. The logs here contain the 576 block observations stripped of CI timestamps. The two order seeds exercise the same public recipient.

The five additional dispatch-enabled tests passed. The timed suite enabled prepared-peer alone, so it measures the baseline x86 build.

Use `shasum -a 256 -c SHA256SUMS` and `python3 -I -S -B ../../replay.py pairs | diff -u summary.txt -` here. GitHub recorded SHA-256 `4ad547c9261ec332ff125fb8d32beb040a5f1ad4e57651be731bbb7030031d53` for the ZIP.
