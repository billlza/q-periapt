# Cost of the bound provider record

A is [#259](https://github.com/billlza/q-periapt/commit/c73b3808486bb26ad0e3803d75b48661062c092f). B is [#260](https://github.com/billlza/q-periapt/commit/25aec1ea9047c016116934092522c4192554f73d). Both Apple arm64 binaries use Rust 1.98.1, the same release features, the same local lock and the fips204 source override described in the parent study. inputs.json contains the four input hashes and binary SHA-256 for each build.

Each four-process block runs the original Compact SDK timing fixture in ABBA or BAAB order. The second block for each of four public seeds reverses that order. Each process checks all 30,016 paired outputs. There are 960,512 paired calls and 9,216 retained timing rows across the 32 processes.

Across eight blocks the median elapsed-time reduction was +0.205% for an installed table, +0.584% at 8 uses, +0.183% at 32, −0.363% at 128 and +0.391% at 512. All five block ranges straddle zero. At 128 calls the median changes sign with process order. This sample shows no consistent direction for a small effect. It does not establish a formal equivalence margin.

For each case the script takes the per-process median of 32 block means and averages the two positions for each build. Columns are case, median percentage reduction of the prepared endpoint, ABBA and BAAB reductions, median reduction normalized to the paired reference, minimum, maximum and wins out of eight. Positive favors B. The named pq, digest and x25519 rows isolate preparation stages. The two-call row excludes table installation.

Run `shasum -a 256 -c SHA256SUMS` and `python3 -ISB compare.py | diff -u summary.txt -` from this directory to replay. The optional collection mode accepts two local worktrees with the original Apple path override. The replay uses only the CSV files.
