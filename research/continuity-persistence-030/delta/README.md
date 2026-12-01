# Incremental pending writes on the published workload

Can an owner retain fewer recoverable bytes while installing exactly the same
journal image and satisfying the original Witness? The experimental writer stores
an authenticated splice against its authenticated predecessor for ordinary
pending writes when the splice fits in less space. It retains the release
encoding for other transitions. The original target nonce, header, intent
prefix and MAC bind reconstruction to the original target. The reader checks
the predecessor or installed target digest, bounds, reconstructed plaintext
commitment, target digest and the release intent parser. Confirmed images,
application IDs, wire encodings, Witness commands and both durability barriers
keep their release definitions.

The splice length and the work to find equal prefixes and suffixes depend on
the changes between two plaintexts. A persistent observer or timing observer
may learn information beyond the original image length. The release paper's
fixed-layout simulation therefore needs a new observation model or padding
argument before this format could be deployed. An interrupted writer can leave
an intent format the old release reader does not recognize. Operational
rollback would require first draining or migrating that pending state.

## Measured results

Apple M4 Max, arm64, macOS 26.7.3, Rust 1.98.1, four matched blocks,
one serial workload at a time. Control and candidate used the same ten
hash-checked 0.2.0 packages and release Cargo lock. Each binary included
the same counters immediately around successful redb file-backend writes
and syncs. Those bytes measure the operating-system write interface.
SSD firmware writes, process-wide CPU isolation and device wear were outside
the observation. Local and required-Witness runs used the original profiles.

| Configuration | Write-byte reduction | Control → candidate deliveries/s | Control → candidate single-session median |
| --- | ---: | ---: | ---: |
| Single session, local | 29.65% | 6.359 → 5.995 | 151.55 → 155.96 ms |
| Single session, required Witness | 25.21% | 3.018 → 3.321 | 267.77 → 275.32 ms |
| Two-recipient fanout, local | 29.58% | 5.772 → 5.820 | — |
| Two-recipient fanout, required Witness | 24.05% | 2.897 → 2.827 | — |

The single-session median uses 32 epoch-1 deliveries with 1,024 bytes of
payload and 32 bytes of associated data per configuration and variant.
Throughput uses the full ordinary workload, 192 single-session or 96 fanout
confirmations per configuration and variant. The run order was control first
in blocks 0 and 3, candidate first in blocks 1 and 2. Required Witness
request counts and framed bytes agreed exactly across variants. Four blocks
do not establish a tail-latency bound or a concurrent throughput gain. The
observed single-session medians both increased. The format stays experimental.

The [public observations](evidence/observations.zip) preserve the exact
protocol outcomes, raw timings and synthetic application effects for all 32
cohorts. The original validators checked 1,200 durable effect records,
including recovery controls, and rejected 800 deliberately altered
observations. The [readback](evidence/RESULTS.json) includes counts, sync
time, per-block measurements, executable hashes and actual latency samples.

## Reproduction

Run in a checkout with the hash-matched 0.2.0 platform assets in
`$ASSETS`. The first command verifies the release asset index and builds
the historical observer. Use fresh output directories. The readback command
alone requires the checked-in public observations and the repository Python
runtime. It can run offline.

```sh
base=research/continuity-persistence-030
sh artifact/python-run.sh "$base/baseline.py" build "$ASSETS" target/release-control
sh artifact/python-run.sh "$base/delta/run.py" build target/release-control "$ASSETS" target/delta-build
sh artifact/python-run.sh "$base/delta/run.py" measure target/delta-build target/delta-runs
sh artifact/python-run.sh "$base/delta/readback.py" target/new-observations.zip --collect target/delta-runs target/delta-build
sh artifact/python-run.sh "$base/delta/readback.py" "$base/delta/evidence/observations.zip" | cmp - "$base/delta/evidence/RESULTS.json"
```
