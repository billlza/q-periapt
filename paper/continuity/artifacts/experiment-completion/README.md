# Native experiment completion

This directory contains a fresh collection made after the previous transient
workspace was unavailable. Earlier conversational summaries of 360 runs and
4,096 latency samples are not treated as recovered observations. The original
49-case, 28-case and 256-message artifacts remain unchanged.

## Frozen design

`plan.json` was written before execution. The full design crosses send budgets
32 and 64; minimum application-retry ages 0, 2, 4, 8 and 16 sender turns; loss
parameters 0%, 10% and 20%; reverse-flush windows 1, 4 and 7 directed
opportunities; and public schedule seeds 101, 202, 303 and 404. This gives 360
native executions, with 1,024 opportunities and one 32-byte offered request per
opportunity. The 8,192-byte frame cap, fixed pre-opportunity-1 capture, original
cyclic arbitration, control/ACK handling and exact ciphertext resumption are
retained. Each pair of endpoints uses its own real file journal. No fault is
injected into the synchronization-counting wrapper.

A public SplitMix64 value is determined by the seed and opportunity index.
The value modulo 100 selects a potential drop even if no frame is emitted.
Thus changing policy cannot shift the network generator's random stream.
Surviving emissions accumulate until each flush boundary and are delivered in
reverse order. The last partial queue is flushed in FIFO order after the last
opportunity, with no added transmissions. The loss-zero cases repeat identical
network schedules across seeds while provisioning independent native sessions.

Comparisons pair equal budget, loss parameter, reverse-flush window and seed,
then vary the retry age. The sweep measures delivered service, emitted bytes,
retransmissions, pending work, recovery progress and actual journal work. Its
process elapsed time is collection bookkeeping, not a latency or cross-design
performance statistic. The shorter 1,024-opportunity horizon is explicit;
values are not pooled with the earlier 2,048-opportunity studies.

## Source and execution identity

The production source is `358b921ab3469ce49f166633fc9a762ff6ed7e3d`.
The sibling `latency/sources/upstream-358b.tar.gz` provides its verified compile
closure. `sources/upstream-native-tests.tar.gz` adds 226 original native test
files; their Git blob IDs and SHA-256 digests are in the accompanying inventory.
The sweep adds one explicitly archived test-only module to the original
message-test file. No production protocol or journal source is changed.
`harness/parameter_sweep.diff` exposes its changes from the earlier retry
experiment driver. Rust/Cargo 1.98.1, locked dependencies and release settings
are recorded in `sources/toolchain.json`.

The expanded delivery harness retains the original public API, fixture and
interval. Only the pair/message counts change to 64 by 64. Four retained setup
fields receive underscore names to express their intentionally unused ownership;
their lifetimes are unchanged. Two warm-up deliveries precede each pair's 64
measured deliveries. Messages contain 1,024 payload bytes and 32 associated-data
bytes; directions alternate. The wall interval begins before `next_message_id`
and ends at authenticated `CommittedPlaintext` return, including sender and
receiver persistence. Setup, handshake, activation, checking, application
consumption and acknowledgement are outside the interval. There is no socket,
network impairment or rekey inside these intervals.

## Verification and status

`analyze_sweep.py` reuses the retained independent native public-trace recount
with the declared opportunity count. It additionally reconstructs every loss
choice and exact reverse-flush order, checks retry age from the most recent
emission, checks checkpoint monotonicity and reports both delivered and pending
work. The native driver retains all plaintext/message-ID assertions, captured
record key predictions and altered-seed AEAD rejection controls. Failed cases
remain recorded and cause an unsuccessful aggregate status.

`analyze_latency.py` checks all 4,096 ordered pair/sample identities, balanced
directions, positive timers, exact send/receive phase sums and the execution
receipt's raw-data hash. No duration-based exclusion is performed. Quantiles
use nearest rank. Resampling draws whole session pairs, or consecutive
four-pair blocks, rather than treating every message as a new independent
session. Four chronological sections expose collection variation. These are
descriptive sensitivity calculations, not a future-deployment service guarantee.

All 360 planned native cases ran and passed both their native assertions and
the independent public-trace recount; no case was skipped or dropped. The
complete summary contains 288 comparisons with the corresponding age-zero
case. Ages 4, 8 and 16 increased delivered requests in all 216 matched
conditions. Age 2 had mixed results: 21/5/10 more/equal/fewer at budget 32 and
24/6/6 at budget 64. The cost response varies across conditions; the full
summary retains its range as well as its median.

Every case delivered a post-capture request from a new sending epoch. At the
finite horizon, 173 cases still had committed but undelivered work: 401
requests in total, with at most eight in any case. Requests that were offered
but not committed are also retained in the per-case rows. A passing case
means that the execution and its declared assertions passed; it does not
mean that every offered request completed by opportunity 1,024.

The fresh delivery capture contains all 4,096 measured intervals from 64
session pairs, separately from the older 256-message capture. On the recorded
AMD EPYC 9V74 host, wall-clock mean, median, P95 and P99 are 15.267350,
14.757376, 17.911852 and 24.810012 ms. The largest interval is 69.836103 ms.
The whole-pair bootstrap P99 interval is [22.634203, 27.942371] ms; resampling
the 16 consecutive four-pair blocks gives [22.768812, 27.795804] ms. Both use
4,000 deterministic resamples. These observed values describe this capture.

`pilot/` retains two preliminary cases separately from the predeclared
360-run corpus. Final native builds have no warnings or errors. Initial build
logs remain available, including warnings subsequently removed from the
test-only harness and retained fixture-field names.

## Offline verification

From this directory, Python 3 can verify the retained results without Rust,
registry access or a protocol rerun:

```sh
python3 check_sweep_archive.py
python3 analyze_latency.py --check
python3 render_tables.py --check
python3 verify_packet.py
```

`sweep/archives.json` inventories eight deterministic ZIP volumes and all
1,440 members: the compressed public trace, execution receipt, independent
recount and original execution log for each case. The archive checker verifies
every digest and feeds those exact bytes to the unchanged, pre-execution
`analyze_sweep.py` recount. It checks the retained case recounts against newly
derived rows. No extraction is required. The full `sweep-summary.csv` contains
every per-case metric from the JSON, encoding structured outcomes as JSON cells.
The table checker also verifies this complete 360-row CSV projection.

`artifact-manifest.json` binds all retained files, and
`sources/preexecution-manifest.json` separately binds the plan, harnesses and
analysis/collection inputs frozen before execution. The source helper paths
listed in `sources/helper-dependencies.json` must remain beside this packet.
The packet contains source, locked dependency records, build receipts,
executable digests and raw observations. Rebuildable toolchains, compiler
output directories and executable files are not required for offline checking.

## Reproduce

With Rust/Cargo 1.98.1, a C compiler and the locked registry dependencies:

```sh
python3 prepare.py --work-dir /tmp/qperiapt-experiment-completion
```

The build log identifies the native test executable under `target/release/deps`.
Run the sweep with that exact executable and a fresh artifact output directory:

```sh
python3 run_sweep.py --binary /tmp/qperiapt-experiment-completion/target/release/deps/EXACT_NATIVE_TEST_BINARY --workers 7
python3 analyze_sweep.py
python3 analyze_sweep.py --check
```

After other substantial local work has stopped, collect the separately timed
run with the delivery binary and an admitted logical CPU:

```sh
python3 collect_latency.py --binary /tmp/qperiapt-experiment-completion/target/release/qperiapt-paper-delivery-harness --work-dir /tmp/qperiapt-experiment-completion --cpu ADMITTED_CPU
python3 analyze_latency.py
python3 analyze_latency.py --check
python3 render_tables.py
python3 pack_sweep.py
python3 check_sweep_archive.py
```

The runners reject an existing output directory. Before a fresh collection,
copy the artifact tree to a disposable work area, preserving the sibling
dependencies above but omitting this packet's existing `sweep/`, `latency/`
and `pilot/` result directories. Keep the retained paper results unchanged.
Replace `ADMITTED_CPU` with a logical CPU from the process's allowed affinity
set; the recorded run used CPU 8. Host timing conditions change across
captures; the exact raw samples, host description, binary/lock/source identities
and analysis procedure are retained for each run.
