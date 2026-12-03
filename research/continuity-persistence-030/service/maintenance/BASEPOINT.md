# Fixed-generator multiplication in signed Continuity receipts

The P-256 table reduced the classical signing time for a singleton Witness reply from 251 to 76 μs on Hamilton. ML-DSA executes concurrently and still occupied about one millisecond. The marginal four-pair Witness throughput ratios over the preceding mixed-command engine were 0.9993× and 0.9990× in the two exclusive Hamilton allocations and 1.0160× on the Mac. Against 0.2.1, Hamilton reached 1.310× and 1.314× witnessed throughput across the two runs. The further 2× target remains open. [Native timing cohorts](basepoint-cohorts.json) · [Paired reader](basepoint_service.py)

The integrated product is `460d24d2` on the local `research/continuity-fixed-base` branch. Its parent `d33e715e` contains the preceding engine changes on the selected 0.2.1 source `25c009c5`. The final commit changes one dependency feature. Eighteen previously changed files matched the installed-package performance build byte for byte. Two test-only files matched the native qualification build. The package metadata remains at the selected maintenance version while these commits undergo research qualification. [Integrated source identities](evidence/20261203-p256-basepoint/PRODUCT.json) · [Two standard Git patches for the selected source](evidence/20261203-p256-basepoint/product-patches.zip)

## Full-service comparisons

Each cell gives the pooled candidate/control ratio and the number of threshold-reaching blocks. Lower is better for single-pair epoch-one 1 KiB offer-to-durable p50. Higher is better for the four-pair confirmed rate. Passing requires a pooled p50 ratio at most 0.70 or a throughput ratio at least 2.00 and seven qualifying blocks of eight. Both Hamilton allocations used cn120 with 128 allocated CPUs and native XFS. The Mac ran on Apple Silicon and APFS with verified AC power. Across the 18 workload archives the reader reopened 34,560 application effects. [First Hamilton capture](evidence/20261203-p256-basepoint/linux/SUMMARY.json) · [Independent Hamilton repetition](evidence/20261203-p256-basepoint/linux-repeat/SUMMARY.json) · [Mac capture](evidence/20261203-p256-basepoint/mac/SUMMARY.json)

| Run | Control | Local p50 | Witness p50 | Local four-pair rate | Witness four-pair rate |
| --- | --- | ---: | ---: | ---: | ---: |
| Hamilton 1 | Previous mixed-command candidate | 1.002× (0/8) | 1.001× (0/8) | 1.009× (0/8) | 0.999× (0/8) |
| Hamilton 1 | Maintenance 0.2.1 | 0.674× (8/8) | 0.820× (0/8) | 1.440× (0/8) | 1.310× (0/8) |
| Hamilton 1 | Published 0.2.0 | 0.463× (8/8) | 0.484× (8/8) | 2.063× (8/8) | 2.280× (8/8) |
| Hamilton 2 | Previous mixed-command candidate | 0.999× (0/8) | 1.020× (0/8) | 1.002× (0/8) | 0.999× (0/8) |
| Hamilton 2 | Maintenance 0.2.1 | 0.674× (8/8) | 0.824× (0/8) | 1.425× (0/8) | 1.314× (0/8) |
| Hamilton 2 | Published 0.2.0 | 0.461× (8/8) | 0.486× (8/8) | 2.063× (8/8) | 2.279× (8/8) |
| Mac | Previous mixed-command candidate | 0.954× (0/8) | 0.944× (0/8) | 1.030× (0/8) | 1.016× (0/8) |
| Mac | Maintenance 0.2.1 | 1.048× (1/8) | 1.008× (0/8) | 1.025× (0/8) | 1.000× (0/8) |
| Mac | Published 0.2.0 | 0.594× (8/8) | 0.523× (8/8) | 1.135× (0/8) | 1.705× (1/8) |

The direct Witness comparison used the identical predecessor and candidate executables across both orders on each host. The ranges below cover the four block ratios in each order. Between different baselines, each control and candidate had their own measured windows. Single- and four-pair results answer separate workload questions.

| Run | Previous → candidate, confirmations/s | Candidate first | Previous first |
| --- | ---: | ---: | ---: |
| Hamilton 1 | 26.896 → 26.876 | 0.994–1.015× | 0.988–1.003× |
| Hamilton 2 | 26.948 → 26.920 | 0.989–1.011× | 0.992–1.009× |
| Mac | 10.893 → 11.067 | 1.111–1.158× | 0.848–0.970× |

Against the selected 0.2.1 maintenance control, doubling the witnessed service rate on Hamilton requires 41.50 and 41.41 confirmations/s respectively. The candidate spent 34.99 and 34.85 ms per confirmation in the one serialized handler. Its measured ceilings were 28.58 and 28.69/s even with perfect overlap elsewhere. Reaching the target requires another 31.1% and 30.7% reduction in that cost. This workload uses closed-loop delivery across four independently enrolled pairs.

## What occupies the signing interval

Two separately instrumented native executables ran eight counterbalanced service windows with 480 verified application effects. Every measured reply was attributed to its original dispatch width. The whole-dispatch clock charges an elapsed group once. Component clocks are measured per signature and can overlap across workers. The spawn, post-quantum execution and join intervals are disjoint on the calling thread. The ECDSA computation runs on its helper. [Clock placement](basepoint_phases.py) · [Per-width costs and call counts](evidence/20261203-p256-basepoint/clocks/COST.json)

| Four-pair diagnostic | Singleton, μs control → candidate | Two-member group, μs control → candidate |
| --- | ---: | ---: |
| Whole signing dispatch, per dispatch | 1072.0 → 1063.7 | 1614.5 → 1590.9 |
| Hybrid signing, per signature | 1068.3 → 1059.9 | 1123.8 → 1114.3 |
| ECDSA, per signature | 251.3 → 76.3 | 255.4 → 77.8 |
| ML-DSA, per signature | 1009.8 → 1001.6 | 1074.2 → 1065.7 |
| Start helper, per signature | 54.5 → 53.8 | 42.9 → 43.1 |
| Wait for helper, per signature | 2.0 → 2.2 | 2.3 → 1.1 |

An additional provider-only probe measured the original public-matrix expansion inside 512 actual ML-DSA-65 signing operations. In each of eight blocks it visited the same 64 verified signing inputs in a registered alternating order. Each output had to match its original ML-DSA signature byte for byte. The original expansion averaged 102.8 μs out of 727.5 μs per provider signature, or 14.1%. Retaining the expanded matrix for an ML-DSA-65 signing key would require 30,720 bytes for its 6 × 5 polynomials of 256 four-byte coefficients. The service had 21.79 original signed requests per confirmation. To close the Hamilton gap by accelerating reply signatures alone, the savings would have to average at least 500 and 491 μs per request, even if every microsecond removed reduced serial handler time. The isolated expansion measurement therefore gives weak support for carrying a provider fork solely to retain this matrix. [Registered provider and source sites](matrix-probe-inputs.json) · [Original intervals](evidence/20261203-p256-basepoint/matrix/MATRIX.json)

## Wire equivalence, original data and the standard operator

The four native test executables on Mac and Hamilton produced the same 237,380 public bytes. The independently selected OpenSSL peer verified all 64 hybrid envelopes and rejected 192 purpose or signature-component changes. Both feature selections matched the RFC 6979 P-256/SHA-256 vector under concurrent first use. The selected builds also passed the original Witness fault tests, formatting and strict Clippy. [Public signed corpus](evidence/20261203-p256-basepoint/qualification/public-wires.bin) · [Independent provider receipt](evidence/20261203-p256-basepoint/qualification/PEER.json)

Three real TLS recovery cases used the original writer built from the verified 0.2.0 distribution and the integrated candidate. They covered a release writer with a candidate reader and either peer version, and a candidate writer reopened by a release reader with a release peer. Each case retained the original message, context, ciphertext and single durable application record through unknown-commit reconciliation, with two readbacks and a controlled protocol clock for expiry. The integrated candidate passed 19 further recovery and authority controls and five physical-file synchronization cuts. [Upgrade results](evidence/20261203-p256-basepoint/upgrade/RESULTS.json) · [Original and restored public records](evidence/20261203-p256-basepoint/upgrade/records.zip)

The usual `q-periapt-continuity-witness serve` process exposed a separate default-deadline failure on the Mac. In two fresh candidate sessions and one predecessor session, two original deliveries reached durable inbox readback, including the lost-ACK case across a real Witness SIGKILL/reopen. All three first rekey invocations then exhausted the independent client's unchanged 30-second budget. The externally timed predecessor and candidate calls took 30.26 and 30.36 s to exit. Both native services had returned their completed responses with zero reported operation errors. On the predecessor, a diagnostic recording made only after the exception located the deadline check inside `complete_rekey → _rekey_step → _admit → run.now`. This identifies where the exhausted budget was observed. The time spent in the preceding stages requires separate attribution. [Default CLI comparison and timing](evidence/20261203-p256-basepoint/operator/OUTCOMES.json) · [Actual native providers](evidence/20261203-p256-basepoint/operator/NATIVE.json)

Reopening the first failed candidate's original session and Witness keys and invoking the same epoch-one operation under a fresh default budget returned the original session at epoch one in 28.31 s with one remaining network exchange. The next native rekey also reached its original TCP deadline. A new invocation recovered epoch two on the original session in 23.74 s. The reverse delivery confirmed in 26.28 s, and the independent recipient reopened the exact message. The default first-invocation rekey gate remains failed. The ordinary standalone entry point processes one frame at a time. All performance-table measurements used the signed workload dispatcher. [Reconciliation and original readback records](evidence/20261203-p256-basepoint/operator/public.zip) · [Replayed operator outcomes](evidence/20261203-p256-basepoint/operator/EVALUATION.json)

## Interrupted attempts and replay

The first Mac build check compared the installed crate lock with the observer lock. Both locks separately matched the corresponding predecessor bytes. The corrected check pins each to its proper control. Strict Clippy found two fixture-only indexing issues after the first native signature runs. The corrected fixtures give the same public corpus. A subsequent shared-node compiler reached its 1,500-second timeout after more than 20 million major page faults. The same corrected source passed on cn120 with its compiler staged on node-local storage. Dependent timing jobs that never started have zero elapsed time. The first isolated matrix clock build failed strict provider lints and produced no timings. The corrected clock retained the registered algorithm, inputs and schedule. [Attempt records and original diagnostics](evidence/20261203-p256-basepoint/interruptions/ATTEMPTS.json) · [Initial matrix compiler result](evidence/20261203-p256-basepoint/matrix/INITIAL.json)

The reference application initially could not locate its OpenSSL development headers. Its native build used the existing project-local OpenSSL 3.5.9 prefix. The separate Python peer used OpenSSL 4.0.1 from the hash-checked cryptography wheel. In the continuation fixture the native operator rejected a command file whose test directory had mode 0755. A fresh owner-only directory restored the original private-file contract before the measured second rekey and reverse delivery. [Native dependency identities](evidence/20261203-p256-basepoint/operator/NATIVE.json) · [Operator transcripts](evidence/20261203-p256-basepoint/operator/public.zip)

The Mac switched to battery and slept after the direct comparison. The previously sealed two direct windows retained their AC and receiver records. The unfinished maintenance latency archive lacked an AC end receipt. After reconnection the whole window was collected again from fresh enrollments, followed by all remaining windows. The frozen binaries, order and thresholds were identical. [Resumption and excluded archive digest](evidence/20261203-p256-basepoint/mac/RESUMED.json)

Run the standard-library reader from the repository root. It reopens the service and upgrade records, checks the frozen source and native controls, independently recalculates the per-block decisions and confirms the qualification, component and operator transcripts. The separate OpenSSL verifier can also recheck the retained public corpus with the pinned peer provider. [Offline evidence reader](basepoint_replay.py) · [OpenSSL corpus verifier](basepoint_peer.py)

```sh
python3 -B -S research/continuity-persistence-030/service/maintenance/basepoint_replay.py
```

## Selection before measurement

The pinned ECDSA signer calls P-256 fixed-generator multiplication for each original nonce. The selected service was compiled with RustCrypto P-256 0.14.0 and primeorder 0.14.0. Its compiler record shows the variable-base backend. Enabling the existing `p256/precomputed-tables` feature selects `primeorder/basepoint-table`. The signing path then uses the provider's constant-time table selector. The lazy, process-wide table contains multiples of the public curve generator. The verification routine for the double-scalar operation continues to use the provider's existing implementation. The selected build uses the same native Rust compiler, package bytes, lockfiles, ECDSA and ML-DSA versions, signed messages, randomness, low-S wire encoding and storage transactions. Both actual compiler outputs and the full resolved feature and dependency graphs must agree with the registration. [Source, packages and native controls](basepoint-inputs.json) · [Feature verification](basepoint_feature.py)

Use fresh processes for a simultaneous first use by four signers and check the P-256/SHA-256 known-answer signature. Build the previous and selected features separately. Compare all bytes of 64 hybrid signed envelopes across four fixed public fixtures, both Anchor purposes and eight message sizes. Verify each envelope, reject a changed purpose and a changed byte in either component. Exercise original commit cancellation, both crash boundaries, sync failures, authorization and read-only groups with the selected build. [Known-answer vector, RFC 6979 A.2.5](https://www.rfc-editor.org/rfc/rfc6979.html#appendix-A.2.5) · [Native qualification cases](basepoint_wire_tests.rs)

Compare the candidate directly with the preceding mixed-command binary and with the frozen 0.2.1 and published 0.2.0 controls. Each host runs both protection profiles, eight counterbalanced blocks per metric, one pair for epoch-one 1 KiB offer-to-confirmation p50 and four independent pairs with four rekeys for confirmed deliveries per second. Preserve every receiver effect. A p50 ratio at most 0.70 or throughput ratio at least 2.00 also requires seven qualifying blocks of eight. Report the candidate-first and control-first results separately to expose the Mac order effect. Repeat all three Linux comparisons once with precisely the same executables in a new exclusive allocation regardless of the first result. The Mac uses its original native APFS controls on AC power. A separately instrumented comparison on Hamilton measures the classical and post-quantum signing work in the original singleton and grouped dispatch paths. [Service runner](basepoint_service.py)
