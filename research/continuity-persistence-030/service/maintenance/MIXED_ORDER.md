# Sharing an ordering barrier with a durable file completion

The control uses maintenance source `e092a079e9ff3732efe84f7a67fc53768cf97029`. Use its twelve installed SDK archives and separate Continuity engine in both arms. The earlier four-pair traces found few other full-flush requests arriving within 250 µs. Redb and the publication code also issue weaker ordering requests. The experiment tests whether these can use a concurrent full flush without adding a collection delay. [Fixed-arrival calculation](DIRECT_FLUSH.md#how-much-work-can-a-shared-flush-cover)

On the verified internal Apple SSD a contended member first completes its own file-specific kernel push. A leader takes the ready set and issues a command on its pinned descriptor. If any member requires stable storage, the command must be a full media flush. An all-ordering round can use a device barrier. Every member receives that command’s outcome. A later arrival must join a new round. A refused file push excludes the caller. A full queue uses each caller’s original operation. The sole fast-path owner’s command also pushes its own file. These rules use the same-device semantics of Darwin and the existing descriptor and mount checks. [Apple fcntl specification](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/fcntl.2) · [Exact experimental patch](../mixed-order-flush.patch) · [Input and output file digests](mixed-order-inputs.json)

The original two journal transactions, expected-head checks, five ordinary signed Advances, application effect, and final release checks all retain their individual boundaries. The experiment includes a mixed round with a forced full-sync error, a full request arriving after an ordering snapshot, and reopening two real files after one promoted full flush and process exit. Run the original five cut points, the three mixed-version arrangements and the nineteen controls on the candidate before timing.

Run eight alternating paired blocks per profile and workload. Compare with both a fresh run of the selected maintenance binaries and a fresh run of the frozen public 0.2.0 control. Both use the original full-service observers. The latency gate is a reduction of at least 30% in the pooled epoch-one 1 KiB application-offer p50 and in at least seven of eight pairs. The throughput gate is at least twice the pooled four-pair confirmed rate and twice the control in at least seven of eight pairs. The four-pair interval includes 96 durable application effects and four rekeys. The single signed TCP Witness retains its original request handling. [Measurement definitions](PROTOCOL.md)

## Paired observations on the internal SSD

The receiver reopened and verified 7,680 original application effects. Each configuration and comparison supplied eight counterbalanced blocks. Against maintained 0.2.1 the local treatment increased the confirmed four-pair rate by 32.8% while single-pair latency rose by 5.0%. Sharing also improved Witness throughput, with little change in its offered median. Against published 0.2.0 the candidate met the latency criterion in both profiles. The throughput criterion remained open. [Full numeric readback](evidence/20261202-mixed-order/results.json) · [Physical process cuts](evidence/20261202-mixed-order/physical-file-observations.json)

| Control | Configuration | Offered p50, control → treatment (ms) | Latency change | Confirmed/s, control → treatment | Rate ratio | Passing blocks, latency / rate |
|---|---|---:|---:|---:|---:|---:|
| 0.2.1 | Local | 93.90 → 98.59 | +4.99% | 14.645 → 19.444 | 1.328× | 0 / 0 |
| 0.2.1 | Witness | 166.86 → 164.79 | −1.24% | 9.734 → 10.777 | 1.107× | 0 / 0 |
| 0.2.0 | Local | 163.99 → 102.54 | −37.47% | 12.960 → 19.766 | 1.525× | 7 / 0 |
| 0.2.0 | Witness | 298.19 → 166.27 | −44.24% | 5.950 → 11.044 | 1.856× | 8 / 3 |

In the two maintained-control comparisons the median counts of eligible full flushes stayed at 1,288 locally and 1,812 with Witness. The median counts of actual full flushes fell from 1,249.5 to 1,041.5 locally and from 1,788 to 1,749.5 with Witness. A distinct signed Witness selection is still needed for every ordinary Advance in this experiment. The results support further testing of mixed ordering on this hardware. The public maintenance package retains its separately qualified scheduler.
