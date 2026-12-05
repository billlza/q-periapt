# Confirming host database unlock in the standalone Witness

At `36ee5051`, an ordinary redb write transaction could keep the host database open after the new helper had already returned a response. Another opener still observed the exclusive file lock. Releasing the original transaction let a fresh process reopen the database and read its original committed marker. The first regression captured the premature success on the public interface. Two additional checks applied identical fixtures to the preceding and corrected sources. One observed the delayed host close and the other checked which operations the request callback can access. [Original failures, corrected tests, product inputs and Git bundle](evidence/20261204-witness-close-confirmation/confirmation.zip)

Source `83fea9ef4c5524d5740cbbb2a8b8ed22eed1d81a` gives the request callback redb’s `ReadableDatabase` interface. Each of the two original host identity checks still opens its own read transaction. The separate anchor store retains the existing signed write and persistence path. The handler now requires the original host backend to report that the file unlock completed. A missing completion or an unlock error withholds the reply. A scoped worker still closes the independent anchor before the host releases its exclusive lock. [Source and qualification inventory](evidence/20261204-witness-close-confirmation/INVENTORY.json)

## Standalone timing

The Mac ran the original native parties and independent application peer with the original 30-second deadline. The control used `e30340ed6edcd78f43b9e57e278ce1227af5ce44`. The four fresh exchanges were registered in the order below. Each restarted the actual Witness after a process kill, retained the protected keys, reached epoch two, and verified all three receiver files. The reopened server returned 449 responses to 449 accepted requests in each exchange.

| Order | CLI rekey, s | Native rekey, s | Reverse delivery, s |
| --- | ---: | ---: | ---: |
| control-A | 11.126 | 10.362 | 6.052 |
| candidate-A | 9.565 | 8.902 | 5.281 |
| candidate-B | 9.575 | 8.897 | 5.158 |
| control-B | 11.257 | 10.357 | 5.909 |

The registered service dispatcher provisions one anchor store and reuses it across frames. The standalone process opens and closes its host and anchor databases for each frame. Their measurements therefore have different denominators. [Service dispatcher sources](evidence/20261204-dispatch-collection/dispatcher-sources.zip)

The separate single-pair service median and four-pair throughput comparison remains available in the [service study](QUALIFIED_SOURCE.md). [Earlier standalone profile and comparison](FORMAL_WITNESS_CLOSE.md)

## Regression and version replacement

On macOS the corrected source passed 91 host-store library cases and all 183 reference-application cases across 13 executables. The 15 Witness unit cases also passed in a focused run. Both affected packages passed their configured formatting and strict Clippy checks. The callback capability test failed to compile with the corrected source as intended. On Ubuntu arm64 the corrected source passed the 73 registered host-store cases and the 183 complete reference-application cases. The source-selected test binaries and original transcripts supply their registrations. [Offline replay](close_confirmation_replay.py)

The qualified 0.2.1 executable and this candidate then replaced each other in both directions across a real lost acknowledgement and forced process exit. Both directions kept the original keys and session, reached epoch two and recovered all three application effects. The replacement process served 449 requests without a read or operation error in each direction. [Two-way replacement transcripts](evidence/20261204-witness-close-confirmation/replacement.zip)

The public-source replay reconstructs the measured product directly from the annotated 0.2.1 tag and the research bundle. [Reproduction instructions](PUBLIC_SOURCE_REPLAY.md)
