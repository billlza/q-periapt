# Volume completion on the four-pair workload

The Mac16,5 ran eight fresh windows on its original APFS data volume. All used one executable built from research source `b0fe0fecafca9b554849ebb042c10f0eff6f97e8` with observations around the existing Darwin storage calls. Local and Witness each ran twice with observation enabled and twice with it disabled, in counterbalanced order. Each window completed 96 deliveries across four independently enrolled pairs. The original application reader verified all 768 persisted payloads. [Registered study and original interval records](evidence/20261205-volume-intervals/STUDY.zip)

| Profile | Native full time for 96 deliveries, s | Full share of wall time | Wall time covered by any observed storage call | Budget at twice the earlier public rate, s | Required reduction in full time at fixed costs |
| --- | ---: | ---: | ---: | ---: | ---: |
| Local | 5.12–5.25 | 86.08–86.22% | 94.38–95.42% | 3.239 | 36.75–38.28% |
| Witness | 5.70–5.72 | 77.54–77.66% | 89.16–90.26% | 4.986 | 12.48–12.89% |

The four traces recorded a single volume owner. Each native full operation was enclosed by exactly one call under that owner's mutex. The full operations were disjoint. All traced operations succeeded, with zero capacity fallbacks and zero intervals crossing a measurement boundary. The occupied-time calculation takes the union of ordering barriers, file pushes and full completions. Overlapping calls contribute their common interval only once. [Per-window replay](evidence/20261205-volume-intervals/RESULT.json)

For 96 deliveries, the elapsed-time budget at twice the earlier public rate R is 96/(2R). If the observed native full operations retain their serialized durations, their sum F alone occupies that much service time. The necessary fractional reduction in F to fit the budget is max(0, 1 − 96/(2RF)). This calculation conditions on the observed call costs and the earlier measured public comparison rates. A different schedule can change individual I/O durations. In this diagnostic, enabling clocks changed the pooled local and Witness rates by 5.90% and 8.33%. The original eight-block comparison supplies the end-to-end release decision. [Registered four-cell comparison](READ_ONLY_WITNESS_RECOVERY.md)

The collection also clarified the scope of the original order counter. It increments after an order operation on an owned redb transaction. The file publication path independently orders its new lease. Each traced window contained exactly 96 additional order completions, matching the 96 fresh, reopened receiver files and the separate call site. Local service therefore observed 2,192 total order operations per window, including 2,096 counted within database transactions.

The archive SHA-256 is `aae3900b93ebcfe3e52c22b027afd43d17b6f884424eaa94c87eb1ea2487a052`. Python 3.11 and 3.14 reproduced the captured timings, source changes and receiver readbacks.

A subsequent paired experiment allowed one contended ordered database to issue its own full sync. The local full-sync wall time fell from 5.226 to 4.665 seconds per 96 deliveries. [Source, eight-block comparison and recovery results](INDEPENDENT_VOLUME_SYNC.md)
