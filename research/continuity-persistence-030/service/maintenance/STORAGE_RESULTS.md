# Full-service measurements of the 0.2.1 default and two storage treatments

On the tested M4 Max with one internal Apple SSD, the default 0.2.1 candidate met the 30% application-latency target in both protection profiles. Four-pair throughput rose by 18.5% locally and 73.7% with the signed TCP Witness. Neither profile met the 2× gate. The two experimental changes to flush timing also missed the throughput target. [Registered protocol](PROTOCOL.md) · [Independent replay](evidence/20261202-storage/results.json)

## Paired results

Every row compares fresh runs of the indicated control and treatment. Latency is the median time from a 1 KiB epoch-one application offer through durable confirmation, over 32 observations per arm and profile. Throughput counts 768 confirmed messages across eight complete four-pair windows per arm and profile. Each window includes four rekeys. A passing result requires the pooled target and at least seven of eight paired blocks. A negative reduction indicates that the candidate took longer.

| Control → treatment | Profile | Offer p50, ms | Reduction | Blocks ≥30% | Confirmations/s | Ratio | Blocks ≥2× |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0.2.0 → 0.2.1 default | Local | 166.83 → 92.69 | 44.44% | 8/8 | 12.82 → 15.19 | 1.185× | 0/8 |
| 0.2.0 → 0.2.1 default | Witness | 302.26 → 161.85 | 46.45% | 8/8 | 5.57 → 9.68 | 1.737× | 1/8 |
| 0.2.1 → early registration | Local | 92.14 → 92.07 | 0.07% | 0/8 | 15.07 → 15.43 | 1.024× | 0/8 |
| 0.2.1 → early registration | Witness | 160.49 → 164.65 | −2.59% | 0/8 | 9.51 → 9.78 | 1.028× | 0/8 |
| 0.2.0 → early registration | Local | 163.81 → 96.32 | 41.20% | 8/8 | 12.76 → 15.25 | 1.195× | 0/8 |
| 0.2.0 → early registration | Witness | 298.17 → 160.36 | 46.22% | 8/8 | 5.56 → 9.54 | 1.717× | 1/8 |
| 0.2.1 → full flush at redb selection | Local | 93.62 → 112.05 | −19.68% | 0/8 | 15.70 → 17.00 | 1.083× | 0/8 |
| 0.2.1 → full flush at redb selection | Witness | 164.76 → 189.23 | −14.85% | 0/8 | 9.68 → 8.48 | 0.875× | 0/8 |
| 0.2.0 → full flush at redb selection | Local | 167.87 → 115.80 | 31.02% | 6/8 | 12.55 → 17.14 | 1.366× | 0/8 |
| 0.2.0 → full flush at redb selection | Witness | 296.92 → 193.17 | 34.94% | 4/8 | 5.48 → 8.57 | 1.564× | 0/8 |

## Where the time went

In an earlier size-isolation experiment the compact intent reduced redb bytes per ordinary message from 846,080 to 538,880 locally and from 972,160 to 664,960 with Witness. The 20 and 30 synchronization calls and the 22 signed Witness exchanges stayed in place. Calculating the authenticated splice also cost time. Measured time inside the synchronization calls rose from 83.26 to 84.54 ms locally and from 121.74 to 126.24 ms with Witness in that four-block experiment. Block-to-block variation prevents assigning the whole latency change to encoding or storage. [Original size and CPU controls](../README.md#why-smaller-writes-can-take-longer)

The default 0.2.1 path combines five redundant Witness observations and keeps all five signed Advances for an ordinary message. Eligible files on the verified device can share one full flush after the requisite successful pushes. In the four-pair default windows the median numbers of eligible and actual full calls were 1,288 and 1,249.5 locally, and 1,812 and 1,794.5 with Witness. Earlier registration increased the opportunity to join a round by only a few calls per 96-message window. Moving the full flush inside redb reduced the number of ordering operations but increased one-pair latency in both comparisons with the maintenance default. [OS counters and all paired ratios](evidence/20261202-storage/results.json) · [Durability and authority boundaries](../COALESCING.md#which-boundaries-can-share-work)

The serialized Witness handler used 69.29 ms per confirmation over the eight default windows. With that observed cost, 14.43 confirmations/s is an upper bound even if every other cost overlaps. Twice the current default rate would require 19.35 confirmations/s and at least a 25.42% reduction in handler time. Handler time includes authorization, cryptographic work and storage. [Summed observations and per-window times](evidence/20261202-storage/witness-time.json)

## Recovery and reproduction

The reader reopened 19,200 original application effects across 320 cohorts. It checked the exact session, message ID, application bytes, signed request counts, rekey and full service interval. Changed-record tests covered truncated intervals, partial completion, missing effects, repeated IDs, a different receiver and a mismatched Witness count. The timing binaries used 12 installed Rust SDK packages and the separate Continuity archive from source `c4af820e88d9456fb54a1a7f4c159a5a0f998deb`. The maintenance publication pipeline tracks its own candidate source and separately verified archives. [Binary and source registrations](evidence/20261202-storage/registered-inputs.json)

Mixed-version runs reopened the same pending message through both upgrade directions and an uncertain signed Witness outcome. A physical Samsung phone recovered the original ciphertext, applied one effect and read it back twice. On a mounted volume with 8 KiB free the old example exposed an incomplete effect and failed to confirm on retry. The repaired example recovered the original message after space returned. The internal and virtual APFS runs also verified the default topology selection. These fault experiments cover process interruption, failed syncs and space exhaustion. [Physical Android](evidence/20261202-storage/recovery/samsung-upgrade/RESULTS.json) · [8 KiB free](evidence/20261202-storage/recovery/full-volume-8192/RESULTS.json) · [Storage selection](evidence/20261202-storage/recovery/volume/RESULTS.json)

Run `python3 results.py evidence/20261202-storage` from this directory to replay all ten archives. The standalone review ZIP passed the same check after fresh extraction. [Review ZIP checksum](evidence/20261202-storage/review-packet.json)
