# SHAKE implementation comparison on Apple Silicon

The completed 0.2.1 four-pair Witness control spent 69.29 ms inside its one serial signed-request handler per confirmation. Its observed rate was 9.675 confirmations/s. Keeping that measured handler cost gives a ceiling of 14.432 confirmations/s even if all other work overlaps. Twice the observed rate requires at least a 25.42% reduction in the handler cost. These arithmetic bounds describe this workload and its one worker. The sensitivity of the handler time to request overlap and hardware is an experimental question. The reader recomputes both quantities by summing the original eight windows. [Handler-time readback](witness_time.py)

The registered research treatment changes the 24-round Keccak permutation used by the SHAKE implementation in `fips204 0.5.0`. On macOS AArch64 it calls the runtime-dispatched fixed-round function from `keccak 0.2.2`, which is already in the locked product. Other platforms and other round counts use the original function. The small source adapter belongs to the experiment. The build verifies the exact original SHA-3 archive, the two changed files, the complete lock difference, the zeroization feature and the actual transitive feature selection. [Source adapter](permutation.py) · [Pinned inputs](permutation-inputs.json)

Before service measurement, compare SHAKE128 and SHAKE256 against an independent implementation at eleven input lengths and ten output lengths, including absorb and squeeze boundaries. Run the backend test inventory, including the ML-DSA ACVP cases at all three parameter sizes and the independent signing differential. The two ML-DSA implementations can share a permutation dependency. The independent SHAKE readings and the fixed NIST vectors provide separate evidence for the primitive. Check runtime SHA-3 feature detection, the vector executable's instructions, and mixed-version recovery with the original application and Witness controls. A failed check prevents this candidate from entering the service comparison.

Compare the research executable with two freshly measured controls, the installed public 0.2.0 and the default 0.2.1. Use the existing application-offer and four-pair collectors, signed-request counts, receiver-effect checks and eight counterbalanced blocks. The 30% latency threshold uses epoch-one 1 KiB application submissions. The 2× threshold uses four independently enrolled pairs and includes their four rekeys. Each decision requires the pooled threshold and at least seven of the eight paired blocks. Preserve every attempted run and publish the comparison to each control independently. The acceptance runs use the original observers. A separate diagnostic build records the timing of the individual Witness and storage operations. [Service protocol](PROTOCOL.md)

## Matched measurements

The fixed-round adapter passed the 220 independent SHAKE vectors, the 69 backend tests and the mixed-version recovery controls. On this machine it provided no material throughput gain over the maintenance control. The local and Witness latency medians both rose. The adapter remains experimental. [Primitive results](evidence/20261202-permutation/primitives/RESULTS.json) · [Original recovery readbacks](evidence/20261202-permutation/recovery/proof/RESULTS.json)

| Control → treatment | Profile | Offer p50, ms | Reduction | Blocks ≥30% | Confirmations/s | Ratio | Blocks ≥2× |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0.2.0 → maintenance repeat | Local | 165.15 → 88.58 | 46.37% | 8/8 | 12.94 → 15.64 | 1.209× | 0/8 |
| 0.2.0 → maintenance repeat | Witness | 299.33 → 171.63 | 42.66% | 8/8 | 5.48 → 9.58 | 1.748× | 3/8 |
| 0.2.1 → SHAKE adapter | Local | 90.91 → 93.47 | -2.81% | 0/8 | 15.42 → 15.43 | 1.001× | 0/8 |
| 0.2.1 → SHAKE adapter | Witness | 164.48 → 166.41 | -1.17% | 0/8 | 9.71 → 9.73 | 1.002× | 0/8 |
| 0.2.0 → SHAKE adapter | Local | 166.52 → 96.01 | 42.35% | 8/8 | 12.68 → 15.39 | 1.214× | 0/8 |
| 0.2.0 → SHAKE adapter | Witness | 297.14 → 181.32 | 38.98% | 7/8 | 5.56 → 9.46 | 1.702× | 2/8 |

The maintenance repeat used installed packages at `a275292f`. Its two workload binaries differed from the earlier `c4af820e` builds, so it received a fresh comparison against 0.2.0. The SHAKE isolation pair used the same `c4af820e` product archives on both arms. Across these six archives the reader reopened 11,520 application effects. Run `python3 -B results.py evidence/20261202-permutation --suite permutation` from this directory to reconstruct all six rows. [Package and binary inputs](evidence/20261202-permutation/registered-inputs.json) · [Replayed results](evidence/20261202-permutation/results.json)
