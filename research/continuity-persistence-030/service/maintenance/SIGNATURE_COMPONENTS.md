# Concurrent computation of the two required signatures

The sampled campus service spent time in both ECDSA and ML-DSA on its clients, receivers and shared Witness. Retaining the canonical P-256 verification point changed direct four-pair throughput by less than one percent in both configurations. The signer still computes ML-DSA and ECDSA sequentially on the very same bound message. The registered Linux treatment computes deterministic ECDSA in one scoped helper while the caller computes ML-DSA with the original reserved randomness. The original length, order and low-s encoding are used after both computations return. All verified signatures, protocol operations, authenticated writes, receiver effects and acknowledgements follow the same paths. [Original instruction samples](evidence/20261202-hamilton-samples-20f80a00/READBACK.json) · [Original point comparison](PREPARED_POINT.md) · [Signing change](../concurrent-signature-components.patch)

The helper borrows the existing signer and public message for one call. The scheduling bound is one additional native thread per simultaneously executing signing operation. A resource-limited or unavailable thread creation uses the original sequential pair once, before either computation starts. A signing or worker error withholds the entire signature. The experiment runs on Linux. The numerical comparison tests the cost of starting and joining these helpers under ordinary service load.

Before measurement, compare the complete output byte for byte with separate calls to the original two providers on two purposes and three fixed reservations each. Run the original closed-owner and restored signing reservation, independent key, publication, historical authorization, purpose and fresh Witness suites, then strict Clippy. Use the preceding canonical-point binary as the direct control and the same frozen 0.2.0 and 0.2.1 binaries as the two product controls. Use eight counterbalanced blocks per profile, one offered message through durable confirmation, and four independently enrolled pairs. Require the pooled target and seven of eight qualifying blocks. The external peer packet counts new effects only after all three original captures replay successfully. [Registered inputs](signature-components-inputs.json) · [Native service runner and replay](signature_components_service.py)

## First complete service comparison

All 11,520 application effects were independently reopened. The four-pair witnessed service exceeded twice the 0.2.0 rate in seven of eight pairs. The lowest block ratio was 1.9895. The one-sided order-statistic bound was 2.0115. Eight original signing and authorization tests also completed, followed by strict Clippy. The fixed-reservation comparison checked both complete provider outputs on six inputs. [Original block-level results](evidence/20261202-hamilton-components-20f80a00/READBACK.json) · [Source and execution records](evidence/20261202-hamilton-components-20f80a00/PROVENANCE.json)

| Control | Profile | Offered p50 in ms | Reduction | Blocks ≥30% | Confirmed/s | Ratio | Blocks ≥2× |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Same engine with sequential signing | local | 29.610 → 29.595 | 0.05% | 0/8 | 120.633 → 122.212 | 1.013× | 0/8 |
| Same engine with sequential signing | witness | 107.373 → 96.860 | 9.79% | 0/8 | 22.276 → 24.109 | 1.082× | 0/8 |
| Published 0.2.0 | local | 43.619 → 29.559 | 32.23% | 8/8 | 85.363 → 123.048 | 1.441× | 0/8 |
| Published 0.2.0 | witness | 182.616 → 98.978 | 45.80% | 8/8 | 11.906 → 24.128 | 2.027× | 7/8 |
| Maintenance 0.2.1 | local | 29.800 → 29.496 | 1.02% | 0/8 | 122.790 → 123.862 | 1.009× | 0/8 |
| Maintenance 0.2.1 | witness | 104.617 → 96.586 | 7.68% | 0/8 | 20.700 → 24.160 | 1.167× | 0/8 |

## Frozen-binary replication

Repeat all three comparisons in a new exclusive 128-core allocation on cn120. The test partition exposes this single node. Rehash both executables and their operation, package and wire identities for each pair against the original premeasurement manifest. Use fresh enrolled pairs and original durable callbacks. Repeat the same eight counterbalanced blocks and the same four individual decisions in each comparison. Report the replication separately. No pooled result across runs substitutes for a failed replication. [Executable and input pins](signature-replication-inputs.json)

A separate Linux reliability run exercises an unavailable signing worker. A parent process lowers only its already running child test process's soft process limit. The child first observes the kernel's thread-creation refusal, then signs the same reserved input and checks the complete bytes against the two original signers. The release and the service measurements include no test coordination code. The same selected experimental source also runs the existing full journal sync-cut, failed first write, signer reopening and reserved-signature recovery cases. [Isolated test source](signing_thread_fallback.rs)

### Replication

A second exclusive allocation ran all three comparisons with the identical binaries, fresh enrollments and independent application files. The reader reopened another 11,520 effects. [Replicated service records](evidence/20261202-hamilton-components-repeat-20f80a00/READBACK.json) · [Frozen inputs and second allocation](evidence/20261202-hamilton-components-repeat-20f80a00/PROVENANCE.json)

| Control | Profile | Offered p50 in ms | Reduction | Blocks ≥30% | Confirmed/s | Ratio | Blocks ≥2× |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Same engine with sequential signing | local | 29.442 → 29.434 | 0.03% | 0/8 | 122.419 → 123.143 | 1.006× | 0/8 |
| Same engine with sequential signing | witness | 105.886 → 98.166 | 7.29% | 0/8 | 22.493 → 24.083 | 1.071× | 0/8 |
| Published 0.2.0 | local | 43.493 → 29.438 | 32.32% | 8/8 | 85.065 → 123.196 | 1.448× | 0/8 |
| Published 0.2.0 | witness | 182.217 → 96.431 | 47.08% | 8/8 | 11.918 → 24.357 | 2.044× | 8/8 |
| Maintenance 0.2.1 | local | 29.687 → 29.479 | 0.70% | 0/8 | 122.506 → 123.189 | 1.006× | 0/8 |
| Maintenance 0.2.1 | witness | 106.981 → 97.289 | 9.06% | 0/8 | 20.683 → 24.139 | 1.167× | 0/8 |

Against 0.2.0 the witnessed throughput result passed in both allocations, with 7/8 and 8/8 qualifying pairs. The local configuration had zero qualifying pairs in both. On either configuration, the additional 30% and 2× goals relative to the qualified maintenance runtime remain open.
