# Service and native verification of the final Witness candidate

On 5 December 2026 the Mac16,5 compared the publicly qualified 0.2.1 product source `189463d2` with the final research source `83fea9ef`. Both programs were freshly built with Rust 1.98.1 from the registered workload and lock. The 64 cohorts reopened 3,840 application effects. The single-pair latency workload timed a 1 KiB offer through durable confirmation. The four-pair throughput workload kept four independently enrolled pairs active and rekeyed each lane. [Registered workload and original observations](evidence/20261205-final-service-83fea9ef/SERVICE_AND_NATIVE.zip)

| Endpoint | 0.2.1 | Final candidate | Candidate/control | Blocks at target |
| --- | ---: | ---: | ---: | ---: |
| Local offer p50, ms | 96.196 | 99.718 | 1.037 | 0/8 |
| Witness offer p50, ms | 160.359 | 156.881 | 0.978 | 0/8 |
| Local confirmations/s | 14.561 | 14.466 | 0.994 | 0/8 |
| Witness confirmations/s | 9.847 | 10.786 | 1.095 | 0/8 |

A latency cell requires a pooled ratio at most 0.70 and throughput requires at least 2.00. Each also requires seven of eight paired blocks at its threshold. None of the four cells passed. The standalone Witness exchange measures a different ownership pattern. Its 30-second deadline trials and the two directions of installed-state replacement have their own record. [Standalone exchange](WITNESS_CLOSE_CONFIRMATION.md)

For a fixed four-pair block, let `W` be the control elapsed time and `H` the candidate's serialized Witness handler time. Each side confirmed 96 deliveries. Even complete overlap of all other work leaves an elapsed time at least `H`. Doubling the control rate therefore requires a fractional reduction in `H` of at least `max(0, 1 - W/(2H))`. The pooled bound was 12.81%. A uniform reduction across the observed blocks must reach 20.30% to make seven of eight blocks eligible. Every block had a positive requirement. These bounds assume the recorded handler work and express necessary conditions for that schedule. [Analysis registration](evidence/20261205-final-service-83fea9ef/HANDLER_ANALYSIS_REGISTRATION.json) · [Per-block durations and results](evidence/20261205-final-service-83fea9ef/RESULT.json)

The macOS and Ubuntu arm64 executables each passed all 1,471 registered native engine tests. The complete executable lists matched the original Cargo outcomes by name. The macOS collector's first lookup expected the final target directory. Cargo had placed the running test binary under its configured build directory. The corrected reader matched the digest observed while that process was live and reconciled the original run. [macOS collection record](evidence/20261205-final-service-83fea9ef/MAC_CENSUS_RECONCILIATION.json)

Extract the evidence archive and run `python3 -I -S -B verify.py`. Add `--public-source` to reconstruct the measured product from the published Git tag and the retained research bundle. Python 3.11.18 reproduced the offline results. Python 3.14.10 also completed a fresh public-source reconstruction. [Standalone replay and original service observations](evidence/20261205-final-service-83fea9ef/SERVICE_AND_NATIVE.zip)
