# Hosted native operator qualification, 13 December 2026

The portable and native AVX-512 jobs in run [49029338038](https://github.com/billlza/q-periapt/actions/runs/49029338038) both succeeded for head `86b0282f0a6cdd93d2b4f01152d4ba8fe4524a3b`. The actual checkout `2997e3ee4a3ea5e613fda12a64a995e24c37e6e1` has the identical tree `7e0826f17125077d79c59471b31b1e4b08465cd0`.

## Observation

This is one hosted observation on **AMD EPYC 9V45 / GCC 13.3.0**. It remains separate from the earlier AMD EPYC 9V74 / GCC 14.2 repetitions and Intel Xeon Platinum 8573C / GCC 13.3 observation.

Seven native profiles each complete 180 pinned ACVP cases and 154 SHAKE boundary cases. Native four-state comparisons retain 1,634 reference cases. Complete-KEM measurements use 31 paired blocks of 512 calls; the four-state permutation uses 31 blocks of 4,096 calls. The candidate is the combined transpose/in-place schedule, with arithmetic and its comparison inputs fixed.

For ML-KEM-768, the ratio is reference time divided by candidate time in each block:

| Reference | Key generation | Encapsulation | Decapsulation |
| --- | ---: | ---: | ---: |
| Existing AVX2 | 1.139552 | 1.126677 | 1.104878 |
| Original research four-state schedule | 1.080229 | 1.070293 | 1.057886 |
| Upstream x4 | 1.020510 | 1.015724 | 1.012238 |
| Upstream x1+x4 | 1.025729 | 1.022806 | 1.031096 |

The original paired-block percentile method gives the following 95% intervals against upstream x1+x4:

| Operation | Paired interval | Candidate wins out of 31 |
| --- | --- | ---: |
| Key generation | [1.023489, 1.029590] | 30 |
| Encapsulation | [1.014085, 1.026881] | 25 |
| Decapsulation | [1.023339, 1.032997] | 31 |

These three within-run intervals lie above one. The measurements describe this CPU/compiler observation; the earlier Intel result remains a separate platform result.

## Retained evidence

Both original ZIPs are preserved in full, with their GitHub artifact metadata and SHA-256 values. All archive member CRCs pass. The four timing/UBSan reports contain 159 unique source inputs; each digest matches the actual Git file bytes at the recorded checkout. Independent recomputation matches all 60 reported paired medians and win counts.

`paired-method.py` is the unchanged `summarize.py` from the earlier schedule packet. The same 20,000 resamples and seed 20261212 are used. `native-independent-recomputation.json` contains every comparison, source input, report digest and method identity. This is an offline reanalysis of the hosted samples; no benchmark was rerun.

To recompute, provide a Git checkout that contains the recorded checkout commit and run:

```sh
python3 -B -W error /absolute/path/to/this/packet/analyze-hosted.py /absolute/path/to/q-periapt
```

`SOURCE.json` binds the jobs and source; `SHA256SUMS` covers every other file in this packet. No manuscript text is changed by this evidence update.
