# Hosted scheduled four-state and native single-state Keccak

[Forward NTT qualification run 49129469539](https://github.com/billlza/q-periapt/actions/runs/49129469539)
completed successfully on 2026-12-13. Both the native AVX-512 job and the
portable comparison job retained their original measurements. The two ZIPs
here are byte-for-byte copies of those artifacts and match GitHub's SHA-256
digests in `github-provenance.json`.

## Results

The native cohort uses AMD EPYC 9V74, GCC 13.3.0 and CPU affinity `[0]`.
All eight profiles, including `research-scheduled-upstream-x1`, appear in
each of 31 paired blocks, with 512 complete calls per profile. All nine
ML-KEM-512/768/1024 key-generation, encapsulation and decapsulation operations
are present. Each ratio below is the median of baseline/mixed time within
the same block; ratios above one favor the mixed profile.

| ML-KEM-768 operation | Mixed median, microseconds | AVX2 / mixed | Scheduled / mixed | Upstream x1+x4 / mixed |
|---|---:|---:|---:|---:|
| Key generation | 9.0413 | 1.196758 | 1.068850 | 0.998761 |
| Encapsulation | 9.8127 | 1.183880 | 1.063060 | 0.999461 |
| Decapsulation | 12.5691 | 1.175220 | 1.081677 | 0.998625 |

The mixed profile reduces complete ML-KEM-768 time relative to AVX2 by
16.44%, 15.53% and 14.91%; it wins all 31 paired comparisons for each
operation. Relative to the original scheduled profile, the reductions are
6.44%, 5.93% and 7.55%. All six paired bootstrap 95% intervals favor mixed.

Against upstream x1+x4, the key-generation and encapsulation intervals
span one: `[0.9974060, 1.0002855]` and `[0.9981829, 1.0002511]`.
Decapsulation is 0.138% slower in this cohort, with ratio interval
`[0.9979996, 0.9991933]`.

The separate portable cohort uses Intel Xeon 6973P-C, GCC 13.3.0 and
affinity `[0,1,2,3]`. Its seven profiles have the same 31-by-512 complete-call
measurement shape. Its portable/combined-SSE2 paired time ratios are
1.205393, 1.133978 and 1.145964 for
ML-KEM-768. These Intel results are retained separately from the AMD results.

All native profiles pass 180 pinned ACVP cases and 154 SHAKE boundary cases
under UBSan. The five research four-state profiles and two upstream AVX-512
controls each pass 1634 permutation cases. Mixed and upstream x1+x4 have
identical instrumented single-state call counts; mixed and scheduled have
identical four-state call counts for every complete operation.

The published head is `5fbc4fccdb3b0b10c23b5e117338a10c3d13d02f`.
The hosted checkout is PR merge `562b5de6a113d5482180f58c71a139cb8ff76b1e`.
Both have tree `d1583e9449d64e75e6ba724d90d2e73492fb5b35`.
Timing and sanitizer reports share the source, vectors, generated fixture
and upstream assembly hashes. The 156 original operator inputs and three
comparison inputs match the prior published
[GCC 14.2 evidence](../20261213-x1-schedule/README.md).
That earlier AMD cohort used CPU 8 and two timing repetitions; its data are
not pooled with this hosted GCC 13.3 cohort. Exact commit, artifact, source-map
and compiler identities are retained in `github-provenance.json`.

## Recompute

From the repository root:

```sh
python3 research/mlkem-backend-comparison/evidence/20261213-hosted-x1-schedule/summarize.py --check
```

From this evidence directory:

```sh
sha256sum -c SHA256SUMS
python3 summarize.py --check
python3 summarize.py > summary.json
```

The script locates all inputs relative to its own file and uses only the
Python standard library. It checks the two original ZIP digests, source
binding, cohort identities, correctness censuses and paired block shapes.
It independently recomputes all 63 mixed-profile ratios and win counts,
the retained combined-SSE2 ratios and portable win counts, and the derived
statistics in `summary.json`. Each interval uses 20,000 resamples of the
paired ratios with seed 20261213 and sorted percentile indices 499/19499.
Recomputation reads retained data; it does not compile or execute benchmark
or test binaries.
