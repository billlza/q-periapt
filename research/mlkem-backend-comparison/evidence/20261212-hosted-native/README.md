# Hosted native AVX-512 and portable CI evidence

This directory retains the two original artifact ZIPs from the successful
[Forward NTT CI run 49012690868](https://github.com/billlza/q-periapt/actions/runs/49012690868)
for [PR #228](https://github.com/billlza/q-periapt/pull/228). Both ZIPs and the two
supplied audit metadata files are preserved byte for byte. The ZIPs contain
the original timing and UBSan reports, including raw timing batches, compiler
inputs, vector hashes, and compiled-library hashes.

## Source identity and retained files

The workflow metadata records head
`c558e7e3466716343b345cf7cbf71b4d0a1caba1`. Both artifacts record checkout
`c2386bb14d5bbf6a9ce93eb945b1029dc9816994` in `revisions.txt`. These two
commits resolve to the same exact source tree,
`b49789547636823cf7de60c6f8b0a5be33cfa2a4`. All 159 unique compiler and harness
inputs recorded across the reports match that tree byte for byte. The native
reports each identify 159 inputs; the portable reports each identify 156.

| Original artifact | Retained ZIP | Bytes | Contents |
|---|---|---:|---|
| `forward-ntt-native-avx512-1` | [16634586820.zip](16634586820.zip) | 34,409 | Native admission, CPU/compiler details, revisions, complete-KEM and permutation timings, UBSan results |
| `forward-ntt-linux-x86-64` | [16634073536.zip](16634073536.zip) | 31,361 | Portable/control revisions, complete-KEM and kernel timings, UBSan results |

The archive SHA256 values agree with the retained GitHub artifact metadata,
and every ZIP member passes its CRC check. [SOURCE.json](SOURCE.json) records
the archive and member hashes, artifact identities, source identities, and
metadata-file roles. [SHA256SUMS](SHA256SUMS) covers all files in this directory
except itself.

[forward-ntt-artifacts.json](forward-ntt-artifacts.json) retains the workflow and
artifact metadata readback. [native-avx512-summary.json](native-avx512-summary.json)
is a derived audit summary of the native reports. Its paired medians and win
counts agree with the raw batches in the native ZIP; it is not an additional
measurement.

## Intel native observation

The native report identifies an Intel Xeon Platinum 8573C and GCC 13.3.0
(`cc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0`). Its retained feature probe admits
AVX2, BMI2, POPCNT, SSSE3, SSE4.1, AVX-512F, AVX-512VL, and AVX-512DQ. The
scheduled profile is `research-transpose-inplace`, with the same upstream AVX2
arithmetic and unchanged single-state permutation as the research x4 control.

Each complete-KEM comparison contains 31 paired batches of 512 calls per
profile. The ratios below are medians of the reference time divided by the
scheduled profile's time within each paired batch. A value above one favors
the scheduled profile; a value below one favors the reference.

| Reference / scheduled profile | ML-KEM-768 key generation | ML-KEM-768 encapsulation | ML-KEM-768 decapsulation |
|---|---:|---:|---:|
| Existing AVX2 | 1.201786 | 1.146601 | 1.141809 |
| Original research x4 | 1.083737 | 1.068683 | 1.054371 |
| Upstream AVX-512 x4 | 0.990686 | 0.971745 | 1.024897 |
| Upstream AVX-512 x1+x4 | 0.883495 | 0.848738 | 0.869784 |
| Transpose only | 1.013988 | 1.013990 | 1.009470 |
| In-place rounds only | 1.096143 | 1.067944 | 1.064208 |

The scheduled profile has lower measured times than the existing AVX2 and
original research x4 profiles in all three ML-KEM-768 operations in this
Intel observation. Against the upstream x4 control, its encapsulation ratio
is **0.971745**: the scheduled profile is slower in that comparison, with
0 wins in 31 paired batches. Key generation also favors upstream x4, while
decapsulation favors the scheduled profile. The upstream x1+x4 profile has
lower measured times in all three operations.

The native UBSan reports retain 180 ACVP cases and 154 SHAKE boundary cases
for each of the seven profiles. The original research x4, the three schedule
profiles, and both upstream x4 profiles each record 1,634 independent
four-state checks. The portable artifact preserves its separate seven-profile
correctness and timing reports, including the 324 polynomial cases and
8,323,072 exhaustive twiddle products. The complete reports remain inside
the original ZIPs.

## Relationship to the earlier AMD cohort

This is one hosted Intel observation. The [earlier schedule cohort](../20261212-schedule/README.md)
contains two repetitions on an AMD EPYC 9V74 with GCC 14.2.0. They remain a
separate dataset. The 31 paired batches within this Intel observation are not
31 independent host repetitions, and no confidence intervals are assigned to
this retained summary.

The earlier AMD encapsulation ratios against upstream x4 were 1.0282 and
1.0430; this Intel ratio is 0.971745. The measured advantage over upstream x4
on the AMD cohort therefore does not carry over to this Intel observation.
The improvement over the existing AVX2 profile is present in all three
ML-KEM-768 operations here. CPU and compiler differ between the cohorts, so
these records do not isolate which difference explains the changed x4
ordering. The datasets are neither pooled nor substituted for one another.

This archive adds source-bound CI evidence. It changes no implementation,
backend selection, earlier measurements, or manuscript claims, and introduces
no additional benchmark run.
