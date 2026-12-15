# Register-scheduled Keccak in complete ML-KEM

[Research PR #246](https://github.com/billlza/q-periapt/pull/246) compares Linux x86-64 System V assembly against ten unchanged profiles. [Source 4191c0e4](https://github.com/billlza/q-periapt/commit/4191c0e43a2386d845bb70cbaf559aba6dbe0c90) inherits #243. The common AVX2 arithmetic, parameter sets and pinned vectors are identical within each run. Neither dispatch nor any production library was modified.

## Observations on AMD EPYC 9V45

GCC 14.2.0, Python 3.12.16, CPU 8, shared Linux host. Each invocation rebuilt all eleven libraries. Every optimized library SHA-256 repeated across both timing runs. The two executions use the same per-operation randomization seeds. They are repeated measurements on one host.

| Baseline | Complete KEM latency reduction, first run | Second run |
|---|---:|---:|
| #243 XMM x1 and fused x4 | 4.18–6.78% | 3.70–5.31% |
| Vendored AVX-512 x1 and x4 assembly | 13.06–15.91% | 13.35–16.03% |

| ML-KEM-768 operation | vs #243, first | vs #243, second | vs vendored, first | vs vendored, second |
|---|---:|---:|---:|---:|
| Key generation | 4.54% | 5.31% | 15.27% | 16.03% |
| Encapsulation | 4.83% | 4.53% | 13.88% | 15.68% |
| Decapsulation | 4.99% | 4.52% | 15.74% | 15.85% |

For each operation, compute the median of 100 × (1 − candidate time / control time) over 31 randomized blocks with 512 calls per profile. This includes the Python/ctypes boundary. The two permutation tests use 4,096 calls per native batch. The 10th and 22nd order statistics give pointwise 97.055% sign intervals for the median under independent continuous sampling. All 36 operation-level lower bounds exceed zero across these two comparisons and runs. These are descriptive intervals on a shared machine with possible serial dependence, without a multiple-testing or schedule-selection adjustment. Read each CPU and compiler separately.

## Checks

Each of the three complete invocations checked 180 ACVP vectors per profile, 154 SHAKE boundary cases per profile, and the register implementations against the scalar FIPS 202 oracle in 1,634 groups each for x4 and four serial x1 calls. The instrumented C build also records the same integrated x1 and x4 counts as #243 for all nine operations. UBSan does not instrument assembly.

`bounds.py.txt` compared the candidate to #243 at eight word-aligned offsets and at the end of a page, with inaccessible pages on either side of the accessible page. Each entry point passed 864 randomized checks covering one, two and 24 permutations. The untouched bytes of the accessible page were checked as well. Both optimized library hashes in `bounds.json` match the timing reports. The two routines in `disassembly.txt` each have one fixed-count loop back edge, no stack accesses or calls, and clear registers before return. This inspection covers these routines, not their callers.

`screening.zip` keeps the two exploratory permutation searches, raw two-profile timings for the rejected grouped first schedule, the interleaved schedule and the selected pilot, and the exploratory sources. Early runs linked the separately assembled research object. The final harness builds it directly. The grouped schedule regressed despite eliminating spills. The second screen selected offset 10 with interleaved three-input parity and no loop unrolling. The selected and refactored assembly produced byte-identical objects. All headline numbers above use only the full 11-profile reports.

## Provenance and replay

The local Git worktree is the measured input subset. Its snapshot ID in `base_commit` differs from the full GitHub commit. `source.json` lists the 164 imported blob identities and four candidate replacements/additions, including the new assembly, giving 165 verified files. The input manifest, comparison hashes and vector hashes bind the actual inputs. Hosted qualification runs separately in [Actions](https://github.com/billlza/q-periapt/actions/runs/49437090206).

From this evidence directory run

```sh
sha256sum -c SHA256SUMS
python3 -I -B summarize.py.txt | cmp - summary.json
```

From the source checkout on a supported host, choose an admitted CPU and run

```sh
taskset -c 8 python3 -B -Werror research/mlkem-backend-comparison/compare.py --schedule --x1-schedule --ubsan > /tmp/register-ubsan.json
taskset -c 8 python3 -B -Werror research/mlkem-backend-comparison/compare.py --schedule --x1-schedule --benchmark > /tmp/register-timings.json
```
