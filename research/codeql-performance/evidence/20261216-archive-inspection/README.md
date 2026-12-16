# Cost of the archive reader on the 0.3.0 branch

The [candidate](https://github.com/billlza/q-periapt/pull/258) retains the serial verifier as the default. The Rust quality check requests three ZIP reader threads. No file or digest is skipped.

## Size-matched rehearsal

On Apple arm64 with CPython 3.14.10 the serial median was 3271.91 ms and the three-reader median was 1226.25 ms. Across eight alternating pairs the median reduction was 62.44%. Serial-first and parallel-first medians were both above 62%. All eight pairs favored parallelism.

This warm-cache rehearsal hashes 561 sparse zero-filled files in the same lexicographic size order as the tracked ZIPs at 75d56aff. It models the checksum cost of 4,792,761,331 bytes. Disk reads of the real files, other worktree checks, extraction, analysis and runner queueing are outside this timer.

From the repository root, set `d=research/codeql-performance/evidence/20261216-archive-inspection` and run `python3 -ISB "$d/profile.py" artifact --replay | diff -u "$d/summary.txt" -`. Omitting --replay runs a fresh trial. Each raw line after the counts contains the pair ID, parallel-first flag, serial nanoseconds and parallel nanoseconds.

## Hosted comparison

The workflow runs hosted.py on the complete Linux checkout. It times the real archives and the full clean worktree separately, including metadata and all non-ZIP files in the latter. All trials require identical successful verification. RESULT columns are phase, serial and parallel median milliseconds, median paired reduction in percent, serial-first and parallel-first reductions in percent, and win count. The GitHub artifact contains the CPU, Python version, revisions, unfiltered timing rows and checksums.
