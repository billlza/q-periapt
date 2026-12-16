# Hosted Linux results

[Job 153768398570](https://github.com/billlza/q-periapt/actions/runs/49895741305/job/153768398570) verified all 561 ZIPs (4,792,761,331 bytes) and the complete 8,620-file checkout with each reader. Every verification passed on the same worker.

| Scope | Serial median | Parallel median | Median paired reduction | Wins |
| --- | ---: | ---: | ---: | ---: |
| ZIP checks | 5450.25 ms | 2405.95 ms | 55.86% | 8/8 |
| Complete worktree | 6203.57 ms | 2538.23 ms | 59.13% | 8/8 |

These timers cover one verification after warm-up. The result does not estimate end-to-end analysis or queue time. linux.txt contains all timing rows and summaries with job timestamps removed. Recompute from the repository root with `python3 -ISB research/codeql-performance/evidence/20261216-archive-inspection/hosted.py research/codeql-performance/evidence/20261216-archive-inspection/linux.txt`.

[Uploaded archive 17046836686](https://github.com/billlza/q-periapt/actions/runs/49895741305/artifacts/17046836686) has digest `sha256:d97265ef9019d5bb0acfe4686373c0cc5f09e5d8f6fc3151f86d21cf71db1bb4` in both the upload log and GitHub metadata.
