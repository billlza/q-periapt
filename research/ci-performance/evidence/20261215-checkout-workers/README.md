# Parallel worktree checkout for Rust CodeQL jobs

The existing Rust profiles check out a full tree for extraction, macOS transfer, analysis and publication. Limit Git to four checkout workers in those actions only. The action revision, fetched commit, complete worktree, index, source inventory, query configuration, verification and publication gates are unchanged. This affects checkout after the network fetch.

## Local comparison

On Linux x86-64 with Git 2.56.1, a deterministic packed repository held 9,184 tracked files (134,951,178 bytes), including 1,266 Rust files and 24 uncompressed ZIP fixtures. Both modes used local clones with no initial checkout. The timer brackets only the Git checkout in a fresh directory. One warm-up pair checked Git's worker trace. Twelve further pairs alternated which configuration ran first. File digests, lengths, executable bits and worktree cleanliness were verified after every observation.

| Measure | 1 worker | 4 workers |
| --- | ---: | ---: |
| Median checkout time | 390.53 ms | 314.67 ms |
| Paired wins | 0/12 | 12/12 |

The median of the twelve paired latency reductions was 22.59%. This synthetic comparison excludes network fetches, database extraction, queries, artifact transfer and queueing. Hosted job and workflow effects are unmeasured. Compare checkout log timestamps on the same runner family separately from time waiting for runners.

## Replay

Copy checkout_workers.py.txt to an empty writable directory as checkout_workers.py, then run the following on Linux with Python 3.11+ and Git. The machine used CPUs 0 through 3. Adjust the selected CPUs to the allowed affinity if needed.

```sh
taskset -c 0-3 python3 checkout_workers.py
```

The raw CSV includes pair zero for warm-up. summary.json contains the sample digest, tree identity and file manifest digest. The fixture has no production inputs.
