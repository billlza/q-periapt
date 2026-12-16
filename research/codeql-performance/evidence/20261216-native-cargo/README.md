# Cold Cargo checks for the native CodeQL preparation step

[Candidate b62dd775](https://github.com/billlza/q-periapt/commit/b62dd7756b18d495b09637723e0694629b604ed8) · [hosted CodeQL](https://github.com/billlza/q-periapt/actions/runs/49722772782) · [CI](https://github.com/billlza/q-periapt/actions/runs/49722772705)

The local control is the locked workspace at f338b5e3 on Apple Silicon, using Cargo and rustc 1.99.1 from the offline cache. The hosted workflow uses 1.99.0 and the current integration tree. Only the workspace check was timed here. [Hosted job timings](hosted/README.md) separately cover the compiler census, extraction, quality checks and security queries. The 99 contract tests cover the profile, temporary consumers, transfer and workflow in a local test fixture.

Each invocation gets a fresh target directory. Arm A uses Cargo defaults. Arm B disables incremental state and dev debug symbols. The shared dependency registry and OS caches remain warm across invocations. The order is AB BA AB BA. All eight builds emitted identical normalized inventories of 311 compiler artifacts, including target, features, debug assertions and overflow checks. One copy of this inventory is retained by digest. File paths in logs use $ROOT. Tests and logs are retained independently of the source revision.

| Pair | A seconds | B seconds | Time saved |
|---|---:|---:|---:|
| 1 | 30.276 | 15.620 | 48.41% |
| 2 | 15.607 | 15.716 | −0.70% |
| 3 | 15.366 | 13.449 | 12.47% |
| 4 | 15.464 | 12.563 | 18.76% |

Median output size fell from 657,946,166 to 307,161,924 logical bytes (53.32%). The time medians were 15.536 and 14.535 seconds. The median paired reduction was 15.62% with three wins. The first control is unusually slow. The last three paired reductions have a median of 12.47%. The sample is small and does not measure workflow latency.

To reproduce, export the source revision in source.txt into a fresh sibling directory named snapshot, excluding research/sdk-alpha1/evidence. Copy measure.py.txt as measure.py to an empty directory beside snapshot and execute it with Python 3.14, Rust 1.99.1 and the locked registry sources cached. For offline replay, run the following from this directory.

```sh
python3 -I -S - <<'PY'
import hashlib, json, pathlib, statistics
rows = list(map(json.loads, open("measurements.jsonl")))
assert "".join(r["arm"] for r in rows) == "ABBAABBA"
assert {r["digest"] for r in rows} == {hashlib.sha256(pathlib.Path("0A.units.json").read_bytes()).hexdigest()}
assert all(r["units"] == 311 for r in rows)
for k in ("seconds", "bytes"):
    a, b = ([r[k] for r in rows if r["arm"] == arm] for arm in "AB")
    print(k, statistics.median(a), statistics.median(b), statistics.median(100*(1-y/x) for x,y in zip(a,b)))
PY
```
