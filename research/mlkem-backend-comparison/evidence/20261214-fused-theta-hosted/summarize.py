"""Check both GitHub archives, then recompute paired statistics from raw rows."""
import hashlib
import json
import math
from pathlib import Path
from statistics import median
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
meta = json.loads((HERE / "github-provenance.json").read_bytes())
assert all(meta["head_blob_checks"]) and len(meta["head_blob_checks"]) == 17
assert len(meta["jobs"]) == 2 and all(j["conclusion"] == "success" for j in meta["jobs"])
reports = {}
for artifact in meta["artifacts"]:
    path = HERE / (artifact["name"] + ".zip")
    assert artifact["workflow_run"]["head_sha"] == meta["head"]
    assert artifact["workflow_run"]["id"] == meta["run"]
    assert path.stat().st_size == artifact["size_in_bytes"]
    assert artifact["digest"] == "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
    with ZipFile(path) as z:
        assert z.testzip() is None
        assert z.read("revisions.txt").decode().splitlines() == [meta["merge"], meta["published"]["tree"]]
        role = "native" if "native" in artifact["name"] else "portable"
        if role == "native":
            assert all(x == 1 for x in json.loads(z.read("native-features.json")).values())
        for mode in ("timings", "ubsan"):
            d = json.loads(z.read(mode + ".json"))
            identity = d.get("source_identity", d)
            assert identity["base_commit"] == meta["merge"]
            entries = sorted(identity["input_sha256"].items())
            serialized = "".join(f"{k}\0{v}\n" for k, v in entries).encode()
            assert hashlib.sha256(serialized).hexdigest() == identity["input_manifest_sha256"]
            assert d["acvp_cases_per_backend"] == 180
            reports[role, mode] = d

u, t = reports["native", "ubsan"], reports["native", "timings"]
for d in reports.values():
    assert d.get("source_identity", d)["input_sha256"] == u["source_identity"]["input_sha256"]
    assert d["vector_sha256"] == u["vector_sha256"]
for k in ("comparison_input_sha256", "generated_fixture_sha256", "reported_cpu", "compiler",
          "backend_order", "cpu_affinity", "research_keccak_four_state_cases",
          "shake_boundary_cases_per_backend", "fused_build_defines", "mixed_build_defines"):
    assert u[k] == t[k]

names = t["backend_order"]
assert len(set(names)) == len(names) == 9
fused = "research-fused-theta-upstream-x1"
mixed = "research-scheduled-upstream-x1"
for name in (mixed, fused):
    assert u["research_keccak_four_state_cases"][name] == 1634
    assert u["shake_boundary_cases_per_backend"][name] == 154
for kind, a, b in (("x1", "mixed-upstream-avx512-x1", "fused-upstream-avx512-x1"),
                   ("x4", mixed, fused)):
    counts = u["integrated_keccak_" + kind + "_calls"]
    assert counts[a] == counts[b] and len(counts[a]) == 9 and min(counts[a].values()) > 0

summary = {k: u[k] for k in ("reported_cpu", "compiler", "cpu_affinity", "acvp_cases_per_backend")}
summary["coverage"] = 1 - 2 * sum(math.comb(31, i) for i in range(10)) / 2**31
summary["operations"] = {}
assert t["permutation_benchmark"]["backend_order"] == names
assert t["permutation_benchmark"]["calls_per_batch"] == 4096
assert t["benchmark"]["calls_per_batch"] == 512 and len(t["benchmark"]["operations"]) == 9
for op, data in dict(x4=t["permutation_benchmark"], **t["benchmark"]["operations"]).items():
    rows = data["batches_in_backend_order"]
    assert len(rows) == 31 and all(len(r) == len(names) and min(r) > 0 for r in rows)
    stats = {}
    for baseline in names:
        if baseline == fused:
            continue
        diffs = sorted(100 * (1 - row[names.index(fused)] / row[names.index(baseline)]) for row in rows)
        stats[baseline] = dict(reduction_pct=diffs[15], lower=diffs[9], upper=diffs[21],
                               wins=sum(x > 0 for x in diffs))
    summary["operations"][op] = dict(
        median_ns={name: median(row[i] for row in rows) for i, name in enumerate(names)},
        versus=stats)
print(json.dumps(summary, indent=2))
