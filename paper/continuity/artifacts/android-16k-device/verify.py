"""Verify the exported Samsung log pairs and their binding to the release artifacts."""
import hashlib
import json
import re
from pathlib import Path

root = Path(__file__).resolve().parent
sha = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
provenance = json.loads((root / "artifact-provenance.json").read_bytes())
receipt = json.loads((root / "receipt.json").read_bytes())
assert sha(root / "artifact-provenance.json") == receipt["provenance_sha256"]
profiles = receipt["profiles"]
assert sorted(r["profile"] for r in profiles) == ["full", "minimal"]
assert len({r["run_id"] for r in profiles}) == 2
for record in profiles:
    profile = record["profile"]
    apk = provenance["profiles"][profile]
    assert record["signed_release_apk_sha256"] == apk["apk_sha256"]
    path = root / record["samsung_tsv"]
    assert sha(path) == record["samsung_export_sha256"]
    rows = [re.split(r"\t+", line) for line in path.read_text().splitlines()[1:]]
    run_id = record["run_id"]
    expected = apk["archived_result"]["passed_tests"]
    device = record["device"]
    preparation = (f"QPERIAPT_RTL_PREP run-id={run_id} sha256={apk['apk_sha256']} "
                   f"model={device['model']} api={device['api']} abi={device['abi']} "
                   f"page_size={device['page_size']}")
    completion = f"QPERIAPT_ANDROID_DEVICE_PASS run-id={run_id} tests={len(expected)}"
    before = [r for r in rows if len(r) == 7 and r[-2:] == ["QPeriaptRTL", preparation]]
    after = [r for r in rows if len(r) == 7 and r[-2:] == ["QPeriaptSmoke", completion]]
    assert len(before) == len(after) == 1
    assert before[0][:2] <= after[0][:2] and before[0][2] != after[0][2]
    assert (device["model"], device["api"], device["abi"], device["page_size"]) == (
        "SM-A566B", 36, "arm64-v8a", 16384
    )
    assert record["observed_pass_count"] == len(expected)
    assert record["expected_test_names_from_release"] == expected
    print(f"{profile}: {len(expected)} / {len(expected)}, {device['model']}, "
          f"API {device['api']}, {device['abi']}, {device['page_size']} bytes")
