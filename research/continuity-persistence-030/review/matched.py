"""Compare predictor outcomes on the same actually admitted request IDs within each historical schedule."""

import argparse
import gzip
import hashlib
import itertools
import json
from pathlib import Path
import subprocess

PAPER = "2d360085c7265ef549992c9b856c53bdfc37ea23"
SOURCES = "paper/continuity/artifacts/matched-comparison"
ROOT = Path(__file__).resolve().parents[3]
REPORT = "66d854b5c720a614008bef27593834a395ac41e1766510b28901507f3ba60f6b"


def compare(raw):
    if hashlib.sha256(raw).hexdigest() != REPORT:
        raise ValueError("matched input differs")
    data = json.loads(raw)
    outputs = []
    for schedule, records in itertools.groupby(
        sorted(data["rows"], key=lambda r: r["scenario"]), key=lambda r: r["scenario"]
    ):
        rows = list(records)
        if len({r["profile"] for r in rows}) != 7:
            raise ValueError("incomplete protocol profiles")
        cohort = None
        for record in rows:
            reference = None
            for owner, capture in enumerate(record["exposure"]):
                known, unknown = set(capture["derived_requests"]), set(capture["not_derived_requests"])
                admitted = known | unknown
                if (
                    capture["owner"] != owner
                    or known & unknown
                    or len(admitted) != capture["admitted_after_capture"]
                    or 0 in admitted
                    or (reference is not None and reference != admitted)
                ):
                    raise ValueError("ambiguous admitted request set")
                reference = admitted
            cohort = reference if cohort is None else cohort & reference
        if not cohort:
            raise ValueError("no common post-capture requests")
        encoded = json.dumps(sorted(cohort), separators=(",", ":")).encode()
        for record in rows:
            captures = record["exposure"]
            outputs.append(
                {
                    "schedule": schedule,
                    "profile": record["profile"],
                    "common_admitted": len(cohort),
                    "common_request_set_sha256": hashlib.sha256(encoded).hexdigest(),
                    "reconstructed_on_common_ids": [
                        len(set(c["derived_requests"]) & cohort) for c in captures
                    ],
                    "admitted_after_capture": captures[0]["admitted_after_capture"],
                    "observed_reconstructed": [len(c["derived_requests"]) for c in captures],
                    "offered": sum(record["application"]["offered"]),
                    "delivered": sum(record["application"]["delivered_by_sender"]),
                    "emitted_bytes": record["transport"]["emitted_bytes"],
                    "admission_boundary": record["admission_boundary"],
                    "authentication_authority": record["authentication_authority"],
                    "physical_sync_data": record["persistence"]["physical_sync_data"],
                }
            )
    if len(outputs) != 49:
        raise ValueError("expected 49 configuration/schedule pairs")
    return {
        "manuscript": PAPER,
        "input_sha256": REPORT,
        "unit": "Original request IDs admitted after the capture by all seven configurations within each schedule",
        "scope": "Configuration-specific capture interfaces and journal costs; selection can favor early FIFO admissions.",
        "rows": outputs,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--sources", type=Path)
    a = p.parse_args()
    if a.sources:
        raw = gzip.decompress((a.sources / "matched-report.json.gz").read_bytes())
    else:
        raw = gzip.decompress(
            subprocess.check_output(
                ["git", "show", f"{PAPER}:{SOURCES}/sources/matched-report.json.gz"], cwd=ROOT
            )
        )
    print(json.dumps(compare(raw), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
