#!/usr/bin/env python3
"""Compare the continued revision with its frozen 47d74f7 reading source.

This checks exact source preservation modulo whitespace. It is not a proof
checker. The original 133-page-to-156-page comparison remains a separate
historical record in audit-structure-20261202/source-preservation.json.
"""
from collections import Counter
from pathlib import Path
import hashlib
import json
import re


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASELINE_SHA256 = "1b749e2c0dc7b267ff5921ba0f37735ac5264572f6328ab250dc778b99540ea4"
FORMAL = re.compile(
    r"\\begin\{(theorem|lemma|proposition|corollary|definition|remark|observation)\}"
    r".*?\\end\{\1\}", re.S
)
PROOFS = re.compile(r"\\begin\{proof\}.*?\\end\{proof\}", re.S)
LABEL = re.compile(r"\\label\{([^{}]+)\}")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize(text: str) -> str:
    return re.sub(r"\s+", "", text)


def statements(text: str) -> dict[str, str]:
    result = {}
    for match in FORMAL.finditer(text):
        block = match.group()
        labels = LABEL.findall(block)
        if not labels:
            raise ValueError("Unlabelled formal statement: " + block[:100])
        label = labels[0]
        if label in result:
            raise ValueError("Duplicate statement label: " + label)
        result[label] = sha(normalize(block).encode())
    return result


def main() -> None:
    frozen = (HERE / "baseline-generated.tex").read_bytes()
    if sha(frozen) != BASELINE_SHA256:
        raise ValueError("Frozen baseline hash mismatch")
    current = (ROOT / "joc-submission.tex").read_bytes()
    before, after = frozen.decode(), current.decode()
    old_statements, new_statements = statements(before), statements(after)
    if len(old_statements) != 60:
        raise ValueError("Unexpected baseline statement count")
    missing = sorted(set(old_statements) - set(new_statements))
    changed = sorted(label for label in old_statements
                     if label in new_statements and old_statements[label] != new_statements[label])
    old_proofs = Counter(sha(normalize(p).encode()) for p in PROOFS.findall(before))
    new_proofs = Counter(sha(normalize(p).encode()) for p in PROOFS.findall(after))
    if sum(old_proofs.values()) != 54:
        raise ValueError("Unexpected baseline proof count")
    absent_proofs = old_proofs - new_proofs
    result = {
        "schema": "qperiapt-completion-source-preservation/1",
        "baseline_commit": "47d74f7f557d3302bc24eea75d3cd50d1624dc9a",
        "baseline_flat_source_sha256": sha(frozen),
        "current_flat_source_sha256": sha(current),
        "preexisting_statements": len(old_statements),
        "unchanged_preexisting_statements": len(old_statements) - len(missing) - len(changed),
        "missing_statement_labels": missing,
        "changed_statement_labels": changed,
        "added_statement_labels": sorted(set(new_statements) - set(old_statements)),
        "preexisting_proofs": sum(old_proofs.values()),
        "unchanged_preexisting_proofs": sum(old_proofs.values()) - sum(absent_proofs.values()),
        "additional_proof_bodies": sum((new_proofs - old_proofs).values()),
        "missing_proof_hashes": dict(absent_proofs),
        "status": "passed" if not (missing or changed or absent_proofs) else "failed",
        "scope": "Exact labelled formal statements and proof bodies modulo whitespace, not mathematical validity.",
    }
    (HERE / "source-preservation.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))
    if result["status"] != "passed":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
