#!/usr/bin/env python3
"""Verify frozen inputs, evidence inventory, and prepared PDF/source identity.

Document validation only: this does not execute SkyBridge or Tamarin.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re

import fitz

BASE = Path(__file__).resolve().parent
PREPARED = BASE / "prepared"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def numeric_tokens(text: str) -> list[str]:
    return re.findall(r"\d+(?:\.\d+)?", text)


def tables(text: str) -> dict[str, str]:
    result = {}
    for block in re.findall(r"\\begin\{table\*?\}.*?\\end\{table\*?\}", text, re.S):
        match = re.search(r"\\label\{([^}]+)\}", block)
        if match:
            result[match[1]] = block
    return result


def main() -> None:
    upstream = json.loads((BASE / "source-manifest.json").read_text())
    for item in upstream["files"]:
        path = BASE / "original" / item["path"]
        require(path.is_file() and digest(path) == item["sha256"],
                f"Frozen original changed: {item['path']}")

    unchanged, numerical = [], []
    for item in upstream["files"]:
        relative = item["path"].removeprefix("Docs/")
        original = BASE / "original" / item["path"]
        prepared = PREPARED / relative
        if relative.startswith(("figures/", "formal/", "generated/")):
            require(digest(prepared) == item["sha256"], f"Copied asset changed: {relative}")
            unchanged.append(relative)
        elif relative.startswith(("tables/", "supp_tables/")):
            require(numeric_tokens(original.read_text()) == numeric_tokens(prepared.read_text()),
                    f"Table numerical tokens changed: {relative}")
            numerical.append(relative)

    source_pairs = {
        "skybridge-main.tex": "TDSC-2026-01-0318_IEEE_Paper_SkyBridge_Compass_patched.tex",
        "skybridge-supplement.tex": "TDSC-2026-01-0318_supplementary.tex",
    }
    scope_tables = {"tab:security-contract", "tab:supp-boundary-stress",
                    "tab:supp-formal-code-traceability"}
    inline_numeric_tables = []
    for new_name, old_name in source_pairs.items():
        old = tables((BASE / "original/Docs" / old_name).read_text())
        new = tables((PREPARED / new_name).read_text())
        for label, block in old.items():
            require(label in new, f"Original table removed: {label}")
            if label in scope_tables:
                continue
            require(numeric_tokens(block) == numeric_tokens(new[label]),
                    f"Inline table numerical tokens changed: {label}")
            inline_numeric_tables.append(label)

    model = (PREPARED / "formal/skybridge_v2.spthy").read_text()
    summary = (PREPARED / "formal/tamarin-report/skybridge_v2_summary.txt").read_text()
    declarations = re.findall(r"^lemma\s+(\w+):\s*(exists-trace|all-traces)", model, re.M)
    recorded = re.findall(r"^\s*(\w+)\s+\((exists-trace|all-traces)\):\s+verified\s+\((\d+) steps\)",
                          summary, re.M)
    require([(n, m) for n, m, _ in recorded] == declarations,
            "Model declarations differ from the historical verified inventory")
    require(len(declarations) == 13, "Expected 13 exact declarations")
    require(sum(m == "exists-trace" for _, m in declarations) == 4,
            "Expected four existence statements")
    supplement = (PREPARED / "skybridge-supplement.tex").read_text()
    for name, _, _ in recorded:
        require("\\nolinkurl{" + name + "}" in supplement,
                f"Missing exact inventory name: {name}")
    obsolete = ["TimeoutCannotTriggerClassicFallback", "FallbackRateLimitEnforced",
                "DowngradeEventRequiredWithContext", "BootstrapControlOnlyUntilPQCRekey",
                "ConcurrentOpenSingleFlight", "AuthenticatedSupersedeBinding"]
    for name in obsolete:
        require(name not in supplement, f"Obsolete fictional lemma retained: {name}")
    for path in PREPARED.rglob("*.tex"):
        require(not re.search(r"\\(?:[hv]badness|[hv]fuzz|WarningFilter|GenericWarning)\b",
                              path.read_text()), f"Diagnostic suppression: {path.name}")

    package = json.loads((PREPARED / "source-package-manifest.json").read_text())
    for item in package["files"]:
        require(digest(PREPARED / item["path"]) == item["sha256"],
                f"Source package identity mismatch: {item['path']}")
    documents = []
    for stem in ["skybridge-main", "skybridge-supplement"]:
        pdf = BASE / (stem + "-preprint-20261202.pdf")
        doc = fitz.open(pdf)
        require(doc.metadata["author"] == "Zi'ang Li, Peng Liu", "Author metadata mismatch")
        require("Unpublished preprint draft, 2 December 2026" in doc.metadata["subject"],
                "Preprint metadata missing")
        expected_title = re.search(r"\\title\{([^}]+)\}", (PREPARED / (stem + ".tex")).read_text())[1]
        require(doc.metadata["title"] == expected_title, "PDF title differs from manuscript title")
        for i, page in enumerate(doc):
            header = page.get_text(clip=fitz.Rect(0, 0, page.rect.width, 60))
            footer = page.get_text(clip=fitz.Rect(0, page.rect.height - 45,
                                               page.rect.width, page.rect.height))
            require("Unpublished preprint draft" in header, f"Missing status header: {stem} p{i+1}")
            require(str(i + 1) in footer.split(), f"Missing page number: {stem} p{i+1}")
        log = (BASE / "checks/final-build" / (stem + ".log")).read_text()
        require(not re.search(r"Warning|Overfull|Underfull|Missing character|Fatal error", log),
                f"Unclean final build log: {stem}")
        documents.append({"file": pdf.name, "pages": len(doc), "sha256": digest(pdf),
                          "author": doc.metadata["author"], "title": doc.metadata["title"],
                          "all_pages_status_header_and_page_number": True,
                          "warnings": 0, "overfull_boxes": 0, "underfull_boxes": 0})

    report = {"status": "pass", "date": "2026-12-02",
              "upstream_revision": upstream["revision"],
              "original_files_hash_verified": len(upstream["files"]),
              "byte_identical_assets": unchanged,
              "generated_tables_numeric_tokens_unchanged": numerical,
              "inline_tables_numeric_tokens_unchanged": inline_numeric_tables,
              "scope_tables_explicitly_revised": sorted(scope_tables),
              "historical_lemmas": [{"name": n, "mode": m, "recorded_steps": int(s)}
                                    for n, m, s in recorded],
              "fictional_lemma_labels_removed": obsolete,
              "source_package_files_hash_verified": len(package["files"]),
              "documents": documents,
              "new_skybridge_experiments": False,
              "new_tamarin_execution": False,
              "implementation_anchor_status": "Inherited historical manuscript anchors; not re-executed"}
    (BASE / "checks").mkdir(exist_ok=True)
    (BASE / "checks/preparation-check.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"status": "pass", "original_files": len(upstream["files"]),
                      "historical_lemmas": len(recorded), "documents": documents}, indent=2))


if __name__ == "__main__":
    main()
