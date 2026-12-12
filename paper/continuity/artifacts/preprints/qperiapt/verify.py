#!/usr/bin/env python3
"""Verify the frozen source identity and this preprint's preservation contract."""
from pathlib import Path
import hashlib
import json
import re

ROOT = Path(__file__).resolve().parent


def require(condition, message):
    if not condition:
        raise ValueError(message)


def environments(text, name):
    return re.findall(
        r"\\begin\{" + re.escape(name) + r"\}.*?\\end\{" + re.escape(name) + r"\}",
        text,
        re.S,
    )


def main():
    manifest = json.loads((ROOT / "identity-manifest.json").read_text())
    original_files = manifest["original_files"]
    for row in original_files:
        data = (ROOT / row["original_path"]).read_bytes()
        require(hashlib.sha256(data).hexdigest() == row["sha256"], "Frozen SHA-256 mismatch: " + row["original_path"])
        git_blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        require(git_blob == row["git_blob"], "Frozen Git blob mismatch: " + row["original_path"])
        require(len(data) == row["bytes"], "Frozen size mismatch: " + row["original_path"])
        require(row["same_at_current_head"] and row["git_blob"] == row["current_head_git_blob"], "Historical/head identity differs")

    prepared_sources = manifest["prepared_sources"]
    require(len(prepared_sources) == 10, "Unexpected prepared source inventory")
    for row in prepared_sources:
        data = (ROOT / row["path"]).read_bytes()
        require(hashlib.sha256(data).hexdigest() == row["sha256"] and len(data) == row["bytes"],
                "Prepared source identity mismatch: " + row["path"])

    original = (ROOT / "original/paper/q-periapt.tex").read_text()
    prepared = (ROOT / "prepared/q-periapt.tex").read_text()
    formal = {}
    for environment in ("theorem", "algorithm", "multline*"):
        before, after = environments(original, environment), environments(prepared, environment)
        require(before and before == after, "Changed formal environment: " + environment)
        formal[environment] = len(before)

    old_tables, new_tables = environments(original, "tabular"), environments(prepared, "tabular")
    require(len(old_tables) == len(new_tables) == 9, "Unexpected table inventory")
    # The first table only replaces the misleading literature header with authors.
    expected_header = old_tables[0].replace(
        r"\rotatebox{90}{Chempat}", r"\rotatebox{90}{KSW~\cite{chempat}}"
    )
    require(new_tables[0] == expected_header, "Unexpected comparison-table edit")
    require(old_tables[1:] == new_tables[1:], "Changed measurement or formal-inventory table")

    figures = sorted((ROOT / "original/paper/figures").glob("*.pdf"))
    require(len(figures) == 9, "Unexpected figure inventory")
    for original_figure in figures:
        require(original_figure.read_bytes() == (ROOT / "prepared/figures" / original_figure.name).read_bytes(),
                "Changed historical figure: " + original_figure.name)

    abstract = re.search(r"\\begin\{abstract\}(.*?)\\end\{abstract\}", prepared, re.S).group(1)
    word_count = len(abstract.split())
    require(200 <= word_count <= 250, "Abstract outside requested word range")
    require(r"\author{Ziang~Li%" in prepared and "Department of Engineering, Durham University" in prepared,
            "Author/affiliation missing")
    require("Unpublished preprint draft" in prepared and "2 December 2026" in prepared, "Draft identity missing")
    require(not any(marker in prepared for marker in ("Anonymous Author", "Submitted to TDSC", "link withheld", "anonymized artifact")),
            "Obsolete anonymous-submission marker")
    require("228c944fc476e3e57d6c08063cacb19bca5b360e" in prepared, "Historical source link missing")
    require("33rd USENIX Security Symposium" in prepared and "pp.~469--486, 2024" in prepared, "PQXDH venue correction missing")
    thresholds = {}
    for name in ("hfuzz", "hbadness", "vbadness"):
        pattern = r"\\" + name + r"=([^\s]+)"
        before = re.search(pattern, original).group(1)
        after = re.search(pattern, prepared).group(1)
        require(before == after, "Changed inherited TeX diagnostic threshold: " + name)
        thresholds[name] = after
    print(json.dumps({
        "status": "passed",
        "frozen_original_files": len(original_files),
        "prepared_sources_match_manifest": len(prepared_sources),
        "formal_environments_byte_identical": formal,
        "tabular_environments": 9,
        "tables_byte_identical": 8,
        "comparison_table_change": "literature header only; all entries unchanged",
        "figure_assets_byte_identical": len(figures),
        "abstract_word_count_whitespace": word_count,
        "inherited_tex_thresholds": thresholds,
        "scope": "Source preservation and identity; does not rerun historical cryptographic experiments."
    }, indent=2))


if __name__ == "__main__":
    main()
