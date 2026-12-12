#!/usr/bin/env python3
"""Build both SkyBridge preprint documents and require clean final logs.

Requires Python 3 and pdflatex with the packages listed in README.md.
This script only builds the documents; it does not run experiments or Tamarin.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
STEMS = ("skybridge-supplement", "skybridge-main")
DIAGNOSTICS = re.compile(
    r"(?m)^.*Warning[^\n]*|^(?:Overfull|Underfull) \\[hv]box[^\n]*"
    r"|^Missing character:[^\n]*|^![^\n]*|^.*LaTeX Error:[^\n]*"
)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def auxiliary_state() -> dict[str, str | None]:
    return {
        stem + suffix: sha256(ROOT / (stem + suffix))
        if (ROOT / (stem + suffix)).exists() else None
        for stem in STEMS for suffix in (".aux", ".out")
    }


def main() -> None:
    manifest = ROOT / "source-package-manifest.json"
    if not manifest.is_file():
        raise RuntimeError("Missing source-package-manifest.json")
    for item in json.loads(manifest.read_text())["files"]:
        path = ROOT / item["path"]
        if not path.is_file() or sha256(path) != item["sha256"]:
            raise RuntimeError(f"Source identity mismatch: {item['path']}")

    engine = shutil.which("pdflatex")
    if engine is None:
        raise RuntimeError("pdflatex is required; see README.md")
    env = os.environ.copy()
    env["TZ"] = "UTC"
    # Freeze document metadata to the preparation date, not a measurement date.
    env["SOURCE_DATE_EPOCH"] = "1796169600"
    env["FORCE_SOURCE_DATE"] = "1"
    output = ROOT / "build-logs"
    output.mkdir(exist_ok=True)
    previous = auxiliary_state()
    command = [engine, "-interaction=nonstopmode", "-halt-on-error", "-file-line-error"]
    converged = False
    for cycle in range(1, 7):
        for stem in STEMS:
            capture = output / f"cycle-{cycle}-{stem}.stdout"
            with capture.open("w") as stream:
                subprocess.run(command + [stem + ".tex"], cwd=ROOT, env=env,
                               stdout=stream, stderr=subprocess.STDOUT, check=True)
        current = auxiliary_state()
        if cycle >= 2 and current == previous:
            converged = True
            break
        previous = current
    if not converged:
        raise RuntimeError("Cross-document references did not converge in six cycles")

    report = {"preprint_date": "2026-12-02", "build_cycles": cycle,
              "cross_references_converged": True, "documents": []}
    for stem in STEMS:
        log = ROOT / (stem + ".log")
        text = log.read_text(errors="replace")
        failures = DIAGNOSTICS.findall(text)
        if failures:
            raise RuntimeError(f"Unclean final log for {stem}:\n" + "\n".join(failures))
        match = re.search(r"Output written on .*?\((\d+) pages?,", text, re.S)
        pdf = ROOT / (stem + ".pdf")
        if not match or not pdf.is_file():
            raise RuntimeError(f"No completed PDF for {stem}")
        shutil.copy2(log, output / (stem + ".log"))
        report["documents"].append({"path": pdf.name, "pages": int(match[1]),
                                    "sha256": sha256(pdf), "final_diagnostics": []})
    (output / "build-report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"Build failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
