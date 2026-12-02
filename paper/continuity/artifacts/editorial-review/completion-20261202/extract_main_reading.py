#!/usr/bin/env python3
"""Extract the complete main text and bibliography from this reading copy.

Requires PyMuPDF. The first technical-appendix bookmark is the boundary;
main.tex puts it on a new page. This produces a reading aid, not an
alternative source submission or a manuscript with its proofs removed.
"""
from pathlib import Path
import hashlib
import json

import fitz

ROOT = Path(__file__).resolve().parents[3]
OUT = Path(__file__).resolve().parent


def main() -> None:
    source = ROOT / "continuity.pdf"
    full = fitz.open(source)
    toc = full.get_toc()
    first_appendix = next(
        row[2] - 1 for row in toc
        if row[0] == 1 and row[1] == "Native protocol and persistence semantics"
    )
    reading = fitz.open()
    reading.insert_pdf(full, from_page=0, to_page=first_appendix - 1)
    reading.set_toc([row for row in toc if row[2] <= first_appendix])
    reading.set_metadata({
        "title": "Exposure and Recovery with Persistent Randomness Reservations — main reading copy",
        "author": "Ziang Li",
        "subject": "Main text, declarations and bibliography. Technical appendices are in continuity.pdf.",
        "creator": "PyMuPDF extraction from the complete manuscript",
    })
    target = OUT / "main-reading.pdf"
    reading.save(target, garbage=4, deflate=True)
    excerpt = fitz.open(target)
    original_text = "".join(full[i].get_text() for i in range(first_appendix))
    extracted_text = "".join(page.get_text() for page in excerpt)
    if original_text != extracted_text:
        raise ValueError("Reading-copy text differs from the complete manuscript prefix")
    report = {
        "status": "passed",
        "complete_pdf_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "reading_pdf_sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
        "complete_pages": len(full),
        "main_pages": len(excerpt),
        "text_identical_to_complete_prefix": True,
        "scope": "Reading aid; appendix references refer to the complete manuscript.",
    }
    (OUT / "reading-copy-check.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report))


if __name__ == "__main__":
    main()
