#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Protect paired compiler comparisons from duplicate binaries or reordered records."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import footprint as fp


class FootprintTest(unittest.TestCase):
    def test_mirrored_and_balanced(self):
        for x, y in fp.PAIRS:
            before = 0
            for b in range(8):
                row = fp.order(b)
                self.assertEqual(row, row[::-1])
                self.assertCountEqual(row, fp.MODES * 2)
                before += row.index(fp.MODES[x]) < row.index(fp.MODES[y])
            self.assertEqual(before, 4)

    def test_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            data = out / "raw.jsonl"
            metadata = out / "metadata.json"
            builds = {}
            for i, name in enumerate(fp.MODES):
                builds[name] = dict(cc=name.split("-")[0], small=i % 2, bytes=100-i, sha256=str(i)*64)
            meta = dict(builds=builds, sources=fp.sources(), blocks=8, affinity=[1])
            metadata.write_text(json.dumps(meta))
            lines = ["provider,mlkem-native-2.1.0/x86_64-avx2+qp-768-one-shot", "route,both"]
            lines.extend(f"{k},{n},1,{n}" for k, n in fp.fresh.CASES.items())
            rows = [json.dumps(dict(block=b, position=i, mode=m, stdout="\n".join(lines))) + "\n"
                    for b in range(8) for i, m in enumerate(fp.order(b))]
            data.write_text("".join(rows))
            self.assertEqual(len(fp.summarize(out).splitlines()), 33)
            for bad in (rows[:-1], rows + rows[:1], [rows[1], rows[0], *rows[2:]]):
                data.write_text("".join(bad))
                with self.assertRaises(ValueError):
                    fp.summarize(out)
            data.write_text("".join(rows))
            builds["gcc-small"]["sha256"] = builds["gcc-full"]["sha256"]
            metadata.write_text(json.dumps(meta))
            with self.assertRaises(ValueError):
                fp.summarize(out)


if __name__ == "__main__":
    unittest.main()
