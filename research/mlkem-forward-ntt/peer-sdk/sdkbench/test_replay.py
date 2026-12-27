# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Synthetic accounting tests. No timing sample from this test is a benchmark result."""
import csv
import io
import json
from pathlib import Path
import runpy
import tempfile
import unittest

MOD = runpy.run_path(str(Path(__file__).with_name("run.py")))
HOST = "x86_64-unknown-linux-gnu"


class Replay(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = Path(self.tmp.name)
        meta = {"baseline": {"commit": MOD["RELEASE"]}, "blocks": 12, "profiles": {}, "host": HOST}
        self.rows = []
        times = {"v021": 100, "default": 90, "avx2": 72, "avx2_compact": 61, "oneshot": 70, "compact": 56}
        for b in range(12):
            for i, name in enumerate(MOD["order"](b)):
                features, provider = MOD["profile"](HOST, name)
                meta["profiles"][name] = {"provider": provider, "features": features}
                lines = [f"provider,{provider}"]
                for case, (count, uses) in MOD["CASES"].items():
                    lines.append(f"{case},{count},{uses},{count * uses * times[name]}")
                self.rows.append(dict(block=b, position=i, profile=name, stdout="\n".join(lines)))
        (self.out / "metadata.json").write_text(json.dumps(meta))

    def summary(self):
        (self.out / "raw.jsonl").write_text("".join(json.dumps(r) + "\n" for r in self.rows))
        return MOD["summarize"](self.out)

    def test_balanced(self):
        for name in MOD["PROFILES"]:
            self.assertEqual(sorted(MOD["order"](b).index(name) for b in range(12)),
                             [0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5])
        for b in range(12):
            seq = MOD["order"](b)
            self.assertEqual(seq, seq[::-1])

    def test_units_and_sign(self):
        rows = list(csv.DictReader(io.StringIO(self.summary().decode())))
        self.assertEqual(len(rows), 90)
        for r in rows:
            if r["reference"] == "v021" and r["candidate"] == "oneshot":
                self.assertEqual(float(r["ref_median_ns"]), 100)
                self.assertEqual(float(r["candidate_median_ns"]), 70)
                for k in ("median_saved_pct", "ref_outer_pct", "ref_inner_pct"):
                    self.assertEqual(float(r[k]), 30)
                self.assertEqual(int(r["wins"]), 12)

    def test_provider(self):
        self.rows[2]["stdout"] = self.rows[2]["stdout"].replace("mlkem-native", "wrong")
        with self.assertRaises(ValueError):
            self.summary()

    def test_native_is_distinct(self):
        flags, active = MOD["profile"](HOST, "avx2_compact")
        self.assertEqual(flags, ["linux-x86_64-avx2", "prepared-peer"])
        self.assertEqual(active, "mlkem-native-2.1.0/x86_64-native-arith+fips202-avx2")
        self.assertEqual(MOD["profile"](HOST, "oneshot")[0], ["portable-one-shot"])
        self.assertEqual(MOD["profile"](HOST, "default")[0], [])

    def test_order(self):
        self.rows[0], self.rows[1] = self.rows[1], self.rows[0]
        with self.assertRaises(ValueError):
            self.summary()

    def test_missing_or_duplicate(self):
        row = self.rows[15]
        lines = row["stdout"].splitlines()
        for bad in (lines[:-1], lines + [lines[-1]]):
            row["stdout"] = "\n".join(bad)
            with self.assertRaises(ValueError):
                self.summary()

    def test_invalid_duration(self):
        self.rows[0]["stdout"] = self.rows[0]["stdout"].replace("keygen,64,1,6400", "keygen,64,1,0")
        with self.assertRaises(ValueError):
            self.summary()


if __name__ == "__main__":
    unittest.main()
