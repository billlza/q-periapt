# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Synthetic accounting tests. No timing sample from this test is a benchmark result."""
from contextlib import redirect_stdout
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
        meta = {"baseline": {"commit": MOD["RELEASE"]}, "blocks": 20,
                "profiles": {}, "host": HOST, "affinity": [2],
                "sources": {p: MOD["digest"](MOD["HERE"] / p) for p in MOD["FILES"]}}
        self.rows = []
        times = {"v021": 100, "avx2": 72, "avx2_compact": 61, "oneshot": 70,
                 "compact": 56, "split": 66, "split_compact": 55, "split_direct": 65,
                 "split_prepared": 60, "split_batch": 54}
        for b in range(20):
            for i, name in enumerate(MOD["order"](b)):
                features, provider = MOD["profile"](HOST, name)
                meta["profiles"][name] = {"provider": provider, "features": features, "sha256": "a" * 64}
                lines = [f"provider,{provider}", f"profile,{name}"]
                for case, (count, uses) in MOD["CASES"].items():
                    lines.append(f"{case},{count},{uses},{count * uses * times[name]}")
                self.rows.append(dict(block=b, position=i, profile=name, stdout="\n".join(lines)))
        (self.out / "metadata.json").write_text(json.dumps(meta))

    def summary(self):
        (self.out / "raw.jsonl").write_text("".join(json.dumps(r) + "\n" for r in self.rows))
        return MOD["summarize"](self.out)

    def test_balanced(self):
        for name in MOD["PROFILES"]:
            self.assertEqual(sorted(MOD["order"](b).index(name) for b in range(20)),
                             sorted(list(range(10)) * 2))
        for b in range(20):
            seq = MOD["order"](b)
            self.assertEqual(seq, seq[::-1])

    def test_units_and_sign(self):
        rows = list(csv.DictReader(io.StringIO(self.summary().decode())))
        self.assertEqual(len(rows), 462)
        self.assertEqual(len({(r["reference"], r["candidate"], r["case"]) for r in rows}), 462)
        for r in rows:
            if r["reference"] == "v021" and r["candidate"] == "oneshot":
                self.assertEqual(float(r["ref_median_ns"]), 100)
                self.assertEqual(float(r["candidate_median_ns"]), 70)
                for k in ("median_saved_pct", "ref_outer_pct", "ref_inner_pct"):
                    self.assertEqual(float(r[k]), 30)
                self.assertEqual(int(r["wins"]), 20)

    def test_artifact_replay(self):
        result = self.summary()
        summary = self.out / "summary.csv"
        summary.write_bytes(result)
        sums = self.out / "SHA256SUMS"

        def update():
            sums.write_text("".join(f"{MOD['digest'](self.out / name)}  {name}\n"
                                    for name in ("metadata.json", "raw.jsonl", "summary.csv")))

        update()
        with redirect_stdout(io.StringIO()) as replayed:
            MOD["replay"](self.out)
        self.assertEqual(replayed.getvalue().encode(), result)
        summary.write_bytes(result + b"extra")
        with self.assertRaisesRegex(ValueError, "file digest mismatch"):
            MOD["replay"](self.out)
        update()
        with self.assertRaisesRegex(ValueError, "summary replay differs"):
            MOD["replay"](self.out)

    def test_provider(self):
        self.rows[2]["stdout"] = self.rows[2]["stdout"].replace("mlkem-native", "wrong")
        with self.assertRaises(ValueError):
            self.summary()

    def test_native_is_distinct(self):
        flags, active = MOD["profile"](HOST, "avx2_compact")
        self.assertEqual(flags, ["linux-x86_64-avx2", "prepared-peer"])
        self.assertEqual(active, "mlkem-native-2.1.0/x86_64-native-arith+fips202-avx2")
        self.assertEqual(MOD["profile"](HOST, "oneshot")[0], ["portable-one-shot"])
        self.assertEqual(MOD["profile"](HOST, "v021")[0], [])
        split_id = "mlkem-native-2.1.0/x86_64-avx2+qp-768-one-shot"
        self.assertEqual(MOD["profile"](HOST, "split"), (["linux-x86_64-split"], split_id))
        self.assertEqual(MOD["profile"](HOST, "split_compact"),
                         (["linux-x86_64-split", "prepared-peer"], split_id))

    def test_rotations(self):
        for a, b in MOD["COMPARISONS"]:
            orders = [MOD["order"](i) for i in range(40)]
            self.assertEqual(sum(row.index(a) < row.index(b) for row in orders), 20)
        self.assertEqual(set(MOD["CASES"]), {
            "keygen", "encap", "decap", "reuse", "fresh",
            *(f"batch_{n}" for n in [1, 2, 3, 4, 5, 6, 7, 8, 32, 128]),
            *(f"cycle_{n}" for n in [1, 2, 3, 4, 8, 32])
        })

    def test_missing_or_extra_run(self):
        self.rows.append(self.rows[-1])
        with self.assertRaises(ValueError):
            self.summary()
        self.rows = self.rows[:-2]
        with self.assertRaises(ValueError):
            self.summary()

    def test_mislabeled_provider(self):
        row = next(r for r in self.rows if r["profile"] == "split")
        row["stdout"] = row["stdout"].replace(MOD["profile"](HOST, "split")[1],
                                              MOD["profile"](HOST, "avx2")[1])
        with self.assertRaises(ValueError):
            self.summary()

    def test_wrong_route(self):
        row = next(r for r in self.rows if r["profile"] == "split_batch")
        row["stdout"] = row["stdout"].replace("profile,split_batch", "profile,split_direct")
        with self.assertRaisesRegex(ValueError, "wrong executable route"):
            self.summary()

    def test_distinct_binaries(self):
        path = self.out / "metadata.json"
        meta = json.loads(path.read_text())
        meta["profiles"]["split_direct"]["sha256"] = "b" * 64
        path.write_text(json.dumps(meta))
        with self.assertRaisesRegex(ValueError, "same executable"):
            self.summary()

    def test_metadata(self):
        path = self.out / "metadata.json"
        meta = json.loads(path.read_text())
        for field, wrong in [("blocks", 12), ("affinity", [2, 3]), ("sources", {}),
                             ("baseline", {"commit": "wrong"})]:
            path.write_text(json.dumps({**meta, field: wrong}))
            with self.assertRaises(ValueError):
                self.summary()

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
