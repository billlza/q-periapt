"""Regression cases for both supported libtest output styles and setup variants."""
import contextlib
import io
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest import mock

model = runpy.run_path(str(Path(__file__).resolve().with_name("replay.py")))
parse = model["parse"]
X86 = model["BACKENDS"]["ubuntu-24.04"]
ARM = model["BACKENDS"]["ubuntu-24.04-arm"]


def journal(seed=203040, table="Compact", backend=X86, single=False):
    prefix = model["PREFIX"]
    lines = ["running 1 test", (prefix if single else "") + f"QP_TABLE,{table}",
             f"QP_SIZES,6184,{model['TABLE_BYTES'][table]}", f"QP_BACKEND,{backend}"]
    for case, n, block, first in model["schedule"](seed):
        lines.append(f"QP_ROW,{seed},{case},{n},{block},{first},2000,1000")
    lines += ["ok" if single else prefix+"ok", "",
              "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 33 filtered out; finished in 3.77s"]
    return "\n".join(lines)+"\n"


class ReplayTests(unittest.TestCase):
    def test_two_seeds_tables_profiles_and_thread_modes(self):
        for seed in (203040,203041):
            for table in ("Compact","Full"):
                for provider in model["BACKENDS"].values():
                    for single in (False,True):
                        actual, backend, data = parse(journal(seed, table, provider, single),
                                                      seed, table, provider)
                        self.assertEqual((actual, backend), (table, provider))
                        self.assertEqual(sum(len(rows) for rows in data.values()),288)
                        for rows in data.values():
                            self.assertEqual(sum(first=="true" for _,_,first in rows),16)

    def test_balanced_but_wrong_order(self):
        lines = journal().splitlines()
        for index in [next(i for i,x in enumerate(lines) if x.startswith("QP_ROW,203040,pq,")
                           and f",{flag}," in x) for flag in ("true","false")]:
            row = lines[index].split(",")
            row[5] = "false" if row[5]=="true" else "true"
            lines[index] = ",".join(row)
        with self.assertRaisesRegex(ValueError, "order"):
            parse("\n".join(lines), 203040)

    def test_false_receipts(self):
        source = journal()
        for original, changed in (
            ("QP_TABLE,Compact","QP_TABLE,Full"), ("6184","6176"),
            ("15360","20480"), ("15360","30720"),
            (X86,ARM), ("QP_BACKEND,",""), ("QP_TABLE,",""), ("QP_ROW,",""),
            ("203040,pq","203041,pq"), (",pq,64,0,",",pq,64,1,"),
            (",pq,64,0,",",pq,32,0,"), (",2000,1000",",0,1000"),
            (" ... ok"," ... FAILED"), ("1 passed","0 passed"), ("0 failed","1 failed"),
            ("prepared_peer_measurements","another_test")):
            with self.subTest(original=original, changed=changed):
                edited = source.replace(original,changed,1)
                self.assertNotEqual(edited,source)
                with self.assertRaises(ValueError):
                    parse(edited,203040,"Compact",X86)

    def test_swapped_rows(self):
        lines = journal().splitlines()
        lines[4],lines[5] = lines[5],lines[4]
        with self.assertRaises(ValueError):
            parse("\n".join(lines),203040)

    def test_result_prefix_is_selected_from_the_job_catalog(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with mock.patch.dict(os.environ, RUNNER_TEMP=str(root)):
                for name in ("compact", "full"):
                    self.assertEqual(model["input_prefix"](Path(name)), Path(name))
                    prefix = root / "results" / name
                    self.assertEqual(model["input_prefix"](prefix), prefix)
                for other in (root / "compact", root / "results" / "unknown"):
                    with self.assertRaises(ValueError):
                        model["input_prefix"](other)

    def test_seed_log_must_be_a_regular_input(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for seed in (203040, 203041):
                (root / f"compact-{seed}.log").write_text(journal(seed))
            original = root / "compact-203041.log"
            saved = original.rename(root / "saved.log")
            original.symlink_to(saved)
            output = io.StringIO()
            with self.assertRaises(ValueError), contextlib.redirect_stdout(output):
                model["replay"](root / "compact")
            self.assertEqual(output.getvalue(), "")

    def test_seed_and_filename_binding(self):
        with tempfile.TemporaryDirectory() as root:
            prefix = Path(root)/"compact"
            Path(f"{prefix}-203040.log").write_text(journal())
            for mismatch in (journal(203041,backend=ARM),journal(203041,table="Full")):
                Path(f"{prefix}-203041.log").write_text(mismatch)
                output = io.StringIO()
                with self.assertRaises(ValueError), contextlib.redirect_stdout(output):
                    model["replay"](prefix)
                self.assertEqual(output.getvalue(),"")
            for seed in (203040,203041):
                Path(f"{prefix}-{seed}.log").write_text(journal(seed,table="Full"))
            with self.assertRaises(ValueError):
                model["replay"](prefix)


if __name__ == "__main__":
    unittest.main()
