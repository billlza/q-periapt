#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The same-source controls cannot silently switch providers or drop cases."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fresh


class FreshTest(unittest.TestCase):
    def test_balanced_comparisons(self):
        for a, b in fresh.PAIRS:
            outer = 0
            for i in range(fresh.ROTATION):
                row = fresh.order(i)
                self.assertEqual(row, row[::-1])
                self.assertCountEqual(row, list(fresh.PROFILES) * 2)
                outer += row.index(a) < row.index(b)
            self.assertEqual(outer, fresh.ROTATION // 2)

    def test_inputs(self):
        for name, features in fresh.PROFILES.items():
            code = fresh.harness(name)
            self.assertEqual(b"AwsLcX25519" in code, fresh.X in features)
            self.assertEqual(b"AwsLcPolicyVerifier" in code, fresh.POLICY in features)
            self.assertIn(b"Runtime::from_signed_policy", code)
            self.assertNotIn(b"X_RESULT", code)

    def test_replay_rejects_mismatch(self):
        lines = ["provider,mlkem-native-2.1.0/x86_64-avx2+qp-768-one-shot", "route,both"]
        lines.extend(f"{k},{n},1,{n}" for k, n in fresh.CASES.items())
        log = "\n".join(lines)
        self.assertEqual(fresh.parse(log, "both"), dict.fromkeys(fresh.CASES, 1))
        for invalid in (log.replace("route,both", "route,policy"), log.replace("avx2", "avx512"),
                        log.replace("fresh,16", "fresh,8"), log.replace("fresh,16,1,16", "fresh,16,1,0"),
                        "\n".join(lines[:-1]), log + "\n" + lines[-1]):
            with self.assertRaises(ValueError):
                fresh.parse(invalid, "both")


if __name__ == "__main__":
    unittest.main()
