"""Exercise both Rust test-output layouts and reject partial or substituted output."""
import contextlib
import io
from pathlib import Path
import runpy
import unittest

replay = runpy.run_path(str(Path(__file__).with_name('verify.py')))['replay']
PROVIDER = 'mlkem-native-2.1.0/portable-c+qp-768-one-shot'
PREFIX = 'test tests::comparison::compare_providers ... '


def report(serial):
    lines = ['running 1 test']
    for seed in (203040, 203041):
        lines.append(f'BOUND,{seed},{PROVIDER}')
        for label in ('kem_rc', 'direct_rc', 'kem_lc', 'direct_lc', 'warm_rc', 'compact_rc', 'full_rc'):
            size = 64 if label.startswith('kem_') else 32
            for block in range(1, 33):
                first = str((seed + block) % 2 == 0).lower()
                lines.append(f'PAIR,{label},{seed},{size},{block},{first},8,9,10,11')
    lines.append('ok' if serial else PREFIX + 'ok')
    if serial:
        lines[1] = PREFIX + lines[1]
    lines.append('test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 1.0s')
    return lines


def summary(lines):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        replay(lines, PROVIDER)
    return buf.getvalue()


class Compare(unittest.TestCase):
    def test_same_report(self):
        self.assertEqual(summary(report(True)), summary(report(False)))
        self.assertIn('verified 448 blocks', summary(report(True)))

    def test_rejections(self):
        for serial in (True, False):
            lines = report(serial)
            for index, change in ((1, lines[1] + '-other'), (226, lines[1]), (2, lines[3]),
                                  (2, lines[227]), (-2, 'FAILED'), (-1, 'test result: failed')):
                bad = lines.copy()
                bad[index] = change
                with self.subTest(serial=serial, index=index), self.assertRaises(ValueError):
                    summary(bad)
            for bad in (lines[:-1], lines + ['ok'], lines[1:]):
                with self.assertRaises(ValueError):
                    summary(bad)


if __name__ == '__main__':
    unittest.main()
