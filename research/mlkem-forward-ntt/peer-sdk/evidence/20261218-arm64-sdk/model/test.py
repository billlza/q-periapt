"""Controller tests with synthetic measurements. Does not time the SDK."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import redirect_stdout
from io import StringIO
import runpy
import unittest

here=Path(__file__).resolve().parent
h=here.parent/'paired'
sync=runpy.run_path(str(h/'sync.py'))
analyze=runpy.run_path(str(h/'analyze.py'))


class Controller(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scratch=TemporaryDirectory()
        cls.path=Path(cls.scratch.name)
        for side in 'AB':
            (cls.path/side).mkdir()
            (cls.path/side/'release.log').write_text('RELEASE,mlkem-native-2.1.0/portable-c+qp-768-one-shot,16,512,256,768\n')
        child=cls.path/'synthetic'
        child.write_bytes((here/'child.py').read_bytes())
        child.chmod(0o700)
        for rep in (0,1):
            sync['run'](cls.path,rep,{'A':str(child),'B':str(child)})

    @classmethod
    def tearDownClass(cls):
        cls.scratch.cleanup()

    def replay(self):
        with redirect_stdout(StringIO()):
            analyze['replay'](self.path)

    def reject(self,filename,transform):
        path=self.path/filename
        prior=path.read_text()
        try:
            modified=transform(prior)
            self.assertNotEqual(modified,prior)
            path.write_text(modified)
            with self.assertRaises(ValueError):
                self.replay()
        finally:
            path.write_text(prior)

    def test_identical_timings(self):
        self.replay()
        rows=(self.path/'paired.csv').read_text().splitlines()[1:]
        self.assertEqual(len(rows),896)
        self.assertTrue(all(all(float(x)==0 for x in row.split(',')[7:]) for row in rows))

    def test_journal(self):
        self.reject('0/order.csv',lambda s:s.replace('ABba','BAab',1))

    def test_lost_block(self):
        self.reject('1/b.log',lambda s:s.replace('PAIR,','LOST,',1))

    def test_extra_block(self):
        self.reject('0/a.log',lambda s:s+next(l for l in s.splitlines() if l.startswith('PAIR,'))+'\n')

    def test_wrong_provider(self):
        self.reject('A/release.log',lambda s:s.replace('+qp-768-one-shot',''))

    def test_zero_time(self):
        self.reject('1/A.log',lambda s:s.replace(',3,4,4,3',',3,0,4,3',1))

    def test_inverted_inner_order(self):
        self.reject('0/B.log',lambda s:s.replace(',true,',',false,',1))

    def test_missing_test(self):
        self.reject('0/b.log',lambda s:s.replace('1 passed','0 passed'))

    def test_serial_output(self):
        path=self.path/'0/A.log'
        src=path.read_text()
        prefix='test tests::comparison::compare_providers ... '
        try:
            path.write_text(prefix+src.replace(prefix+'ok\n','ok\n'))
            self.replay()
            self.reject('0/A.log',lambda s:s.replace('\nok\n','\nFAILED\n',1))
            self.reject('0/A.log',lambda s:s.replace('BOUND,203040','BOUND,203041',1))
        finally:
            path.write_text(src)

    def test_handshake(self):
        self.reject('0/A.log',lambda s:s.replace('READY,','',1))
        self.reject('0/a.log',lambda s:s.replace('WARM,','',1))

    def test_constant_gain(self):
        sample={s:self.path/'0'/(s+'.log') for s in 'Bb'}
        prior={p:p.read_text() for p in sample.values()}
        try:
            for p,text in prior.items():
                p.write_text(text.replace(',true,3,4,4,3',',true,2,4,4,2').replace(',false,3,4,4,3',',false,3,3,3,3'))
            self.replay()
            import csv
            with (self.path/'summary.csv').open() as f:
                for row in csv.DictReader(f):
                    self.assertEqual(float(row['ref']),0)
                    self.assertEqual(float(row['rep1']),0)
                    self.assertGreater(float(row['rep0']),24)
                    self.assertEqual(int(row['wins']),64)
        finally:
            for p,text in prior.items():
                p.write_text(text)


if __name__=='__main__':
    unittest.main(verbosity=2)
