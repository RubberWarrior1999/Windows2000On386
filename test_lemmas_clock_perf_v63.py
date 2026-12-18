import copy,json,tempfile,unittest
from pathlib import Path
import lemma_search_perf_v63 as l
from validate_clock_perf_v63 import parse

class LemmaTests(unittest.TestCase):
    def test_low_masks_and_nonlow_counterexamples(self):
        with tempfile.TemporaryDirectory() as temp:
            c=l.ValueSignatureCache(Path(temp)/'values.sqlite');x=l.z.BitVec('counterexample_input',32)
            for mask in [0,1,3,7,255,65535,0xffffffff]:
                old=(-(x&mask))&mask;new=c.canonical(old);s=l.z.Solver();s.add(old!=new);self.assertEqual(s.check(),l.z.unsat)
            old=(-(x&5))&5;new=c.canonical(old);s=l.z.Solver();s.add(old!=((-x)&5));self.assertEqual(s.check(),l.z.sat)
            s=l.z.Solver();s.add(old!=new);self.assertEqual(s.check(),l.z.unsat);c.close()
    def test_persistent_value_cache_does_not_prove_flags(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'values.sqlite';a=l.e.s.execute(bytes.fromhex('31c0'));b=l.e.s.execute(bytes.fromhex('b800000000'))
            c=l.ValueSignatureCache(path);self.assertEqual(c(a),c(b));self.assertEqual(c.hits,1);c.close()
            c=l.ValueSignatureCache(path);c(b);self.assertEqual(c.hits,1);c.close()
            oldout=l.e.OUT
            try:
                l.e.OUT=Path(temp);proof=l.e.prove(bytes.fromhex('31c0'),bytes.fromhex('b800000000'),live_flags=['CF'])
                self.assertFalse(proof['proved']);self.assertEqual(proof['result'],'sat')
            finally:l.e.OUT=oldout

class ClockTests(unittest.TestCase):
    def fixture(self):
        return '\n'.join(['V63 PIT CALIBRATION BEGIN','FREQUENCY 00000000001234de']+[f'SAMPLE {i:08x} 00000100 000000f8 000000f0 000000e8 0000000000000010' for i in range(64)]+['RESULT valid 00000040 skipped_rollover 00000000 violations 00000000','V63 PIT CALIBRATION PASS'])
    def test_raw_bracket_pass(self):self.assertTrue(parse(self.fixture())['passed'])
    def test_pass_label_cannot_hide_bad_measurement(self):
        with self.assertRaises(AssertionError):parse(self.fixture().replace('0000000000000010','0000000000000100',1))
    def test_duplicate_or_missing_samples_rejected(self):
        with self.assertRaises(AssertionError):parse(self.fixture().replace('SAMPLE 00000001','SAMPLE 00000000'))
    def test_wrong_frequency_rejected(self):
        with self.assertRaises(AssertionError):parse(self.fixture().replace('1234de','1234df'))

if __name__=='__main__':unittest.main()
