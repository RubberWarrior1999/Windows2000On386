"""Regressions against invalid proof reuse and stale canonical query receipts."""
import tempfile,unittest
from pathlib import Path
import synth_x86_perf_v61 as e
from semantic_cache_perf_v62 import Cache
class Tests(unittest.TestCase):
    def test_flags_preconditions_and_persistent_receipts(self):
        with tempfile.TemporaryDirectory() as folder:
            before=e.OUT;e.OUT=Path(folder);db=e.OUT/'cache.sqlite'
            try:
                c=Cache(db);old=bytes.fromhex('83c001');new=bytes.fromhex('40')
                all_flags=c.prove(old,new);dead_cf=c.prove(old,new,live_flags=[f for f in e.s.m.FLAGS if f!='CF'])
                self.assertFalse(all_flags['proved']);self.assertTrue(dead_cf['proved']);self.assertEqual(c.misses,2);c.close()
                c=Cache(db);hit=c.prove(old,new);self.assertTrue(hit['persistent_math_cache_hit']);self.assertFalse(hit['proved'])
                # Equal register values are insufficient for NEG versus LEA;
                # incoming flags remain an independent required assumption.
                a=bytes.fromhex('66f7d9');b=bytes.fromhex('668d09');pre=(e.INITIAL['regs']['ecx']&0xffff)==0
                conditional=c.prove(a,b,precondition=pre);self.assertFalse(conditional['proved']);self.assertFalse(conditional['persistent_math_cache_hit'])
                self.assertEqual(c.hits,1);self.assertEqual(c.misses,1)
                c.model['Capstone-version']='regression-model-change';changed=c.prove(old,new)
                self.assertFalse(changed['persistent_math_cache_hit']);self.assertEqual(c.misses,2);c.close()
            finally:e.OUT=before
if __name__=='__main__':unittest.main()
