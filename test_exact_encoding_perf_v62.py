import tempfile,unittest
from pathlib import Path
import exact_encoding_perf_v62 as x
class Tests(unittest.TestCase):
    def setUp(self):self.temp=tempfile.TemporaryDirectory();self.old=x.e.OUT;x.e.OUT=Path(self.temp.name)
    def tearDown(self):x.e.OUT=self.old;self.temp.cleanup()
    def test_signed_immediate_does_not_become_unsigned_mask(self):
        for h in ['83e180','2580000000']:
            raw=bytes.fromhex(h);i=x.e.s.m.instructions(raw)[0];codes=x.forms(i)
            # AND leaves AF undefined. A shared CMP closes the flag contract;
            # do not mistake unsupported live undefined AF for a bad encoding.
            for code in codes:self.assertTrue(x.e.prove(raw+bytes.fromhex('3bda'),code+bytes.fromhex('3bda'))['proved'])
        self.assertNotIn(bytes.fromhex('83e080'),x.forms(x.e.s.m.instructions(bytes.fromhex('2580000000'))[0]))
    def test_exact_window_has_no_padding_and_preserves_outputs(self):
        old=bytes.fromhex('8d4c01208bf12bf083c6183bd6');seed=bytes.fromhex('8d71388d4c01203bd6');codes,truncated=x.exact(seed,len(old))
        self.assertFalse(truncated);self.assertEqual(len(codes),4)
        for code in codes:
            self.assertEqual(len(code),len(old));self.assertEqual(len(x.e.s.m.instructions(code)),3);self.assertTrue(x.e.prove(old,code)['proved'])
    def test_esp_is_never_encoded_as_index(self):
        raw=bytes.fromhex('8d440c08');i=x.e.s.m.instructions(raw)[0]
        for code in x.forms(i):self.assertTrue(x.e.prove(raw,code)['proved'])
    def test_mask_family_is_not_limited_to_three_or_arbitrary_masks(self):
        for mask,expected in [(7,True),(5,False),(0x80000000,False)]:
            old=x.e.s.d.asm('and esi,'+str(mask)+';neg esi;and esi,'+str(mask)+';cmp ebx,edx',0)
            new=x.e.s.d.asm('neg esi;and esi,'+str(mask)+';cmp ebx,edx',0)
            self.assertEqual(x.e.prove(old,new)['proved'],expected)
    def test_old_interior_entry_is_not_covered_by_endpoint_proof(self):
        old=bytes.fromhex('83e603f7de83e603');new=bytes.fromhex('f7de81e603000000')
        self.assertTrue(x.e.prove(old+bytes.fromhex('03ce'),new+bytes.fromhex('03ce'))['proved'])
        self.assertEqual(x.e.s.m.instructions(new[3:5])[0].mnemonic,'out')
        # At old RVA36376 the new first instruction writes [EAX], whereas
        # the old instruction only changes ESI. Memory/fault proof is needed.
        outcome=x.e.prove(old[5:]+bytes.fromhex('3bda'),new[5:7]+bytes.fromhex('3bda'))
        self.assertEqual(outcome['reason'],'MEMORY_EVENT_CONTRACT_REQUIRED')
if __name__=='__main__':unittest.main()
