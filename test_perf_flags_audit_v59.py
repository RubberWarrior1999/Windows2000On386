import unittest
from perf_flags_audit_v59 import analyze,dependency

class FlagsTests(unittest.TestCase):
    def run_bytes(self,raw):
        cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
        return analyze(list(md.disasm(bytes.fromhex(raw),0x1000)),cs)['flag_instructions']
    def test_masked_cmp(self):
        rows=self.run_bytes('9cfa608becff75fc812424fffcffff9d39c89c8f45d8c3')
        item=next(r for r in rows if r['instruction']=='popfd')
        self.assertEqual(item['role'],'MASKED_ARITHMETIC_INPUT_IF_TF_ZERO');self.assertTrue(item['local_following_full_arithmetic_overwrite']);self.assertEqual(item['IF_before_from_helper_entry'],['0'])
    def test_inc_keeps_carry(self):
        rows=self.run_bytes('9cfa608becff75fc812424fffcffff9d409c8f45d8c3')
        self.assertFalse(any(r['local_following_full_arithmetic_overwrite'] for r in rows))
    def test_branch_bypasses_mask(self):
        rows=self.run_bytes('740aff75fc812424fffcffff9d39c8c3')
        self.assertEqual(rows[0]['role'],'UNRESOLVED_RESTORE');self.assertFalse(rows[0]['local_following_full_arithmetic_overwrite'])
    def test_outer_not_arithmetic_capture(self):
        rows=self.run_bytes('9cfa6001c89c59619dc3')
        self.assertEqual([r['role'] for r in rows],['OUTER_IF_SAVE','ARITHMETIC_CAPTURE','OUTER_IF_RESTORE'])

if __name__=='__main__':unittest.main()
