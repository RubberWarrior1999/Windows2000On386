import unittest
from portable_arithmetic_proofs_v56 import dependency
from audit_reachable_atomics_v58 import normal_if_paths
C=dependency('capstone');M=C.Cs(C.CS_ARCH_X86,C.CS_MODE_32);M.detail=True
def check(code):return normal_if_paths(list(M.disasm(bytes.fromhex(code),0x1000)),C)
class Tests(unittest.TestCase):
    def test_normal_saved_IF(self):self.assertTrue(check('9cfa9dc3')['preserved_on_all_modeled_normal_exits'])
    def test_CLI_without_restore(self):self.assertFalse(check('fac3')['preserved_on_all_modeled_normal_exits'])
    def test_STI_does_not_preserve_IF_zero(self):self.assertFalse(check('fbc3')['preserved_on_all_modeled_normal_exits'])
    def test_branched_bad_exit(self):self.assertFalse(check('9cfa74019dc3')['preserved_on_all_modeled_normal_exits'])
    def test_arithmetic_flags_mask(self):self.assertTrue(check('9cfa6089e58165202af7ffff619dc3')['preserved_on_all_modeled_normal_exits'])
    def test_IF_clearing_mask(self):self.assertFalse(check('9cfa6089e5816520fffdffff619dc3')['preserved_on_all_modeled_normal_exits'])
    def test_unknown_call_not_proved(self):self.assertFalse(check('9cfae8010000009dc3')['preserved_on_all_modeled_normal_exits'])
    def test_normal_not_exception_proof(self):self.assertFalse(check('9cfa9dc3')['exceptional_unwinding_proved'])
    def test_tainted_ecx_not_whitelisted(self):self.assertFalse(check('9cfa6089e581e1d5080000b900020000094d20619dc3')['preserved_on_all_modeled_normal_exits'])
if __name__=='__main__':unittest.main()
