import unittest
from dxt_v65 import dependency
from modular_arithmetic_v65 import execute
from dxt_timing_v64 import asm
import flag_grammar as G
class Modular(unittest.TestCase):
    def test_undefined_flags_copied_to_AH_remain_independent(self):
        z=dependency('z3');cs=dependency('capstone');suffix=asm('lahf;movzx eax,ah;cmp eax,ebx')
        a=execute((bytes.fromhex('69c601000000')+suffix).hex(),32,z,cs);b=execute((asm('imul eax,esi,1')+suffix).hex(),32,z,cs);s=z.Solver();s.add(G.different(a,b,z));self.assertEqual(s.check(),z.sat)
    def test_imul_overflow_and_partial_upper_bits(self):
        z=dependency('z3');cs=dependency('capstone');state=execute(asm('imul ax,si,-1').hex(),32,z,cs);original=G.initial(z)
        for value,overflow in [(0x8000,True),(0xffff,False),(1,False)]:
            s=z.Solver();s.add(original['regs']['esi']==value,z.Or(state['flags']['OF']!=overflow,z.Extract(31,16,state['regs']['eax'])!=z.Extract(31,16,original['regs']['eax'])));self.assertEqual(s.check(),z.unsat)
if __name__=='__main__':unittest.main()
