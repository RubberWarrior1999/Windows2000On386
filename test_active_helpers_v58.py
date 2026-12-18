import unittest
from active_helpers_v58 import walk,direct_chain,dependency
from ssa_helpers_v58 import copy_ssa,proof
from portable_register_model_v57 import execute
import portable_div_xchg_v57 as g

class Tests(unittest.TestCase):
    def test_binding_does_not_leak_to_new_image(self):
        rows=list(walk(dict(output_sha256='a'*64,name='one',selected=[dict(rva=1,op='xadd')],children=[dict(sha256='b'*64,module='two',selected=[dict(rva=2,op='cmpxchg')])])) )
        self.assertEqual([x[1]['image_sha'] for x in rows],['a'*64,'b'*64])
    def test_direct_chain_cycle(self):
        cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
        class PE:
            def get_data(self,rva,n):return bytes.fromhex('ebfe')
        chain,reason=direct_chain(PE(),md,0);self.assertEqual(reason,'cycle');self.assertEqual(chain[0]['target'],0)
    def test_ssa_final_kill_included(self):
        state,trace=copy_ssa(bytes.fromhex('8bca8bd38bd98bc88bc6'))
        self.assertEqual(state,(6,0,3,2,4,5,6,7));self.assertEqual(trace[3]['redefines'],1)
    def test_early_endpoint_rejected_then_suffix_proved(self):
        z=dependency('z3');cs=dependency('capstone');initial={r:z.BitVec('i_'+r,32) for r in g.GPRS}
        a=execute(bytes.fromhex('8bca8bd38bd9'),initial,z,cs);b=execute(bytes.fromhex('87d3'),initial,z,cs)
        solver=z.Solver();solver.add(z.Or(*[a['regs'][r]!=b['regs'][r] for r in g.GPRS]));self.assertEqual(str(solver.check()),'sat')
        result=proof(bytes.fromhex('8bca8bd38bd98bc88bc6'),bytes.fromhex('87d38bc88bc6'),dict(regression='later-full-ECX-kill-not-a-binary-certificate'),z,cs)
        self.assertEqual(result['result'],'unsat')
    def test_partial_write_is_not_full_kill(self):
        z=dependency('z3');x,y=z.BitVecs('x y',32);solver=z.Solver();solver.add(z.Concat(z.Extract(31,16,x),z.BitVecVal(0,16))!=z.Concat(z.Extract(31,16,y),z.BitVecVal(0,16)))
        self.assertEqual(str(solver.check()),'sat')
    def test_no_memory_operand_accepted_by_register_model(self):
        z=dependency('z3');cs=dependency('capstone');initial={r:z.BitVec('i_'+r,32) for r in g.GPRS}
        with self.assertRaises(AssertionError):execute(bytes.fromhex('8b01'),initial,z,cs)
if __name__=='__main__':unittest.main()
