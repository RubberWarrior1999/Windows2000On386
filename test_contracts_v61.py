import sys,unittest
from pathlib import Path
from contracts_v61 import G,execute
from active_helpers_v58 import dependency,R
sys.path.insert(0,str(R.parent/'superopt-shared-ssa-v61'))
from version_contracts import recognize,may_cache_without_rechecking
z=dependency('z3');cs=dependency('capstone')

class Tests(unittest.TestCase):
    def unsat(self,expr):
        s=z.Solver();s.add(expr);self.assertEqual(str(s.check()),'unsat')
    def test_CMC_twice_full_state(self):self.unsat(G.different(G.initial(z),execute('f5f5',z,cs),z))
    def test_CLC_STC(self):self.unsat(G.different(execute('f8f9',z,cs),execute('f9',z,cs),z))
    def test_STC_CMC(self):self.unsat(G.different(execute('f9f5',z,cs),execute('f8',z,cs),z))
    def test_SUB_CMC_permanent_regression(self):
        for width in [8,16,32]:
            m=z.BitVec('m'+str(width),width);one=z.BitVecVal(1,width);_,sub=G.arithmetic(m,one,z,True);_,add=G.arithmetic(m,-one,z);self.unsat(add['CF']!=z.Not(sub['CF']))
    def test_LAHF_preserves_upper_and_low_EAX(self):
        a=G.initial(z);b=execute('9f',z,cs,state=a);self.unsat((a['regs']['eax']&0xffff00ff)!=(b['regs']['eax']&0xffff00ff))
    def test_LAHF_386_reserved_bits_not_fixed(self):
        b=execute('9f',z,cs)
        for value in [0,1]:
            s=z.Solver();s.add(z.Extract(9,9,b['regs']['eax'])==value);self.assertEqual(str(s.check()),'sat')
    def test_SAHF_preserves_OF_and_control(self):
        a=G.initial(z);b=execute('9e',z,cs,state=a);self.unsat(z.Or(*[a['flags'][n]!=b['flags'][n] for n in ['OF']+list(G.CONTROL)]))
    def test_LAHF_SAHF_roundtrip_flags(self):
        a=G.initial(z);b=execute('9f9e',z,cs,state=a);self.unsat(z.Or(*[a['flags'][f]!=b['flags'][f] for f in G.FLAGS+G.CONTROL]))
    def test_AH_change_not_ignored(self):
        s=z.Solver();s.add(G.different(G.initial(z),execute('9f9e',z,cs),z));self.assertEqual(str(s.check()),'sat')
    def test_partial_move_preserves_upper(self):
        a=G.initial(z);b=execute('66b80100',z,cs,state=a);self.unsat(z.Extract(31,16,a['regs']['eax'])!=z.Extract(31,16,b['regs']['eax']))
    def test_undefined_AF_survives_LAHF(self):
        b=execute('83e00f9f',z,cs);self.assertIn('undefined_AF',b['regs']['eax'].sexpr())
    def test_restoring_EAX_after_LAHF_SAHF(self):self.unsat(G.different(execute('89c29f9e89d0',z,cs),execute('89c2',z,cs),z))
    def test_version_registry_rejects_uncertified(self):
        p=dict(project='windows2000',image_sha256='a',symbol='InterlockedIncrement',CPU='am386',live_bytes=b'123',pointer=1,epoch=1,required_contract='x');self.assertEqual(recognize([],**p)['action'],'fallback');self.assertFalse(may_cache_without_rechecking({}))
    def test_USE16_does_not_truncate_complete_registers(self):
        a=G.initial(z);b=execute('b80100',z,cs,16,a);self.unsat(z.Extract(31,16,a['regs']['eax'])!=z.Extract(31,16,b['regs']['eax']))
    def test_endpoint_optimization_not_intermediate_CF_certificate(self):
        a=execute('f8',z,cs);b=execute('f9',z,cs);s=z.Solver();s.add(a['flags']['CF']!=b['flags']['CF']);self.assertEqual(str(s.check()),'sat')
    def test_version_registry_rejects_changed_runtime_code(self):
        import hashlib
        fields=dict(project='windows2000',image_sha256='local-image',symbol='InterlockedIncrement',CPU='am386',pointer=1,epoch=1)
        cert=dict(fields,contract='contract',evidence_sha256='synthetic-test-only',validated=True,obligations=dict.fromkeys(['functional','atomicity','exceptions','ABI','permissions','code_mutation_closed'],True))
        record=dict(fields,id='fixture',live_body_sha256=hashlib.sha256(b'old').hexdigest(),contract='contract',certificate=cert)
        self.assertEqual(recognize([record],**fields,live_bytes=b'old',required_contract='contract')['action'],'recognized_contract')
        self.assertEqual(recognize([record],**fields,live_bytes=b'hooked',required_contract='contract')['action'],'fallback')
        self.assertEqual(recognize([record],**dict(fields,project='server2003'),live_bytes=b'old',required_contract='contract')['action'],'fallback')

if __name__=='__main__':unittest.main()
