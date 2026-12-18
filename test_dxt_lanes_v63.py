"""Independent decoded-byte checks and admission regressions for lane synthesis."""
import copy
import itertools
import hashlib
import unittest
from pathlib import Path
from research_dxt_lanes_v63 import G,L,P,S,dependency,regression_problems,sequence,symbolic,proof


class LaneTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.z=dependency('z3');cls.cs=dependency('capstone')

    def test_all_encodings_match_byte_provenance(self):
        z=self.z;before=G.initial(z);differences=[];count=0
        for mode in (16,32):
            for width,registers in P.REGISTERS.items():
                for a,b in itertools.permutations(registers,2):
                    for opcode in ('mov','xchg'):
                        for op in P.encodings(opcode,a,b,mode):
                            tokens=L.step(L.INITIAL,op)
                            after=symbolic(op['hex'],mode,z,self.cs)
                            expected=G.clone(before)
                            for n,reg in enumerate(G.REGS):
                                parts=[]
                                for token in tokens[n*4:n*4+4]:
                                    source=G.REGS[token//4];shift=8*(token%4)
                                    parts.append(z.Extract(shift+7,shift,before['regs'][source]))
                                expected['regs'][reg]=z.Concat(*reversed(parts))
                            differences.append(G.different(expected,after,z));count+=1
        solver=z.Solver();solver.add(z.Or(*differences))
        self.assertEqual(solver.check(),z.unsat)
        self.assertEqual(count,1400)

    def test_prior_alternatives_survive_tiny_budget(self):
        original=sequence([('mov','edx','eax'),('mov','eax','ecx'),('mov','ecx','edx')],32)
        seed=sequence([('xchg','eax','ecx'),('mov','edx','ecx')],32)
        result=L.search(original,['eax','ecx','edx'],32,seeds=[seed],max_states=1,max_candidates=1)
        codes={r['hex']:r for r in result['candidates']}
        for ops in (original,seed):
            self.assertTrue(codes[''.join(op['hex'] for op in ops)]['outside_new_candidate_budget'])
        self.assertEqual(result['seed_budget_charge'],0)

    def test_wrong_partial_seed_rejected(self):
        original=sequence([('xchg','ax','cx')],32)
        bad=sequence([('xchg','eax','ecx')],32)
        with self.assertRaises(ValueError):L.search(original,['ax','cx'],32,seeds=[bad])

    def test_identity_sequence_can_be_empty(self):
        original=sequence([('xchg','al','ah'),('xchg','al','ah')],32)
        result=L.search(original,['al','ah'],32,max_states=1)
        self.assertIn('',[row['hex'] for row in result['candidates']])

    def test_SMT_hash_matches_persisted_bytes_on_Windows(self):
        result=proof('serialization-regression',self.z.BoolVal(False),self.z)
        self.assertEqual(hashlib.sha256(Path(result['query']).read_bytes()).hexdigest(),result['sha256'])

    def test_unsat_domain_not_approved(self):
        p=copy.deepcopy(regression_problems()[0][1])
        p['precondition']=['and',['eq','esp',0],['ne','esp',0]]
        r=S.analyze(p,self.z)
        self.assertFalse(r['functional_contract_ready'])
        self.assertEqual(r['entry_domain_status'],'unsat')

    def test_unknown_domain_not_approved(self):
        z=self.z;counter=[0]
        class SolverProxy:
            def __init__(self):
                self.inner=z.Solver();self.first=counter[0]==0;counter[0]+=1
            def __getattr__(self,key):return getattr(self.inner,key)
            def check(self):return z.unknown if self.first else self.inner.check()
        class ZProxy:
            Solver=SolverProxy
            def __getattr__(self,key):return getattr(z,key)
        r=S.analyze(copy.deepcopy(regression_problems()[0][1]),ZProxy())
        self.assertFalse(r['functional_contract_ready'])
        self.assertEqual(r['entry_domain_status'],'unknown')


if __name__=='__main__':unittest.main()
