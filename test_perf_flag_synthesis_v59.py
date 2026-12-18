"""Permanent counterexamples: arithmetic kills do not kill DF or stack observers."""
import json,unittest
from perf_storage_v59 import OUT,sha
from portable_arithmetic_proofs_v56 import dependency

class FlagElisionRegression(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.z=dependency('z3');cls.report=json.loads((OUT/'atomics/flag-elision-r2/result.json').read_text())
    def query(self,name):
        row=self.report['proofs'][name];self.assertEqual(sha(row['query']),row['SHA256'])
        s=self.z.Solver();s.from_file(row['query']);return s
    def test_DF_counterexample_with_reserved_bit_one(self):
        s=self.query('full_flags');f=self.z.BitVec('saved_EFLAGS',32);s.add(f==0x402)
        self.assertEqual(s.check(),self.z.sat)
    def test_CMP_arithmetic_equivalence_is_insufficient(self):
        self.assertEqual(self.query('arithmetic_only').check(),self.z.unsat)
        self.assertEqual(self.query('full_flags').check(),self.z.sat)
    def test_TF_DF_zero_allows_both_input_IF_values(self):
        self.assertEqual(self.query('full_flags_TF_DF_zero').check(),self.z.unsat)
        f=self.z.BitVec('saved_EFLAGS',32)
        for value in [0x2,0x202]:
            s=self.z.Solver();s.add(f==value,(f&0x500)==0);self.assertEqual(s.check(),self.z.sat)
    def test_stack_overwrite_does_not_close_earlier_exception(self):
        for row in self.report['rows']:
            self.assertEqual(row['conditional_normal_dead_stack']['paths'][0]['residual_at_boundary'],'unsat')
            self.assertTrue(row['possible_exception_observer']['hazards'])
            self.assertFalse(row['conditional_normal_dead_stack']['functional_contract_ready'])
            self.assertFalse(row['possible_exception_observer']['functional_contract_ready'])
            self.assertEqual(row['certified_bytes'],0)

if __name__=='__main__':unittest.main()
