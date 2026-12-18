import unittest
from perf_context_ssa_v59 import analyze
from portable_arithmetic_proofs_v56 import dependency
k=dependency('keystone').Ks(dependency('keystone').KS_ARCH_X86,dependency('keystone').KS_MODE_32)
def run(assembly,variant):
    raw=bytes(k.asm(assembly,0x1000)[0]);return analyze(lambda a,n:raw[a-0x1000:a-0x1000+n] if 0x1000<=a<0x1000+len(raw) else b'',0x1000,variant)
class Tests(unittest.TestCase):
    def test_flags_full_definition(self):self.assertTrue(run('cmp ebx,esi',4)['all_explored_paths_converged'])
    def test_inc_preserves_carry(self):self.assertFalse(run('inc ebx;ret',4)['all_explored_paths_converged'])
    def test_undefined_AF_not_guessed(self):self.assertFalse(run('test ebx,ebx;ret',4)['all_explored_paths_converged'])
    def test_derived_value_survives_source_kill(self):self.assertFalse(run('mov esi,edx;mov edx,0;ret',5)['all_explored_paths_converged'])
    def test_derived_value_and_source_killed(self):self.assertTrue(run('mov esi,edx;mov edx,0;mov esi,0',5)['all_explored_paths_converged'])
    def test_both_conditional_paths(self):self.assertTrue(run('cmp ebx,0;je zero;mov edx,0;jmp done;zero:mov edx,1;done:ret',5)['all_explored_paths_converged'])
    def test_partial_EDX_not_dead(self):self.assertFalse(run('mov dx,0;ret',5)['all_explored_paths_converged'])
    def test_memory_fault_before_kill(self):self.assertFalse(run('mov esi,[eax];mov edx,0',5)['all_explored_paths_converged'])
    def test_LAHF_carries_flags_into_AH(self):self.assertFalse(run('lahf;cmp ebx,esi;ret',4)['all_explored_paths_converged'])
    def test_conditional_divergence(self):self.assertFalse(run('jz yes;cmp ebx,esi;yes:ret',4)['all_explored_paths_converged'])
if __name__=='__main__':unittest.main()
