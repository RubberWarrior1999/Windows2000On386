import unittest
from dxt_v64_common import dependency
from research_dxt_lanes_v63 import sequence,symbolic,G
from lane_ssa_v64 import live_analysis,trace

class SSA(unittest.TestCase):
    def test_complete_and_partial_redefinitions(self):
        z=dependency('z3');cs=dependency('capstone')
        for mode in (16,32):
            cases=[([('mov','edx','eax'),('mov','edx','ecx')],1),
                   ([('mov','edx','eax'),('mov','dx','cx')],2),
                   ([('mov','dx','ax'),('mov','dl','cl'),('mov','dh','ch')],2),
                   ([('mov','dx','ax'),('mov','dl','cl')],2),
                   ([('mov','ah','al'),('xchg','al','ah'),('mov','ah','cl')],1)]
            for text,expected in cases:
                ops=sequence(text,mode);r=live_analysis(ops);self.assertEqual(len(r['simplified']),expected)
                a=symbolic(''.join(o['hex'] for o in ops),mode,z,cs);b=symbolic(''.join(o['hex'] for o in r['simplified']),mode,z,cs)
                s=z.Solver();s.add(G.different(a,b,z));self.assertEqual(s.check(),z.unsat)
                self.assertEqual(len(trace(ops)['final_origins']),32)

if __name__=='__main__':unittest.main()
