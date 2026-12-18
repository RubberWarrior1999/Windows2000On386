import unittest
from dxt_v64_common import dependency
from timing_protocol_v64 import balanced_comparison

class Timing(unittest.TestCase):
    def test_denominator_orders_and_sign(self):
        samples=[dict(variant=v,ticks=200 if v==0 else 100) for v in (0,1,1,0,1,0,0,1)]
        a=balanced_comparison(samples,40000000,1024);b=balanced_comparison(samples,40000000,2048)
        self.assertAlmostEqual(a['mean_cycles_saved'],100*40000000/(1193182*1024))
        self.assertAlmostEqual(a['mean_cycles_saved'],2*b['mean_cycles_saved'])
        with self.assertRaises(ValueError):balanced_comparison(samples[:4],40000000,1024)
        with self.assertRaises(ValueError):balanced_comparison(samples,40000000,0)

if __name__=='__main__':unittest.main()
