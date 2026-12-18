import unittest
from accounting_perf_v63 import Ledger,subtract_nested_cpu

class AccountingTests(unittest.TestCase):
    def evidence(self,dimension):return dict(continuous_interval_qualified=True,dimension=dimension,kernel_SHA256='fixture',adapter_SHA256='fixture',owner_generation='fixture-lifecycle')
    def test_nested_helpers_are_not_double_charged(self):
        r=subtract_nested_cpu((0,100),[(20,60),(30,40)],[(0,10),(20,80),(90,100)])
        self.assertEqual(r['inclusive_own_CPU'],80);self.assertEqual(r['exclusive_own_CPU'],40)
        self.assertEqual(r['nested_own_CPU'],40)
    def test_ready_is_not_running_CPU(self):
        x=Ledger(0,100,['target','IRQ'],'exclusive_execution')
        with self.assertRaises(AssertionError):x.add(0,50,'target',self.evidence('thread_residence'))
    def test_sample_is_not_an_interval(self):
        x=Ledger(0,100,['Running'],'thread_residence');e=self.evidence('thread_residence');e['continuous_interval_qualified']=False
        with self.assertRaises(AssertionError):x.add(0,100,'Running',e)
        self.assertEqual(x.finish()['unknown'],100)
    def test_overlap_rejected(self):
        x=Ledger(0,100,['target'],'exclusive_execution');x.add(0,20,'target',self.evidence('exclusive_execution'))
        with self.assertRaises(AssertionError):x.add(10,30,'target',self.evidence('exclusive_execution'))
    def test_partial_coverage_remains_unknown(self):
        x=Ledger(0,100,['Ready'],'thread_residence');x.add(20,40,'Ready',self.evidence('thread_residence'))
        self.assertEqual(x.finish()['unknown'],80)

if __name__=='__main__':unittest.main()
