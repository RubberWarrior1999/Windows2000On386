import tempfile,unittest
from pathlib import Path
from corpus_retention_v60 import counts,retain
class Retention(unittest.TestCase):
    def test_timeout_cannot_erase_core(self):
        records=[('core',dict(status='READ_ONLY_SCAN_COMPLETE',division_discoveries=7)),('core',dict(status='BUDGET_TIMEOUT_NOT_CERTIFIED',division_discoveries=0))]
        self.assertEqual(counts(records)['division_discoveries'],7)
    def test_no_double_count_across_retries(self):
        self.assertEqual(counts([('core',dict(status='READ_ONLY_SCAN_COMPLETE',divisions=10))]*3)['divisions'],10)
    def test_partial_ssa_is_discovery_only(self):
        self.assertEqual(counts([('SSA',dict(status='SSA_BUDGET_NOT_CERTIFIED',discoveries=[1,2]))])['SSA_discoveries'],2)
    def test_receipt_stable_and_timeout_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            r=dict(status='READ_ONLY_SCAN_COMPLETE',divisions=3);self.assertEqual(retain(d,'core',r),retain(d,'core',r));self.assertEqual(len(list((Path(d)/'retained').iterdir())),1);self.assertIsNone(retain(d,'core',dict(status='TIMEOUT')))
if __name__=='__main__':unittest.main()
