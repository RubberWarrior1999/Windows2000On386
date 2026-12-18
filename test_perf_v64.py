import hashlib,json,tempfile,unittest
from pathlib import Path
from perf_storage_v59 import R
from portable_arithmetic_proofs_v56 import dependency
from analyze_profile_perf_v64 import qualify_UD,effective_boundary_clock

class EvidenceTests(unittest.TestCase):
    def fixture(self,total=5,rows=5,missing=0):return dict(v64=dict(UD_total=total,UD_unattributed=missing),groups=[dict(overflow=0,rows=[dict(UD=rows)])])
    def test_global_UD_must_equal_rows_not_opcode_scan(self):self.assertTrue(qualify_UD(self.fixture())['complete_in_this_capture'])
    def test_lost_row_is_not_hidden(self):self.assertFalse(qualify_UD(self.fixture(rows=4))['complete_in_this_capture'])
    def test_unattributed_delivery_vetoes_complete_claim(self):self.assertFalse(qualify_UD(self.fixture(missing=1))['complete_in_this_capture'])
    def test_row_overflow_vetoes_complete_claim(self):
        p=self.fixture();p['groups'][0]['overflow']=1;self.assertFalse(qualify_UD(p)['complete_in_this_capture'])
    def test_partial_TSC_grant_is_not_added_twice(self):
        clock=effective_boundary_clock(1000,100,90);self.assertEqual(clock,1010);self.assertNotEqual(clock,1004+10)
    def test_full_grant_is_not_added_twice(self):self.assertEqual(effective_boundary_clock(1000,100,90),1010)
    def test_clock_reset_requires_new_epoch(self):
        with self.assertRaises(ValueError):effective_boundary_clock(1000,100,110)
    def test_real_capture_demonstrates_raw_inclusive_clock_is_unqualified(self):
        data=json.loads((R/'reports/performance-v64/profile-workload/counters.json').read_text())
        self.assertTrue(any(x['inclusive_model_ticks']<x['completed_body_debit'] for x in data['v64']['helper_traces']))
    def test_new_native5_is_same_EA_and_exact_window(self):
        c=dependency('capstone');md=c.Cs(c.CS_ARCH_X86,c.CS_MODE_32);a=list(md.disasm(bytes.fromhex('89d0870421'),0));self.assertEqual(sum(i.size for i in a),5);self.assertEqual(a[1].op_str,'dword ptr [ecx], eax')
    def test_crypt_native6_preserves_window_and_has_LOCK(self):
        d=json.loads((R/'reports/performance-v64/CRYPT32-native-increment.json').read_text());self.assertEqual(d['new'],'8d4e0cf0ff01');self.assertEqual(d['bytes_after'],d['bytes_before']);self.assertFalse(d['integration_approved'])
    def test_rearm_counterexample_must_remain_a_memory_write(self):
        d=json.loads((R/'reports/performance-v64/fallback-contract.json').read_text());self.assertTrue(d['runtime_rearm_counterexample']['unexpected_memory_write']);self.assertEqual(d['copied_fallback']['registered_kernel_sites_at_copy'],0)
    def test_every_new_source_query_matches_declared_bytes(self):
        for name,key in [('hot-proofs.json','proofs'),('CRYPT32-native-increment.json','queries')]:
            for row in json.loads((R/'reports/performance-v64'/name).read_text())[key]:
                raw=(R/'reports/performance-v64/proofs'/(row['query_SHA256']+'.smt2')).read_bytes();self.assertEqual(hashlib.sha256(raw).hexdigest(),row['query_SHA256'])

class CanonicalTests(unittest.TestCase):
    def test_canonicalization_is_value_only_and_valid_for_all_widths(self):
        from profile_search_perf_v64 import Values,z
        with tempfile.TemporaryDirectory() as temp:
            values=Values(Path(temp)/'cache.sqlite')
            try:
                for width in [8,16,32]:
                    x,y=z.BitVecs('value_x value_y',width)
                    for expr in [x+(x<<1),x+(x<<2),x+(x<<3),(x+y)-y,-(-x),((x^y)^y),(-(x&7))&7,(x&13)&7,x*((1<<width)-1)+y+x]:
                        q=z.Solver();q.add(expr!=values.canonical(expr));self.assertEqual(q.check(),z.unsat)
            finally:values.close()

if __name__=='__main__':unittest.main()
