"""Permanent regressions for contextual guards, stack observers and qualification."""
import unittest
from pathlib import Path
from contracts_v61 import OUT
from active_helpers_v58 import read,sha,dependency
from validate_dxt_windows_results_v62 import validate

class V62(unittest.TestCase):
    def test_guard_rejection_queries_remain_reproducible(self):
        z=dependency('z3');doc=read(OUT/'DXTMSFT/context-guard-v62/proofs.json')
        expected=['unsat','sat','unsat','sat','sat','sat']
        self.assertEqual([p['result'] for p in doc['proofs']],expected)
        for p in doc['proofs']:
            raw=Path(p['query']).read_bytes();self.assertEqual(sha(raw),p['sha256']);s=z.Solver();s.add(z.parse_smt2_string(raw.decode()));self.assertEqual(str(s.check()),p['result'])
        self.assertFalse(doc['domain_established_in_Windows']);self.assertFalse(doc['permanent_142_seed_replaced'])
    def test_transient_stack_residue_is_not_endpoint_residue(self):
        doc=read(OUT/'DXTMSFT/stack-liveness-v62.json');self.assertEqual(doc['regressions_passed'],16)
        self.assertTrue(doc['actual_DXT']['source_path_analysis_passed']);self.assertFalse(doc['actual_DXT']['functional_contract_ready']);self.assertTrue(doc['actual_DXT']['missing_observer_contracts'])
    def test_measured_originals_and_alternatives_are_budget_exempt(self):
        doc=read(OUT/'DXTMSFT/permanent-permutation-seeds-v62.json');self.assertGreaterEqual(len(doc['seeds']),60);self.assertEqual(doc['new_candidate_budget_charge'],0)
        for s in doc['seeds']:
            self.assertTrue(s['permanent'] and s['outside_new_candidate_budget']);self.assertIsNone(s['integration_certificate']);self.assertIsNone(s['estimate_cycles']);self.assertEqual(len(bytes.fromhex(s['hex'])),s['size'])
    def test_actual_relay_faults_are_exercised(self):
        doc=read(OUT/'DXTMSFT/relay-fault-results-v62-r2.json');self.assertTrue(doc['passed']);self.assertEqual(len(doc['rows']),5)
        for r in doc['rows']:
            for c in r['checks']:
                self.assertTrue(c['transparent_recovery_passed'])
                if c['mode']!='relay_resident':
                    self.assertEqual(len(c['old_faults']),1);self.assertEqual(len(c['new_faults']),1);self.assertFalse(c['fault_contexts_identical'])
        self.assertFalse(doc['general_fault_observer_contract_approved']);self.assertEqual(doc['certified_bytes'],0)
    def test_no_guest_output_is_not_a_zero_frequency(self):
        r=validate(dict(log=None),dict(program_sha256='a'*64),{})
        self.assertFalse(r['MM_AB_passed']);self.assertFalse(r['frequency_qualified']);self.assertIsNone(r['consumer_deltas']);self.assertIsNone(r['recognized_delta'])
    def test_completion_text_alone_does_not_certify(self):
        r=validate(dict(log='MM62 FAILURES 0x00000000\nMM62 COMPLETE\nBINDING_PASS\nCOMPLETE',probe_sha256='a'*64),dict(program_sha256='a'*64),dict(bugcheck=['0x0'],kernel_present=True,invisible=True))
        self.assertFalse(r['MM_AB_passed']);self.assertFalse(r['frequency_qualified']);self.assertEqual(r['certified_bytes'],0)
    def test_actual_Windows_AB_and_bounded_frequency_profile(self):
        doc=read(OUT/'DXTMSFT/windows-frequency/validated-r3.json')
        self.assertTrue(doc['MM_AB_passed'] and doc['configuration_qualified'] and doc['frequency_qualified'])
        self.assertEqual(len(doc['MM_AB_calls']),48);self.assertEqual(len(doc['MM_AB_pair_checks']),24);self.assertTrue(all(p['passed'] for p in doc['MM_AB_pair_checks']))
        self.assertEqual(len(doc['consumer_deltas']),55);self.assertEqual(sum(doc['consumer_deltas']),224);self.assertEqual(sum(v>0 for v in doc['consumer_deltas']),7)
        self.assertEqual((doc['recognized_delta'],doc['fallback_delta']),(224,0));self.assertEqual(sum(doc['created_objects']),160);self.assertEqual(doc['certified_bytes'],0)

if __name__=='__main__':unittest.main()
