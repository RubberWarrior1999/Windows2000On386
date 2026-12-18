import hashlib,json,unittest
from perf_storage_v59 import R
from portable_arithmetic_proofs_v56 import dependency
from interlocked_contract_scan_perf_v64 import following_contract,md,cs

O=R/'reports/performance-v64/crypt-contracts'

class Bytes:
    def __init__(self,raw):self.raw=bytes.fromhex(raw)
    def get_data(self,at,size):return self.raw[at:at+size]

class ContractRegressionTests(unittest.TestCase):
    def data(self,name):return json.loads((O/name).read_text())
    def test_original_result_used_in_address_is_a_veto(self):
        r=following_contract(Bytes('8b401485c0c3'),0);self.assertFalse(r['normal_liveness_closed']);self.assertIn('old_result_used',r['blockers'][0]['reason'])
    def test_CF_used_before_kill_is_a_veto(self):
        r=following_contract(Bytes('8bc683d300c3'),0);self.assertFalse(r['normal_liveness_closed']);self.assertEqual(r['blockers'][0]['reason'],'CF_observed_before_redefinition')
    def test_independent_load_then_TEST_converges(self):
        self.assertTrue(following_contract(Bytes('8b4614f6400c04c3'),0)['normal_liveness_closed'])
    def test_partial_write_does_not_kill_full_EAX(self):
        r=following_contract(Bytes('b00085c0c3'),0);self.assertFalse(r['normal_liveness_closed'])
    def test_public_wrapper_prevents_internal_only_ownership_certificate(self):
        r=self.data('references.json');self.assertEqual(len(r['exports_to_duplicate_wrapper']),3);self.assertFalse(r['all_object_origins_closed']);self.assertFalse(r['all_reachable_entries_closed']);self.assertTrue(r['unresolved_indirect_jumps'])
    def test_byte_model_keeps_real_alias_counterexamples(self):
        z=dependency('z3');r=self.data('byte-model.json');self.assertEqual(sum(x['result']=='sat' for x in r['queries']),3)
        for q in r['queries']:
            raw=(O/'proofs'/(q['query_SHA256']+'.smt2')).read_bytes();self.assertEqual(hashlib.sha256(raw).hexdigest(),q['query_SHA256']);s=z.Solver();s.set(timeout=15000);s.from_string(raw.decode());self.assertEqual(str(s.check()),q['result'])
    def test_all_encoding_proofs_are_bound_and_replayable(self):
        z=dependency('z3');r=self.data('encoding-proofs.json');self.assertGreater(r['unique_encoding_pairs'],1)
        for q in r['queries']:
            raw=(O/'proofs'/(q['query_SHA256']+'.smt2')).read_bytes();self.assertEqual(hashlib.sha256(raw).hexdigest(),q['query_SHA256']);s=z.Solver();s.set(timeout=5000);s.from_string(raw.decode());self.assertEqual(s.check(),z.unsat)
    def test_native_encodings_have_LOCK_and_no_fill_or_branches(self):
        r=self.data('encoding-proofs.json')
        for b in r['bindings']:
            code=bytes.fromhex(b['new']);ins=list(md.disasm(code,b['RVA']));self.assertEqual(sum(i.size for i in ins),len(code));self.assertIn(ins[-1].mnemonic,['lock inc','lock dec']);self.assertEqual(ins[-1].operands[0].size,4)
            self.assertTrue(all(i.mnemonic in ['lea','mov','lock inc','lock dec'] for i in ins))
    def test_relocations_have_nonpreferred_and_negative_controls(self):
        r=self.data('system-module-contracts-r3.json');self.assertGreater(len(r['modules']),1)
        for x in r['sites']:
            self.assertTrue(x['offline_relocation_contract_closed']);self.assertEqual(len(x['rebase_tests']),3)
            if x['relocations']:self.assertTrue(x['negative_control_unremoved_HIGHLOW']['corruption_detected'])
    def test_normal_component_test_is_not_a_Windows_certificate(self):
        r=self.data('component-tests-r2.json');self.assertEqual(r['CPL'],3);self.assertEqual(r['normal_cases'],2048);self.assertEqual(len(r['transparent_retry_tests']),2);self.assertFalse(r['fault_context_consumers_closed']);self.assertFalse(r['integration_approved'])
        self.assertTrue(any(x['temporary_EAX_can_differ'] for x in r['frozen_read_faults']))
    def test_historical_mapping_and_module_gates_stay_open(self):
        r=self.data('system-module-candidates-r2.json')
        for x in r['sites']:self.assertFalse(x['historical_generation_certified']);self.assertFalse(x['integration_approved'])
    def test_old_scanner_revision_is_preserved(self):
        r=self.data('system-module-candidates.json');self.assertEqual(hashlib.sha256((O/'sources/interlocked_contract_scan-r1.py').read_bytes()).hexdigest(),r['source_model_SHA256'])
    def test_no_potential_space_becomes_certified(self):
        r=self.data('system-module-contracts-r3.json');self.assertEqual(r['DLLs_emitted'],0);self.assertEqual(r['certified_space'],0);self.assertFalse(r['production_promoted'])

if __name__=='__main__':unittest.main()
