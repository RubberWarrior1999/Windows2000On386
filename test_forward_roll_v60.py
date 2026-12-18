import json,unittest
from prove_forward_roll_v60 import publication
class ForwardRoll(unittest.TestCase):
    def test_completion_after_observation_cannot_repair_history(self):self.assertTrue(publication()['torn'])
    def test_cooperative_completion_conditional_only(self):self.assertFalse(publication(True)['torn'])
    def test_external_observer_is_not_excluded(self):self.assertTrue(publication(True,external=True)['torn'])
    def test_fault_can_prevent_forward_completion(self):self.assertTrue(publication(True,second_fault=True)['torn'])
    def test_saved_SMT_regressions_and_decoded_LEA_proofs(self):
        from prove_forward_roll_v60 import OUT,z
        from perf_storage_v59 import sha
        report=json.loads((OUT/'result.json').read_text());proofs=list(report['queries'])
        for row in report['LEA_synthesis']:proofs.extend([row['proof'],row['flags_counterexample']])
        self.assertEqual(len(proofs),36)
        for proof in proofs:
            with self.subTest(proof=proof['name']):
                path=OUT/(proof['name']+'.smt2');self.assertEqual(sha(path),proof['query_SHA256']);solver=z.Solver();solver.set(timeout=10000);solver.from_string(path.read_text());self.assertEqual(str(solver.check()),proof['status'])
if __name__=='__main__':unittest.main()
