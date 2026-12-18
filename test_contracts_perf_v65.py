"""Regressions for evidence admission and conditional contract composition."""
import copy
import hashlib
import json
import unittest
from analyze_contracts_perf_v65_r2 import fields, text_rows, validate_rows, level_summary, source_image_checks_pass
from contracts_perf_v65 import Claim, compose, dominators, can_dominate
from perf_storage_v59 import R
from portable_arithmetic_proofs_v56 import dependency


class EvidenceTests(unittest.TestCase):
    def rows(self):
        return json.loads((R/'reports/performance-v65/windows/b1/RAM-recovery.json').read_text())['rows']

    def test_actual_108_rows_form_balanced_groups(self):
        errors, pairs = validate_rows(self.rows())
        self.assertEqual(errors, []); self.assertEqual(len(pairs), 27)

    def test_missing_live_code_or_constants_is_not_an_image_certificate(self):
        self.assertFalse(source_image_checks_pass([]))
        self.assertFalse(source_image_checks_pass([dict(section='.rdata',source_matches=True)]))
        self.assertFalse(source_image_checks_pass([dict(section='.text',source_matches=True)]*2))

    def test_changed_live_code_is_rejected(self):
        self.assertFalse(source_image_checks_pass([dict(section='.text',source_matches=False),
                                                   dict(section='.rdata',source_matches=True)]))

    def test_repeated_row_cannot_replace_missing_row(self):
        rows = self.rows(); rows[-1] = copy.deepcopy(rows[0])
        self.assertIn('DUPLICATE_ROW', validate_rows(rows)[0])

    def test_missing_row_is_rejected(self):
        self.assertIn('INCOMPLETE_ROW_COUNT', validate_rows(self.rows()[:-1])[0])

    def test_wrong_load_is_rejected(self):
        rows = self.rows(); rows[0]['n'] = rows[0]['count'] = 1024
        self.assertIn('WRONG_ORDER_OR_LOAD', validate_rows(rows)[0])

    def test_wrong_variant_is_rejected(self):
        rows = self.rows(); rows[0]['variant'] = 1
        self.assertIn('WRONG_ORDER_OR_LOAD', validate_rows(rows)[0])

    def test_wrapped_clock_is_rejected(self):
        rows = self.rows(); rows[0]['qpc'] = 2**64-1
        self.assertIn('BAD_COUNT_OR_NONMONOTONIC_CLOCK', validate_rows(rows)[0])

    def test_failed_result_is_rejected(self):
        rows = self.rows(); rows[0]['count'] -= 1
        self.assertIn('BAD_COUNT_OR_NONMONOTONIC_CLOCK', validate_rows(rows)[0])

    def test_duplicate_fields_are_rejected(self):
        with self.assertRaises(ValueError): fields('ROW n 01 n 02')

    def test_trailing_field_is_rejected(self):
        with self.assertRaises(ValueError): fields('ROW n 01 count')

    def test_corrupt_text_is_retained_as_negative(self):
        log = json.loads((R/'reports/performance-v59/windows/v65-consumer-b1/result.json').read_text())['log']
        rows, damage = text_rows(log)
        self.assertEqual(len(rows), 87); self.assertEqual(len(damage), 2)

    def test_ABBA_BAAB_sign_and_AA_are_symmetric(self):
        rows = self.rows()
        for row in rows: row['qpc'] = (100 if row['variant'] == 0 else 40) * row['n']
        errors, pairs = validate_rows(rows)
        self.assertEqual(errors, [])
        self.assertTrue(all(x['ticks_saved_per_operation'] == (0 if x['AA'] else 60) for x in pairs))

    def test_noise_rejects_two_existing_load_sizes(self):
        errors, pairs = validate_rows(self.rows())
        result = level_summary(pairs, 1193182, errors)
        self.assertEqual([x['exceeds_AA_noise_in_every_pair'] for x in result], [True, False, False])

    def test_admission_error_never_qualifies_cost(self):
        _, pairs = validate_rows(self.rows())
        self.assertFalse(any(x['exceeds_AA_noise_in_every_pair'] for x in level_summary(pairs,1193182,['BAD_IDENTITY'])))


class ContractTests(unittest.TestCase):
    scope = dict(OS='Windows 2000',image_SHA256='a'*64,observable_domain='normal private test')

    def test_cycle_does_not_prove_itself(self):
        a = Claim(self.scope,'a','PROVED',['lemma'],['b'])
        b = Claim(self.scope,'b','PROVED',['lemma'],['a'])
        self.assertEqual(compose({'a':a,'b':b})['closed'], [])

    def test_missing_premise_keeps_consumer_open(self):
        result = compose({'consumer':Claim(self.scope,'consumer','PROVED',['lemma'],['lifetime'])})
        self.assertEqual(result['closed'], []); self.assertEqual(result['missing'], ['lifetime'])

    def test_local_proof_does_not_promote_conditional_parent(self):
        result = compose({'local':Claim(self.scope,'local','PROVED',['lemma']),
            'consumer':Claim(self.scope,'consumer','CONDITIONAL',['schema'],['local'])})
        self.assertEqual(result['closed'], ['local'])

    def test_dominance_is_not_implied_by_one_allocating_branch(self):
        dom = dominators({0:[1,2],1:[3],2:[3],3:[]},0)
        self.assertNotIn(1,dom[3]); self.assertEqual(dom[3],{0,3})

    def candidate(self,lo=10,hi=20):
        return dict(contract_ID='domain',contract_closed=True,bytes=6,certification_complexity=8,
            cost=dict(CPU='am386dx40',model_SHA256='b'*64,workload='owned',Ring=3,
                clock_evidence='receipt',measurement_scope='same full path',
                scheduling_profile='normal',load_conditions='same caller and initial memory',alignment=4,
                lower=lo,upper=hi))

    def test_unmeasured_alternative_is_not_dominated(self):
        a=self.candidate();b=self.candidate();b['cost']=None
        self.assertFalse(can_dominate(a,b)['dominates'])

    def test_cross_CPU_costs_are_incomparable(self):
        a=self.candidate(1,2);b=self.candidate();b['cost']['CPU']='i486dx2'
        self.assertEqual(can_dominate(a,b)['status'],'INCOMPARABLE_COSTS')

    def test_different_scheduling_profiles_are_incomparable(self):
        a=self.candidate(1,2);b=self.candidate();b['cost']['scheduling_profile']='high'
        self.assertEqual(can_dominate(a,b)['status'],'INCOMPARABLE_COSTS')

    def test_different_alignment_is_incomparable(self):
        a=self.candidate(1,2);b=self.candidate();b['cost']['alignment']=8
        self.assertEqual(can_dominate(a,b)['status'],'INCOMPARABLE_COSTS')

    def test_missing_contract_identity_is_incomparable(self):
        a=self.candidate(1,2);b=self.candidate();a['contract_ID']=b['contract_ID']=None
        self.assertFalse(can_dominate(a,b)['dominates'])

    def test_nonfinite_or_negative_intervals_are_rejected(self):
        for value in [float('nan'),float('inf'),-1,True,None]:
            a=self.candidate(1,value)
            self.assertEqual(can_dominate(a,self.candidate())['status'],'INVALID_INTERVAL')

    def test_longer_alternative_is_retained(self):
        a=self.candidate(1,2);a['bytes']=7
        self.assertFalse(can_dominate(a,self.candidate())['dominates'])

    def test_overlapping_intervals_do_not_prove_dominance(self):
        self.assertFalse(can_dominate(self.candidate(1,15),self.candidate(10,20))['dominates'])

    def test_strictly_comparable_improvement_dominates(self):
        self.assertTrue(can_dominate(self.candidate(1,2),self.candidate(10,20))['dominates'])

    def test_227_candidates_remain_unpromoted(self):
        library=json.loads((R/'reports/performance-v65/contracts/library.json').read_text())
        self.assertEqual(library['counts'],dict(alternatives=227,sites=36,modules=12,semantic_groups=5))
        self.assertFalse(any(x['contract_closed'] for x in library['alternatives']))
        self.assertFalse(any(x['cost'] is not None for x in library['alternatives']))

    def test_seven_consumer_queries_replay_including_negative_premises(self):
        folder=R/'reports/performance-v65/consumers';data=json.loads((folder/'proofs.json').read_text())
        z=dependency('z3');self.assertEqual(len(data['queries']),7)
        for row in data['queries']:
            raw=(folder/'proofs'/(row['query_SHA256']+'.smt2')).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(),row['query_SHA256'])
            context=z.Context()
            solver=z.Solver(ctx=context);solver.set(timeout=10000);solver.from_string(raw.decode())
            self.assertEqual(str(solver.check()),row['result'])
            # The final assertion is the proposed difference. Check the domain
            # without it so UNSAT cannot be admitted from impossible premises.
            pre=z.Solver(ctx=context);pre.set(timeout=10000);pre.add(*list(solver.assertions())[:-1])
            self.assertEqual(str(pre.check()),'sat')


if __name__ == '__main__': unittest.main()
