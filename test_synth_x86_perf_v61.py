import unittest
from synth_x86_perf_v61 import s,prove,search
class Synth(unittest.TestCase):
    def code(self,text):return s.d.asm(text,0)
    def test_all_flags_live_rejects_LEA(self):
        r=prove(self.code('mov edx,eax;add edx,ecx'),self.code('lea edx,[eax+ecx]'));self.assertFalse(r['proved']);self.assertEqual(r['result'],'sat')
    def test_dead_flags_is_explicit_contract(self):self.assertTrue(prove(self.code('mov edx,eax;add edx,ecx'),self.code('lea edx,[eax+ecx]'),[])['proved'])
    def test_partial_register_container(self):self.assertFalse(prove(self.code('mov ax,1'),self.code('mov eax,1'))['proved'])
    def test_full_product_low32_modular_overflow(self):self.assertTrue(prove(self.code('imul edx,eax,5;cmp edi,esi'),self.code('lea edx,[eax+eax*4];cmp edi,esi'))['proved'])
    def test_CF_required_for_INC(self):
        a=self.code('add eax,1');b=self.code('inc eax');self.assertFalse(prove(a,b)['proved']);self.assertTrue(prove(a,b,[f for f in s.m.FLAGS if f!='CF'])['proved'])
    def test_memory_events_are_barriers(self):self.assertEqual(prove(self.code('mov eax,[ecx]'),self.code('mov eax,[ecx]'))['reason'],'MEMORY_EVENT_CONTRACT_REQUIRED')
    def test_whole_long_run_affine_discovery(self):
        code=self.code('mov eax,ebx;'+'add eax,3;sub eax,2;'*10+'cmp edx,esi');r=search(code,seconds=4);self.assertEqual(r['full_register_run_instructions'],22);self.assertTrue(any(a['bytes_saved']>20 for a in r['alternatives']))
    def test_vacuous_precondition_is_rejected(self):self.assertEqual(prove(self.code('inc eax'),self.code('dec eax'),[],s.z.BoolVal(False))['reason'],'INFEASIBLE_OR_UNKNOWN_PRECONDITION')
    def test_query_digest_matches_actual_bytes(self):
        import hashlib
        from pathlib import Path
        r=prove(self.code('mov eax,ecx'),self.code('lea eax,[ecx]'));self.assertTrue(r['proved']);self.assertEqual(hashlib.sha256(Path(r['query_path']).read_bytes()).hexdigest(),r['query_SHA256'])
if __name__=='__main__':unittest.main()
