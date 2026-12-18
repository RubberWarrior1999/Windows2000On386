import unittest,struct,sys
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
from portable_compaction_v58 import compact,relocation_blocks,allocation_problem
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'superopt-shared-ssa-v58'))
from closure_allocation import solve
from helper_dependencies import components
C=dependency('capstone');Z=dependency('z3')

class Tests(unittest.TestCase):
    def fixture(self,**kw):
        # MOV EAX,EAX (2), MOV ECX,ECX (2), RET. Remove redundant MOV pair.
        return compact(bytes.fromhex('89c089c9c3'),0x1000,[dict(start=0x1000,end=0x1004,bytes='89c0')],C,**kw)
    def test_tail_is_only_potential(self):
        r=self.fixture();self.assertEqual(r['code'],bytes.fromhex('89c0c3'));self.assertEqual((r['potential_bytes'],r['certified_bytes'],r['reused_bytes']),(2,0,0))
    def test_unknown_interior_entry_rejected(self):self.assertRaises(ValueError,self.fixture,entries=[0x1002])
    def test_partial_instruction_edit_rejected(self):self.assertRaises(ValueError,compact,bytes.fromhex('89c0c3'),0,[dict(start=1,end=2,bytes='90')],C)
    def test_direct_internal_jump_retargeted(self):
        r=compact(bytes.fromhex('eb0489c089c9c3'),0,[dict(start=2,end=6,bytes='89c0')],C);self.assertEqual(r['code'],bytes.fromhex('eb0289c0c3'))
    def test_direct_jump_into_removed_instruction_rejected(self):self.assertRaises(ValueError,compact,bytes.fromhex('eb0289c089c9c3'),0,[dict(start=2,end=6,bytes='89c0')],C)
    def test_explicit_entry_map_does_not_claim_semantics(self):
        r=compact(bytes.fromhex('89c089c9c3'),0,[dict(start=0,end=4,bytes='89c0',entry_map={2:0})],C,entries=[2]);self.assertFalse(r['entry_map_is_semantic_proof'])
    def test_external_table_target_retargeted(self):
        r=self.fixture(references=[dict(source=0x2000,target=0x1004,width=4,kind='absolute',image_base=0x50000000)]);self.assertEqual(r['references'][0]['bytes'],'02100050')
    def test_data_at_function_end_not_shifted(self):
        r=self.fixture(references=[dict(source=0x2000,target=0x1005,width=4,kind='absolute')]);self.assertEqual(r['references'][0]['target_new'],0x1005)
    def test_reloc_source_in_edit_rejected(self):self.assertRaises(ValueError,self.fixture,relocations=[0x1000])
    def test_cross_page_relocation_rebuild(self):
        b=relocation_blocks([(0xffe,3),(0x1002,3)]);self.assertEqual(struct.unpack_from('<II',b,0),(0,12));self.assertEqual(struct.unpack_from('<II',b,12),(0x1000,12))
    def test_unsupported_relocation_rejected(self):self.assertRaises(ValueError,relocation_blocks,[(1,10)])
    def test_duplicate_relocation_rejected(self):self.assertRaises(ValueError,relocation_blocks,[(1,3),(1,3)])
    def test_use16_register_layout(self):
        r=compact(bytes.fromhex('89c089c9c3'),0,[dict(start=0,end=4,bytes='91')],C,bits=16);self.assertEqual(r['potential_bytes'],3)
    def test_use16_branch_requires_wrap_contract(self):self.assertRaises(ValueError,compact,bytes.fromhex('eb0089c0c3'),0,[],C,bits=16)
    def test_potential_cannot_fund_selector(self):
        p=allocation_problem(self.fixture(),'local',image_sha256='a'*64,CPU='am386',contract='test');self.assertEqual(solve(p,Z)['selected'],[])
    def test_dependency_graph_image_isolation(self):
        h=lambda k,image,at:dict(id=k,image_sha256=image,start=at,end=at+8,references=[dict(source_rva=0x1001)])
        g=components([h('a','local',0x1000),h('b','foreign',0x1000)]);self.assertEqual(len(g['groups']),2)
    def test_new_branch_overflow_rejected(self):
        # Jump backwards outside the function was exactly -128; shrinking its
        # predecessor increases positive displacement to an external target.
        code=bytes.fromhex('89c089c9eb7fc3');self.assertRaises(ValueError,compact,code,0,[dict(start=0,end=4,bytes='89c0')],C)
if __name__=='__main__':unittest.main()
