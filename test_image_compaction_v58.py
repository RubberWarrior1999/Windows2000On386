import json,hashlib,unittest
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
from portable_image_compaction_v58 import propose
R=Path(__file__).resolve().parent;RAW=(R/'installer-v44/user/eedd747a70c0a509-kernel32.dll').read_bytes();SHA=hashlib.sha256(RAW).hexdigest();P=dependency('pefile');C=dependency('capstone')
EDITS=[dict(start=0x4d8a6,end=0x4d8b0,bytes='89d129d98d5a0083f803'),dict(start=0x4d922,end=0x4d92d,bytes='29da8d1c1a4883f808')]
def run(**kw):
    args=dict(project='windows2000',CPU='am386-dx40',contract='experimental');args.update(kw)
    return propose(RAW,SHA,0x4d866,0x4da5e,EDITS,P,C,**args)
class Tests(unittest.TestCase):
    def test_exact_pilot_reproduced(self):
        r=run();p=P.PE(str(R/'reports/performance-v58/compact-div/kernel32-lab.dll'));self.assertEqual(r['layout']['code'],p.get_data(0x4d866,len(r['layout']['code'])));self.assertEqual((r['potential_bytes'],r['certified_bytes'],r['reused_bytes']),(2,0,0))
    def test_SHA_mismatch_rejected_before_PE(self):self.assertRaises(ValueError,propose,RAW,'0'*64,0,1,[],P,C,project='p',CPU='c',contract='t')
    def test_contract_required(self):self.assertRaises(ValueError,run,CPU='')
    def test_removed_entry_rejected(self):self.assertRaises(ValueError,run,entries=[0x4d924])
    def test_foreign_reference_rejected(self):self.assertRaises(ValueError,run,extra_references=[dict(image_sha256='0'*64,source=0,width=4,expected_bytes='00000000')])
    def test_stale_reference_rejected(self):self.assertRaises(ValueError,run,extra_references=[dict(image_sha256=SHA,source=0x4da5e,width=4,expected_bytes='00000000')])
    def test_foreign_graph_never_matches(self):
        r=run(graph=dict(nodes=[dict(id='foreign',image_sha256='0'*64,start=0x4d866,end=0x4da5e)],edges=[]));self.assertEqual(r['graph_binding']['same_image_nodes'],0);self.assertTrue(any('lacks this exact' in x['type'] for x in r['allocation_problem']['nodes'][0]['remaining_references']))
    def test_matching_observer_blocks_retirement(self):
        g=dict(nodes=[dict(id='local',image_sha256=SHA,start=0x4d866,end=0x4da5e),dict(id='reader',image_sha256='0'*64,RVA=1)],edges=[dict(source='reader',target='local',kind='code_signature_read')]);r=run(graph=g);self.assertEqual(r['graph_binding']['overlapping_nodes'],1);self.assertTrue(any(x['type']=='code_signature_read' and not x['retired_by'] for x in r['allocation_problem']['nodes'][0]['remaining_references']))
if __name__=='__main__':unittest.main()
