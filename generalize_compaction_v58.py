"""Reproduce DIV10 layout with generic engine and bind local v60 dependencies."""
import hashlib,json,struct,sys,io,unittest
from pathlib import Path
from portable_compaction_v58 import compact,allocation_problem,relocation_blocks
from portable_arithmetic_proofs_v56 import dependency
from recover_windows_v57x import R
from investigate_boot_v58 import OUT
sys.path.insert(0,str(R.parent/'superopt-shared-ssa-v58'))
from closure_allocation import solve
from helper_dependencies import components
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    out=OUT/'generic-compaction';out.mkdir(exist_ok=True);cs=dependency('capstone');pe=dependency('pefile');z=dependency('z3')
    raw=(R/'installer-v44/user/eedd747a70c0a509-kernel32.dll').read_bytes();image=sha(raw);assert image=='a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6'
    p=pe.PE(data=raw);base=p.OPTIONAL_HEADER.ImageBase;start,end=0x4d866,0x4da5e
    relocs=[e.rva for b in p.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3];refs=[]
    for at in relocs:
        target=int.from_bytes(p.get_data(at,4),'little')-base
        if start<=at<end or start<=target<end:refs.append(dict(source=at,target=target,width=4,kind='absolute',image_base=base,target_space='fixed_data' if target==end else 'code'))
    edits=[dict(start=0x4d8a6,end=0x4d8b0,bytes='89d129d98d5a0083f803'),dict(start=0x4d922,end=0x4d92d,bytes='29da8d1c1a4883f808')]
    r=compact(p.get_data(start,end-start),start,edits,cs,entries=[start],references=refs,relocations=relocs)
    lab=pe.PE(str(OUT/'compact-div/kernel32-lab.dll'));assert r['code']==lab.get_data(start,len(r['code']))
    for ref in r['references']:assert lab.get_data(ref['source_new'],len(bytes.fromhex(ref['bytes']))).hex()==ref['bytes']
    blocks=relocation_blocks([(x['new'],3) for x in r['relocations']]);(out/'relocations-rebuilt.bin').write_bytes(blocks)
    graphpath=R/'reports/atomic-graph-v60/dependency-graph.json';graph=json.loads(graphpath.read_text());nodes={n['id']:n for n in graph['nodes']}
    local={k:n for k,n in nodes.items() if n.get('image_sha256')==image};overlap={k:n for k,n in local.items() if n.get('start',n.get('RVA',-1))<end and n.get('end',n.get('RVA',-1)+1)>start}
    edges=[e for e in graph['edges'] if e['source'] in overlap or e['target'] in overlap]
    references=[dict(type=e['kind'],source=e['source'],retired_by=[]) for e in edges]
    references += [dict(type=k,retired_by=[]) for k in ['Unclosed indirect entries','Code reads/copies and DIBENG-style templates','CALL return-address and exception observers','Whole-function repeated Windows A/B']]
    domain='windows2000:'+image+':am386-dx40:performance-functional-v58';problem=allocation_problem(r,domain,image_sha256=image,CPU='am386-dx40',contract='performance-functional-v58',remaining_references=references)
    problem['project']='windows2000';result=solve(problem,z);assert not result['selected'];(out/'allocation.smt2').write_text(result.pop('SMT'))
    tests=unittest.TestLoader().loadTestsFromName('test_portable_compaction_v58');stream=io.StringIO();test=unittest.TextTestRunner(stream=stream,verbosity=2).run(tests);(out/'tests.log').write_text(stream.getvalue());assert test.wasSuccessful(),stream.getvalue()
    sources=[R/'portable_compaction_v58.py',R.parent/'superopt-shared-ssa-v58/closure_allocation.py',R.parent/'superopt-shared-ssa-v58/helper_dependencies.py',R.parent/'server2003-helper-closure-v29/adapter.py',graphpath]
    r['code']=r['code'].hex();r['relocations']=[x for x in r['relocations'] if x['old']!=x['new']]
    report=dict(status='GENERIC_RELAYOUT_REPRODUCES_LOCAL_DIV10_LAB',layout=r,tests=test.testsRun,problem=problem,selection=result,
      v60_graph=dict(source_sha256=sha(graphpath.read_bytes()),same_image_nodes=len(local),overlapping_nodes=len(overlap),incident_edges=edges,foreign_image_nodes_imported=0),
      sources=[dict(path=str(f),sha256=sha(f.read_bytes())) for f in sources],potential_bytes=2,certified_bytes=0,reused_bytes=0,production_promoted=False,
      limitations=['Explicitly supplied references are recalculated; discovery completeness remains a local proof obligation','New branch encodings/overflow refused, never silently widened','USE16 straight-line layout supported; segmented relative control flow and NE fixups require adapters','PE relocation directory capacity/section placement requires local certification even when rebuilt bytes are correct'])
    (out/'result.json').write_text(json.dumps(report,indent=2));print('GENERIC COMPACTION',test.testsRun,'tests; local v60 nodes',len(local),'overlap',len(overlap),'potential/certified/reused 2/0/0',flush=True)
if __name__=='__main__':main()
