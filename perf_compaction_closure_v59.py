"""Exact KERNEL32 reference evidence; unresolved readers are not free bytes."""
import collections,json,sys
from perf_storage_v59 import R,OUT,sha
from portable_arithmetic_proofs_v56 import dependency
from portable_image_compaction_v58 import propose
sys.path.insert(0,str(R.parent/'superopt-shared-ssa-v58'))
from perf_reference_closure_v59 import scan_pe,certify_region
from closure_allocation import solve
START,END=0x4d866,0x4da5e

def main():
    folder=OUT/'compaction';folder.mkdir(exist_ok=True);assert not (folder/'result.json').exists()
    source=R/'installer-v44/user/eedd747a70c0a509-kernel32.dll';identity=sha(source);assert identity=='a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6'
    cs,pe,z=[dependency(n) for n in ['capstone','pefile','z3']];raw=source.read_bytes();image=pe.PE(data=raw)
    manifest_path=R/'installer-v44/exchange-policy.json';manifest=json.loads(manifest_path.read_text());record=next(m for m in manifest['modules'] if m['sha256']==identity)
    sites=[s['rva'] for s in record['selected']]
    regions=[dict(id='DIV-function',start=START,end=END),dict(id='DIV-tail',start=END-2,end=END),dict(id='DIV-jump-table',start=END,end=END+36)]
    analysis=scan_pe(image,image.get_memory_mapped_image(),image.OPTIONAL_HEADER.ImageBase,regions,[START,0x4d8a6,0x4d922,*sites],cs,budget=250000,seed_regions=False)
    (folder/'references.json').write_text(json.dumps(analysis,indent=2))
    graph=dict(nodes=[dict(r,image_sha256=identity) for r in regions],edges=[])
    for n,ref in enumerate(analysis['references']):
        node=dict(id='reference:'+str(n),image_sha256=identity,start=ref['source_rva'],end=ref['source_rva']+1)
        graph['nodes'].append(node);graph['edges'].append(dict(source=node['id'],target=ref['region'],kind=ref['type']))
    edits=[dict(start=0x4d8a6,end=0x4d8b0,bytes='89d129d98d5a0083f803'),dict(start=0x4d922,end=0x4d92d,bytes='29da8d1c1a4883f808')]
    result=propose(raw,identity,START,END,edits,pe,cs,project='windows2000',CPU='am386-dx40',contract='Performance',graph=graph,entries=[START])
    mapping=result['layout']['mapping'];refs=analysis['references'];outside=[]
    for ref in refs:
        if ref['region']!='DIV-function' or START<=ref['source_rva']<END:continue
        old=ref['start'];outside.append(dict(ref,target_has_layout_mapping=old in mapping,target_new=mapping.get(old),actual_retarget_certified=False))
    # Every explicit table pointer is checked, not merely inferred from a
    # register indexed JMP which this recursive scanner deliberately leaves open.
    base=image.OPTIONAL_HEADER.ImageBase;table=[]
    relocations={e.rva for b in image.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3}
    for n in range(9):
        at=END+4*n;target=int.from_bytes(image.get_data(at,4),'little')-base
        assert at in relocations and target in mapping
        table.append(dict(pointer_RVA=at,target_old=target,target_new=mapping[target],relocation_verified=True))
    closure=certify_region(END-2,END,refs,{})
    selection=solve(result['allocation_problem'],z);(folder/'allocation.smt2').write_text(selection.pop('SMT'));assert not selection['selected']
    result['layout']['code']=result['layout']['code'].hex()
    result['relocation_directory']=result['relocation_directory'].hex()
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);local_atomic=[dict(RVA=i.address,instruction=i.mnemonic+' '+i.op_str) for i in md.disasm(image.get_data(START,END-START),START) if i.mnemonic.split()[-1] in ('xadd','cmpxchg','cmpxchg8b')]
    report=dict(status='EXACT_IMAGE_REFERENCE_INVENTORY_CLOSURE_PENDING',source=str(source),image_SHA256=identity,manifest_SHA256=sha(manifest_path),analysis_SHA256=sha(folder/'references.json'),coverage=analysis['coverage'],reference_classes=dict(collections.Counter(r['type'] for r in refs)),external_function_references=outside,jump_table=table,local_graph=graph,proposal=result,selection=selection,tail_closure=closure,
        selected_exchange_sites=sites,selected_sites_inside_function=[s for s in sites if START<=s<END],decoded_atomic_operations_in_function=local_atomic,
        active_runtime_helpers_certified_for_this_SHA=False,known_entry_maps_are_not_interior_entry_proofs=True,bytes_potential=2,bytes_certified=0,bytes_reused=0,production_promoted=False,
        region_start_is_not_code_entry=True,
        sources=[dict(path=str(p),SHA256=sha(p)) for p in [R/'portable_compaction_v58.py',R/'portable_image_compaction_v58.py',R/'perf_reference_closure_v59.py',R.parent/'superopt-shared-ssa-v58/reference_closure.py',R.parent/'superopt-shared-ssa-v58/closure_allocation.py']])
    (folder/'result.json').write_text(json.dumps(report,indent=2));print(json.dumps(dict(instructions=analysis['coverage']['decoded_instructions'],budget_exhausted=analysis['coverage']['budget_exhausted'],unresolved_indirect=len(analysis['coverage']['unresolved_indirect_sites']),references=len(refs),external_references=len(outside),local_exchange_sites=report['selected_sites_inside_function'],potential=2,certified=0,reused=0)),flush=True)

if __name__=='__main__':main()
