"""Local windows near observed post-selector transfers and shared helpers."""
import collections,zlib
from pathlib import Path
from active_helpers_v58 import R,O,read,save,sha,dependency
from ssa_helpers_v58 import MOV_RUN,copy_ssa,proof
from temporary_ssa import combined_proposals
import portable_div_xchg_v57 as g
def local_boundaries(image,roots,cs,radius=2048):
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True;known={};todo=[(r,r) for r in roots];seen=set()
    while todo:
        at,root=todo.pop()
        if (at,root) in seen or not root<=at<root+radius or at>=len(image):continue
        seen.add((at,root));i=next(md.disasm(image[at:at+15],at,count=1),None)
        if i is None:continue
        known[at]=i.size
        if i.group(cs.CS_GRP_RET) or i.mnemonic in ['iret','iretd','int','int3','ud2','hlt']:continue
        if i.group(cs.CS_GRP_JUMP):
            if i.operands and i.operands[0].type==2:todo.append((i.operands[0].imm&0xffffffff,root))
            if i.mnemonic=='jmp':continue
        # Include the continuation of a returning CALL, especially CALL $+5 /
        # POP used to obtain the image base. This is CFG discovery, not a claim
        # that a synthesis window may cross the call or its exception boundary.
        if i.group(cs.CS_GRP_CALL) and i.operands and i.operands[0].type==2:todo.append((i.operands[0].imm&0xffffffff,root))
        todo.append((at+i.size,root))
    return known
def main():
    cs=dependency('capstone');z=dependency('z3');pf=dependency('pefile');runtime=read(O/'runtime-inventory.json');originals={x['sha256']:x for x in read(O/'inventory-activation.json')['images']};rows=[];counts=collections.Counter();cache={}
    for cert in runtime['results']:
        if cert['contract']['CPU']!='am386-dx40' or not cert['installed_transfers']:continue
        image=zlib.decompress((Path(cert['snapshots'])/'effective.zlib').read_bytes());assert sha(image)==cert['effective_image_sha256'];raw=Path(originals[cert['disk_sha256']]['path']).read_bytes();assert sha(raw)==cert['disk_sha256'];pe=pf.PE(data=raw,fast_load=True)
        targets={s['expected_helper'] for s in cert['sites'] if s['active_helper_transfer']};entries=targets|{s['rva'] for s in cert['sites'] if s['active_helper_transfer']};boundaries=local_boundaries(image,entries,cs);counts['images']+=1
        for sec in pe.sections:
            if not sec.Characteristics&0x20000000:continue
            data=image[sec.VirtualAddress:sec.VirtualAddress+sec.Misc_VirtualSize]
            for m in MOV_RUN.finditer(data):
                at=sec.VirtualAddress+m.start();raw_window=m.group();distance=min(abs(at-r) for r in entries)
                if distance>1024:continue
                counts['nearby_byte_matches']+=1
                if not all(boundaries.get(pc)==2 for pc in range(at,at+len(raw_window),2)):counts['no_local_path_boundary_evidence']+=1;continue
                state,trace=copy_ssa(raw_window);changed=[n for n in range(8) if state[n]!=n]
                if state[4]!=4 or state[5]!=5 or len(changed)>4 or len(raw_window)<=2*len(changed):continue
                key=tuple(state)
                if key not in cache:
                    goals={g.GPRS[n]:g.form(g.GPRS[state[n]]) for n in changed};involved=sorted(set(goals)|{g.GPRS[state[n]] for n in changed},key=g.GPRS.index)
                    cache[key]=combined_proposals(g,goals,[5,6],mutable=[r for r in involved if r not in ['esp','ebp']],sources=involved,multipliers=[-1,0,1,2,3,5,7,9],displacements=[0],max_depth=3,max_nodes=64000,beam=256)['candidates']
                alternatives=[]
                for candidate in cache[key]:
                    new=bytes.fromhex(candidate['hex'])
                    if len(new)>=len(raw_window):continue
                    context=dict(project='windows2000',image_sha256=cert['disk_sha256'],effective_image_sha256=cert['effective_image_sha256'],CPU='am386-dx40',activation_certificate=cert['certificate_id'],rva=at,before=raw_window.hex(),after=new.hex(),mode=32,
                        preconditions=True,observables='all full GPRs and EFLAGS at endpoint',exception_contract='No memory inside window; source fetch/entry/exception-PC closure pending',integration_certificate=None)
                    try:p=proof(raw_window,new,context,z,cs)
                    except (AssertionError,ValueError):counts['unsupported_proof']+=1;continue
                    counts['SMT_'+p['result']]+=1
                    if p['result']=='unsat':alternatives.append(dict(candidate,proof=p,bytes_saved=len(raw_window)-len(new)))
                if alternatives:
                    nearest=min(targets,key=lambda v:abs(v-at));refs=next((x['source_rvas'] for x in cert['shared_references'] if x['helper_rva']==nearest),[])
                    rows.append(dict(module=cert['module'],source_sha256=cert['disk_sha256'],effective_image_sha256=cert['effective_image_sha256'],CPU='am386-dx40',activation_certificate=cert['certificate_id'],rva=at,before=raw_window.hex(),bytes=len(raw_window),ssa=trace,
                        nearest_helper_rva=nearest,helper_reference_sites=refs,distance_bytes=distance,alternatives=alternatives,entry_evidence='Conditional local CFG from observed installed transfers; function execution frequency unknown',all_entries_closed=False,integration_approved=False))
                    print('EFFECTIVE WINDOW',cert['module'],hex(at),len(alternatives),flush=True)
        save('effective-synthesis.json',dict(windows=rows,counts=dict(counts),state='EXPERIMENTAL_LOCAL_PROOFS_NOT_INTEGRATION',full_OS_capture=False,ISO_changes=0))
    print('EFFECTIVE SEARCH',dict(counts),'windows',len(rows),flush=True)
if __name__=='__main__':main()
