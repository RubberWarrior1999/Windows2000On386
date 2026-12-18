"""Acceptance matrix; positive CFG evidence never closes all indirect entries."""
import collections,struct,time
from dxt_v65 import *
from dxt_reachability_v64 import explore
import direct_386_backend as D
def main():
    selected=read(O/'timing/selection.json')['rows'];targets={(r['source_certificate']['identity']['image_sha256'],r['source_certificate']['identity']['RVA']) for r in selected}
    inventory=[];pe_cache={};cfg_cache={};cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    for index,p in enumerate(sorted((V64/'server2003/certificates').glob('*.json'))):
        c=read(p);i=c['identity'];digest=i['image_sha256'];rva=i['RVA'];key=(digest,rva)
        row=dict(image_sha256=digest,build=i['build'],module=c['module'],RVA=rva,old=i['old'],new=i['new'],old_bytes=c['old_bytes'],new_bytes=c['new_bytes'],normal_state=c['theorem']['normal_state_proved'],full_GPR=True,flags='preserved',temporary='preserved regardless of liveness',dynamic_frequency=None,performance=None,selected_for_timing=key in targets,reachability='decoded_only',direct_references='unexamined',indirect_references='open',exception_contract='instruction-fetch and layout open',integration=False,certified_bytes=0,source_certificate=str(p))
        if key in targets:
            if digest not in pe_cache:
                path=Path(c['path']);assert sha(path)==digest;pe=D.pefile.PE(str(path),fast_load=True);pe.parse_data_directories(directories=[0,5]);pe_cache[digest]=pe
                roots={pe.OPTIONAL_HEADER.AddressOfEntryPoint}-{0};roots.update(s.address for s in getattr(getattr(pe,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not s.forwarder)
                previous_path=O/'acceptance/CFG'/f'{digest}.json';previous=read(previous_path) if previous_path.exists() else {}
                cfg=explore(pe,cs,roots,previous,128000);save('acceptance/CFG/'+digest+'.json',cfg);cfg_cache[digest]=cfg
            pe=pe_cache[digest];cfg=cfg_cache[digest];old=bytes.fromhex(i['old']);assert pe.get_data(rva,len(old))==old
            decoded=list(md.disasm(old,rva));assert sum(x.size for x in decoded)==len(old)
            boundaries=all(cfg['known'].get(x.address)==x.size for x in decoded)
            internal=[e for e in cfg['edges'] if rva<e['target']<rva+len(old) and e['source'] not in {x.address for x in decoded}]
            reloc=[e.rva for b in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type==3 and rva<=e.rva<rva+len(old)]
            raw=Path(c['path']).read_bytes();literals=[]
            for x in decoded:
                needle=struct.pack('<I',pe.OPTIONAL_HEADER.ImageBase+x.address);at=raw.find(needle)
                while at>=0:literals.append(dict(target=x.address,offset=at));at=raw.find(needle,at+1)
            row.update(reachability='syntactic_direct_CFG' if boundaries else 'not_seen_in_bounded_direct_CFG',boundaries_seen=boundaries,direct_internal_entries=internal,relocation_overlaps=reloc,possible_absolute_references=literals,CFG_instructions=len(cfg['known']),CFG_pending=len(cfg['pending']),indirect_sites=len(cfg['indirect']),direct_references='bounded CFG examined',remaining=['indirect entries','code readers/copies','instruction-fetch exceptions','layout and loader fixups','Windows component validation'])
        inventory.append(row)
        if (index+1)%100==0:save('acceptance/progress.json',dict(examined=index+1))
    for pe in pe_cache.values():pe.close()
    save('acceptance/matrix.json',dict(rows=inventory,certified_bytes=0,integrated=0,source_bound_normal_certificates=len(inventory),selected_CFG=len(targets),positive_CFG=sum(r.get('boundaries_seen',False) for r in inventory),indirect_contracts_closed=0))
    update('server-acceptance','partial',dict(rows=len(inventory),positive_CFG=sum(r.get('boundaries_seen',False) for r in inventory)),['Indirect references, code observers and fetch exceptions remain open'])
    print('Acceptance matrix',len(inventory),flush=True)
if __name__=='__main__':main()
