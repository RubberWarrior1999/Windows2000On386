"""Conservative per-module occupation and reference maps, no cave guessing.

An unreferenced byte pattern is not proof against computed pointers. Only the
same proven generated-selector reservation is reused by the v43 build.
"""
import json,collections,struct,gzip,csv,bisect
from pathlib import Path
import direct_386_backend as d
from audit_equivalent_encodings_v42 import rows as prior_rows
R=d.R;O=R/'reports/reuse-v43'

def main():
    O.mkdir(exist_ok=True);(O/'maps').mkdir(exist_ok=True)
    sources={x['sha256']:x for x in prior_rows()};replacement=json.loads((R/'installer-v43/encodings.json').read_text())
    for row in replacement['modules']:
        sources.pop(row['source_sha256'],None);sources[row['sha256']]=row
    nt=replacement['ntdll_selection'];nrow=json.loads((R/'installer-v34/interlocked.json').read_text())['modules']
    for row in nrow:
        if row['sha256']==nt['sha256']:sources[row['sha256']]=row
    maps=[];counts=collections.Counter();flat=[];unreadable=[]
    def record(report):
        occupancy=report['regions'];sha=report['sha256'];module=report['module'];dest=O/'maps'/(sha+'.json.gz')
        maps.append(dict(module=module,sha256=sha,path=report['path'],map=str(dest),reserved_raw_bytes=sum(x['bytes'] for x in occupancy),
            known_active_bytes=sum(x['bytes'] for x in occupancy if x['kind'].startswith('active') or x['kind']=='shared_code'),
            unclaimed_candidate_bytes=sum(x['bytes'] for x in occupancy if x['kind']=='unclaimed_alignment_candidate'),
            byte_identical_helper_groups=len(report['byte_identical_helpers']),indirect_transfers=len(report['unresolved_indirect_transfers'])))
        for x in occupancy:counts[x['kind']]+=x['bytes']
        flat.extend(dict(module=module,sha256=sha,**{k:x[k] for k in ('start_rva','end_rva','bytes','kind','known_reference_count','reusable')}) for x in occupancy)
    for sha,row in sources.items():
        cached=O/'maps'/(sha+'.json.gz')
        if cached.exists():
            with gzip.open(cached,'rt',encoding='utf-8') as f:record(json.load(f))
            continue
        try:raw=Path(row['path']).read_bytes()
        except OSError as error:
            unreadable.append(dict(module=row['module'],path=row['path'],sha256=sha,error=str(error)));print(row['module'],'SOURCE_READ_FAILED',flush=True);continue
        assert d.sha(raw)==sha;p=d.pefile.PE(data=raw)
        sections=[s for s in p.sections if s.Name.startswith(b'.386')]
        if not sections:continue
        known=[];described=[]
        def region(at,size,kind,owner):
            if size<=0:return
            if not any(s.VirtualAddress<=at and at+size<=s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData) for s in sections):return
            known.append((at,at+size,kind,owner));described.append(dict(start_rva=at,end_rva=at+size,bytes=size,kind=kind,owner=owner))
        for plan in row.get('selected',[]):
            if plan.get('thunk_bytes'):region(plan['thunk_rva'],len(bytes.fromhex(plan['thunk_bytes'])),'active_helper',hex(plan['rva']))
        for helper in row.get('helpers',[]):region(helper['rva'],len(bytes.fromhex(helper['bytes'])),'active_shared_helper',helper.get('operation','retained helper'))
        for key in ('state_rva','status_rva','mode_rva'): 
            if row.get(key):region(row[key],4,'active_data',key)
        if row.get('flags_rva'):region(row['flags_rva'],max(1,len(row.get('selected',[]))),'active_data','site admission flags')
        if row.get('selector_size'):region(row['entry_rva'],row['selector_size'],'active_selector','one-time module initialization')
        if row.get('helper_rva') and row.get('helper_size'):region(row['helper_rva'],row['helper_size'],'active_shared_helper','privileged common helper')
        if row['module'] in ('ntoskrnl.exe','ntkrnlmp.exe'):
            m=json.loads((R/'installer-v41'/(row['module']+'.manifest.json')).read_text())
            region(m['shim_rva'],m['shim_size'],'active_shared_helper','exception shim')
            region(m['cow_wrapper_rva'],m['cow_wrapper_size'],'active_shared_helper','COW and fault-context wrapper')
            backend=m['direct_privileged_backend'];region(backend['helper_rva'],backend['helper_size'],'active_shared_helper','privileged common helper')
        # Decode reachable initialization bytes without inferring that every
        # zero/NOP in the executable section is code or genuinely free space.
        md=d.Cs(d.CS_ARCH_X86,d.CS_MODE_32);md.detail=True
        roots={row.get('entry_rva',p.OPTIONAL_HEADER.AddressOfEntryPoint)}
        for lo,hi,kind,owner in known:
            if 'helper' in kind:roots.add(lo)
        todo=list(roots);seen=set();indirect=[];refs=[]
        def inside(at):return any(s.VirtualAddress<=at<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData) for s in sections)
        while todo and len(seen)<200000:
            at=todo.pop()
            if at in seen or not inside(at):continue
            seen.add(at);i=next(md.disasm(p.get_data(at,15),at),None)
            if not i:continue
            region(at,i.size,'active_reachable_code','reachable from metadata root')
            if i.mnemonic in ('ret','retf','iret','iretd','int3','ud2','hlt'):continue
            if i.mnemonic.startswith(('j','call','loop')):
                if i.operands and i.operands[0].type==d.X86_OP_IMM:
                    target=i.operands[0].imm;refs.append(dict(source=at,target=target,kind='reachable direct '+i.mnemonic));todo.append(target)
                else:indirect.append(dict(rva=at,asm=i.mnemonic+' '+i.op_str))
                if i.mnemonic=='jmp':continue
            todo.append(at+i.size)
        # Cross-module fixed references: direct branches in all sections plus
        # relocation pointers and byte-wise potential RVA/VA pointers. These
        # are conservative vetoes, not a proof computed references don't exist.
        lite=d.Cs(d.CS_ARCH_X86,d.CS_MODE_32);lite.skipdata=True
        for sec in p.sections:
            if not sec.Characteristics&0x20000000:continue
            for at,n,op,args in lite.disasm_lite(sec.get_data(),sec.VirtualAddress):
                if op.startswith(('j','call','loop')) and args.startswith('0x'):
                    try:target=int(args,16)
                    except ValueError:continue
                    if inside(target):refs.append(dict(source=at,target=target,kind='all-section direct '+op))
        relocation={e.rva for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in block.entries if e.type==3}
        low=min(s.VirtualAddress for s in sections);high=max(s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData) for s in sections);base=p.OPTIONAL_HEADER.ImageBase
        for off in range(len(raw)-3):
            value=struct.unpack_from('<I',raw,off)[0]
            if low<=value<high or base+low<=value<base+high:
                target=value-base if value>=base+low else value
                try:at=p.get_rva_from_offset(off)
                except Exception:at=None
                refs.append(dict(file_offset=off,source=at,target=target,kind='relocated pointer' if at in relocation else 'possible bytewise RVA/VA pointer'))
        occupancy=[];reference_targets=sorted(x['target'] for x in refs)
        for sec in sections:
            lo=sec.VirtualAddress;data=sec.get_data();labels=bytearray(len(data))
            priority={'active_reachable_code':1,'active_helper':2,'active_shared_helper':3,'active_data':4,'active_selector':5}
            for a,b,kind,owner in sorted(known,key=lambda x:priority[x[2]]):
                begin=max(0,a-lo);end=min(len(data),b-lo)
                if end>begin:labels[begin:end]=bytes([priority[kind]])*(end-begin)
            start=0;last=None
            for index in range(len(data)+1):
                if index==len(data):kind=None
                elif labels[index]:
                    kind={1:'active_code',2:'active_code',3:'shared_code',4:'active_data',5:'active_selector'}[labels[index]]
                else:kind='unclaimed_alignment_candidate' if data[index] in (0,0x90,0xcc) else 'unclassified_preserved_bytes'
                if kind!=last:
                    if last is not None:
                        a=lo+start;b=lo+index;hits=bisect.bisect_left(reference_targets,b)-bisect.bisect_left(reference_targets,a)
                        item=dict(start_rva=a,end_rva=b,bytes=b-a,kind=last,known_reference_count=hits,reusable=False)
                        if last.startswith(('unclaimed','unclassified')):item['reason']='Computed indirect references, original overlay/import data and exception metadata are not disproved; retained'
                        occupancy.append(item)
                    start=index;last=kind
        repeated=collections.defaultdict(list)
        for lo,hi,kind,owner in known:
            if 'helper' in kind:repeated[d.sha(p.get_data(lo,hi-lo))].append(dict(rva=lo,bytes=hi-lo,owner=owner))
        equivalent=[v for v in repeated.values() if len({x['rva'] for x in v})>1]
        report=dict(module=row['module'],sha256=sha,path=row['path'],regions=occupancy,metadata_regions=described,
            references=refs,unresolved_indirect_transfers=indirect,byte_identical_helpers=equivalent,
            no_global_proof_of_computed_indirect_references=True,potential_obsolete_bytes_not_automatically_free=True,
            consolidation_policy='No new CALL/JMP per operation; identical bytes alone do not prove relocation/fault-PC equivalence',
            active_roots_checked=len(roots),reachable_appended_instructions=len(seen),free_bytes_certified_for_new_code=0)
        dest=O/'maps'/(sha+'.json.gz')
        with gzip.open(dest,'wt',encoding='utf-8') as f:json.dump(report,f,separators=(',',':'))
        record(report)
        print(row['module'],'mapped',sum(s.SizeOfRawData for s in sections),'reserved bytes',flush=True)
    with (O/'occupation.csv').open('w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=list(flat[0]));writer.writeheader();writer.writerows(flat)
    # Header quantities are reported for every mapped image. These are not
    # measurements of physical working-set or of pages resident at high IRQL.
    for row in maps:
        with Path(row['path']).open('rb') as f:header=f.read(16384)
        p=d.pefile.PE(data=header,fast_load=True)
        row.update(physical_file_bytes=Path(row['path']).stat().st_size,size_of_image=p.OPTIONAL_HEADER.SizeOfImage,
            virtual_image_pages=(p.OPTIONAL_HEADER.SizeOfImage+4095)//4096,preferred_base=p.OPTIONAL_HEADER.ImageBase,
            resident_pages=None,resident_status='Not inferred from the PE file; requires live PTE/working-set evidence',
            sections=[dict(name=s.Name.rstrip(b'\0').decode(errors='replace'),rva=s.VirtualAddress,raw_bytes=s.SizeOfRawData,virtual_bytes=s.Misc_VirtualSize,
                mapped_pages=(max(s.Misc_VirtualSize,s.SizeOfRawData)+4095)//4096,executable=bool(s.Characteristics&0x20000000),discardable=bool(s.Characteristics&0x2000000),
                compatibility_section_name=s.Name.startswith(b'.386'),not_proof_of_new_section=True) for s in p.sections])
    result=dict(status='CONSERVATIVE_OCCUPATION_MAP_COMPLETE' if not unreadable else 'OCCUPATION_MAP_WITH_UNREADABLE_SOURCES',modules=maps,counters=dict(counts),unreadable_sources=unreadable,
        actual_selector_bytes_reused=replacement['selector_reservation_bytes_reused'],actual_binary_growth_avoided=replacement['total_file_bytes_smaller_than_v42'],
        bytes_newly_certified_free=0,operation_trampolines_eliminated=0,helpers_consolidated=0,added_hot_path_cycles=0,
        old_revisions_unchanged=True,source_selector_addresses_preserved=True,
        reclamation='Regenerated the exact active reservations, rather than repurposing regions with uncertain indirect references')
    (O/'occupation.json').write_text(json.dumps(result,indent=2)+'\n');print('MAP COMPLETE',len(maps),'images',flush=True)

if __name__=='__main__':main()
