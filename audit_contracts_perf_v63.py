"""Current-image references and NTDLL export consumers; unknown paths stay open."""
import hashlib,json,struct
from perf_storage_v59 import R,OUT as STORE,sha,locked_read
from portable_arithmetic_proofs_v56 import dependency
from portable_division_audit_v57 import graphs
from recover_windows_v57x import FAT16
OUT=R/'reports/performance-v63'

def main():
    dest=OUT/'contracts';dest.mkdir(exist_ok=False)
    inv=json.loads((R/'reports/performance-v62/active-inventory.json').read_text())
    sources={r['module']:r for r in inv['images']};pefile=dependency('pefile');csmod=dependency('capstone');cs=csmod.Cs(csmod.CS_ARCH_X86,csmod.CS_MODE_32)
    requests=[('kernel32.dll',0x36371,8),('ntdll.dll',0x1608e,52),('hal.dll',0x14226,13),('hal.dll',0x143a6,12)];rows=[];loaded={}
    for module,at,size in requests:
        source=sources[module];assert sha(source['path'])==source['sha256']
        if module not in loaded:
            gs,raw=graphs(source['path']);loaded[module]=(gs[0],pefile.PE(source['path']))
        g,pe=loaded[module];end=at+size;sec=pe.get_section_by_rva(at);entries=[];pointers=[]
        for i in g['ins'].values():
            if i.address in g['bad']:continue
            if i.mnemonic.startswith(('j','call','loop')) and len(i.operands)==1 and i.operands[0].type==2 and at<=i.operands[0].imm<end:
                entries.append(dict(source=i.address,target=i.operands[0].imm,source_inside_window=at<=i.address<end,assembly=i.mnemonic+' '+i.op_str))
        for block in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]):
            for f in block.entries:
                if f.type!=3:continue
                target=struct.unpack('<I',pe.get_data(f.rva,4))[0]-pe.OPTIONAL_HEADER.ImageBase
                if at<=target<end:pointers.append(dict(pointer_RVA=f.rva,target_RVA=target))
        exports=[dict(name=s.name.decode() if s.name else None,ordinal=s.ordinal,RVA=s.address) for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if at<=s.address<end] if hasattr(pe,'DIRECTORY_ENTRY_EXPORT') else []
        rows.append(dict(module=module,SHA256=source['sha256'],RVA=at,bytes=size,source_section=sec.Name.decode().strip('\0'),discardable=bool(sec.Characteristics&0x2000000),writable=bool(sec.Characteristics&0x80000000),
            boundaries=[i.address for i in cs.disasm(pe.get_data(at,size),at)],known_rooted_transfers=entries,HIGHLOW_pointers=pointers,exports=exports,unknown_indirect_transfers=len(g['unknown']),
            relocation_bytes_in_window=[n for n in sorted(g['fixups']) if at<=n<end],external_computed_entries_closed=False,code_observers_closed=False,
            original_TF_DB_trace_equivalence_required=False,modified_debugging_r7_smoke_pass=module=='kernel32.dll',
            NTDLL_192_pairs_and_256_repaired_faults_retained=module=='ntdll.dll',certified_assignable_bytes=0,global_integration_approved=False))
    disk=STORE/'windows/v63-ring3-b1/vm/disk.img';consumers=[];seen={};files=0
    with locked_read(disk):
        fs=FAT16(disk)
        try:
            paths=[p for p in fs.files if p.startswith('/WINNT.1/SYSTEM32/') and '/DLLCACHE/' not in p and p.rsplit('.',1)[-1] in ['EXE','DLL','SYS','DRV','OCX','CPL','ACM','AX','TSP']]
            for path in paths:
                raw=fs.content(path);files+=1
                if raw[:2]!=b'MZ':continue
                digest=hashlib.sha256(raw).hexdigest()
                if digest not in seen:
                    found=[]
                    try:
                        pe=pefile.PE(data=raw,fast_load=True);pe.parse_data_directories(directories=[1,13])
                        for directory,kind in [('DIRECTORY_ENTRY_IMPORT','regular'),('DIRECTORY_ENTRY_DELAY_IMPORT','delay')]:
                            for d in getattr(pe,directory,[]):
                                if d.dll.lower()!=b'ntdll.dll':continue
                                for i in d.imports:
                                    if i.name==b'RtlAbsoluteToSelfRelativeSD':found.append(dict(kind=kind,import_name=i.name.decode(),IAT_VA=i.address))
                    except pefile.PEFormatError:pass
                    seen[digest]=found
                if seen[digest]:consumers.append(dict(guest_path=path,SHA256=digest,imports=seen[digest],execution_demonstrated=False))
        finally:fs.close()
    report=dict(sites=rows,NTDLL_export='RtlAbsoluteToSelfRelativeSD',files_considered=files,distinct_image_hashes=len(seen),import_consumers=consumers,
        source_disk_CAS=str(STORE/'v63-ring3-b1-disk-CAS.json'),source_disk_CAS_SHA256=sha(STORE/'v63-ring3-b1-disk-CAS.json'),
        dynamic_GetProcAddress_and_external_code_remain_open=True,
        HAL_INIT_space_for_permanent_helpers_admitted=False,
        space=dict(potential_new_v62=20,potential_carried_DIV10_and_flags=24,certified=0,assigned=0,reused=0),
        local_math_or_local_performance_not_rejected_for_small_global_impact=True,production_promoted=False)
    (dest/'result.json').write_text(json.dumps(report,indent=2));print('CONTRACT_AUDIT',files,'files;',len(consumers),'NTDLL import consumers;',len(rows),'site windows')

if __name__=='__main__':main()
