"""One load-time, UP family-3-only MOVZX replacement; original code on disk."""
import json
import struct
import direct_386_backend as d
from pe_append_raw_v35 import Image
from build_interlocked_v34 import selector,original_guard
from movzx_admission_v47 import OUT


def main():
    admission=json.loads((OUT/'admission.json').read_text());assert admission['status']=='PASS'
    assert json.loads((OUT/'exceptions/tests.json').read_text())['status']=='PASS'
    native=json.loads((d.R/'reports/movzx-boundary-v46/native-prefix-results.json').read_text());assert native['status']=='PASS'
    timing=json.loads((d.R/'reports/movzx-boundary-v46/timings.json').read_text())
    assert next(x for x in timing['results'] if x['cpu']=='am386-dx40')['emulated_cycles_saved_per_iteration']>0
    source=d.Path(admission['source']);raw=source.read_bytes();assert d.sha(raw)==admission['source_sha256']
    image=Image(raw);p=image.p
    assert not p.OPTIONAL_HEADER.DATA_DIRECTORY[9].Size
    at=admission['context_rva'];plan=original_guard(p,at,17)
    assert plan['window_bytes']==admission['original_context']
    plan.update(kind='BOUNDARY_PRESERVING_MOVZX',replacement_bytes=admission['replacement_context'],
                patches=[dict(rva=admission['patch_rva'],before='668b',after='0fb7')])
    # Guard every instruction of the admitted routine, including out-of-line
    # tails and the exported caller's direct edge, before any write occurs.
    from validate_boolean_candidates_v45 import static_index
    fw,*_=static_index(p,admission['source_sha256']);seen=set();todo=[admission['owner']['root_rva']]
    while todo:
        pos=todo.pop()
        if pos in seen:continue
        seen.add(pos);n,op,args=fw[pos]
        if not at<=pos<at+17:plan['extra_guards'].append(original_guard(p,pos,n))
        if op.startswith('ret'):continue
        if op.startswith(('j','loop')):
            todo.append(int(args,16))
            if op=='jmp':continue
        todo.append(pos+n)
    plan['extra_guards'].append(original_guard(p,admission['owner']['caller_rva'],5))
    nt=json.loads((d.R/'installer-v43/encodings.json').read_text())['ntdll_selection']
    assert d.sha(d.Path(nt['path']).read_bytes())==nt['sha256']
    state=image.reserve(4,4);status=image.reserve(4,4);flags=image.reserve(1,4)
    iat=image.import_pointer('ntdll.dll','NtProtectVirtualMemory')
    entry=image.start+d.align(len(image.blob),16)
    code,_=selector(p,[plan],entry,state,status,flags,nt,iat=iat,resume=p.OPTIONAL_HEADER.AddressOfEntryPoint)
    assert image.add(code,16)==entry
    binary=image.finish(entry=entry);q=d.pefile.PE(data=binary)
    dest=d.R/'installer-v47';dest.mkdir(exist_ok=True);payload=dest/'msvcrt.dll';payload.write_bytes(binary)
    assert q.get_data(at,17)==p.get_data(at,17)
    assert {(x.name,x.ordinal,x.address,x.forwarder) for x in p.DIRECTORY_ENTRY_EXPORT.symbols}=={(x.name,x.ordinal,x.address,x.forwarder) for x in q.DIRECTORY_ENTRY_EXPORT.symbols}
    r=dict(iteration=47,status='BUILT_PENDING_SELECTOR_AND_WINDOWS_TESTS',module='msvcrt.dll',source=str(source),
           original_sha256=d.sha(raw),original_base=p.OPTIONAL_HEADER.ImageBase,source_sha256=d.sha(raw),path=str(payload),sha256=d.sha(binary),
           original_entry_rva=p.OPTIONAL_HEADER.AddressOfEntryPoint,resume_entry_rva=p.OPTIONAL_HEADER.AddressOfEntryPoint,
           entry_rva=entry,state_rva=state,status_rva=status,flags_rva=flags,ntprotect_iat=iat,
           selected=[plan],image_size=q.OPTIONAL_HEADER.SizeOfImage,checksum=q.OPTIONAL_HEADER.CheckSum,
           ntdll_selection=nt,hook_rva=None,helpers=[],
           selection='Existing exact NTDLL process mode equals 3 and PEB processor count equals one; one-time DLL initialization. Native code unchanged for every other mode.',
           hot_path_CPU_checks=0,all_original_code_bytes_preserved_on_disk=True,
           original_section_RVAs_preserved=True,original_export_RVAs_preserved=True,
           added_file_bytes=len(binary)-len(raw),original_ISO_path='/I386/WIN9XUPG/MSVCRT.DLL')
    (dest/'movzx.json').write_text(json.dumps(r,indent=2)+'\n');print('BUILT',payload,'growth',len(binary)-len(raw))


if __name__=='__main__':main()
