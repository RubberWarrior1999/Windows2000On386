"""Presence research only; no diagnostic exception is exported to another OS."""
import struct
from pathlib import Path
import performance_v57 as p
def main():
    needle=bytes.fromhex(p.read(p.O/'diagnostic-variants.json')['variants'][0]['raw']);rows=[];base=p.R.parent
    selections=[('NT4',base/'nt4-386-audit/kernel-386-v15/source'),
        ('XP',base/'xp386-port/guarded-add-v22/packaged/72705736c9843c9b/sp3/source'),
        ('Server2003',base/'server2003-sp2-audit/installation/core')]
    for project,folder in selections:
        for path in sorted(folder.glob('nt*kr*.exe')):
            raw=path.read_bytes();q=p.d.pefile.PE(data=raw,fast_load=True);hits=[];offset=raw.find(needle)
            while offset>=0:
                rva=q.get_rva_from_offset(offset);sec=q.get_section_by_rva(rva);assert sec is not None
                callers=[]
                for section in q.sections:
                    if not section.Characteristics&0x20000000:continue
                    data=section.get_data();at=data.find(b'\xe8')
                    while at>=0 and at+5<=len(data):
                        pc=section.VirtualAddress+at
                        if (pc+5+struct.unpack_from('<i',data,at+1)[0])&0xffffffff==rva:callers.append(pc)
                        at=data.find(b'\xe8',at+1)
                hits.append(dict(outer_rva=rva,inner_rva=rva+18,file_offset=offset,full46_byte_match=True,section=sec.Name.rstrip(b'\0').decode(),
                    section_executable=bool(sec.Characteristics&0x20000000),relative_CALL_matches=callers,
                    encoding='USE32 outer CX save/restore, ECX LOOP and full unsigned MUL81h*417A000h inner routine',
                    runtime_reachability='Fallback CPU identification; no assertion that CPUID-capable CPUs normally execute this routine'))
                offset=raw.find(needle,offset+1)
            rows.append(dict(project=project,path=str(path),sha256=p.sha(path),findings=hits,profile_exception_applied=False))
    legacy=[('Windows98SE',base/'win98se-386-audit/cpu-detection/original/vmm32.vxd'),
        ('WindowsME-VMM',base/'winme-386-audit/reports/install-386-v2/boot-failure/runtime-patch/VMM-original.VXD'),
        ('WindowsME-KRNL386',base/'winme-386-audit/expanded/KRNL386.EXE'),
        ('WindowsME-WINBOOT',base/'winme-386-audit/expanded/winboot.sys'),
        ('Windows98FE-boot-a',base/'win98-fe-media-compare/a/expanded/winboot.sys'),
        ('Windows98FE-boot-b',base/'win98-fe-media-compare/b/expanded/winboot.sys')]
    word=bytes.fromhex('00a01704')
    for project,path in legacy:
        if not path.exists():continue
        raw=path.read_bytes();hits=[];offset=raw.find(word)
        while offset>=0:
            before=raw[max(0,offset-16):offset];after=raw[offset:offset+40]
            if before.endswith(bytes.fromhex('66bb8100000066b8')) and after.startswith(bytes.fromhex('00a0170466f7e36683fa02')):
                hits.append(dict(file_offset_constant=offset,context_file_offset=offset-12,context_bytes=raw[offset-12:offset+40].hex(),
                    operands_and_high_low_comparisons_confirmed=True,code_mode=16,multiplier_register='EBX',
                    different_ABI_and_control_flow=True,comparison_with_NT='Related calculation, not the same46-byte USE32 routine; local loader/entry and ABI proof required'))
            offset=raw.find(word,offset+1)
        rows.append(dict(project=project,path=str(path),sha256=p.sha(path),findings=hits,profile_exception_applied=False,
            absence_scope='Only this pinned file and operand signature; not proof of absence throughout this Windows version'))
    assert any(r['project']=='NT4' and r['findings'] for r in rows)
    assert any(r['project']=='XP' and r['findings'] for r in rows)
    assert any(r['project']=='Server2003' and r['findings'] for r in rows)
    assert any(r['project']=='Windows98SE' and len(r['findings'])==2 for r in rows)
    p.dump(p.O/'cross-project-MUL-presence.json',dict(status='READ_ONLY_PRESENCE_RESEARCH_COMPLETE',sources=rows,
        scope='Local pinned builds only. Full NT byte matches and related Win98SE16-bit routines are recorded separately.',
        Windows98FE_kernel_not_available_in_this_local_subset=True,other_CPU_tests_not_exempted=True,
        diagnostic_shortening_authorizations_transferred=False,other_project_binaries_modified=False))
    print('V57 CROSS-OS MUL PRESENCE',len(rows),'sources;NT4/XP/2003 match;Win98SE two16-bit forms;no exception transferred')
if __name__=='__main__':main()
