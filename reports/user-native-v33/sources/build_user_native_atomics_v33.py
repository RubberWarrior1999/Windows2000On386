"""Select in-place native 386 ADDs for proven dead-output user XADD sites.

No CLI/STI, kernel PTE accesses, or generic user CAS emulation. One opcode word
changes XADD to ADD plus the original default segment prefix, retaining length,
operand offsets, relocations and the faulting instruction address. The DLL
entry selector reuses NTDLL's process CPU choice and runs before its DllMain.
"""
import json,struct,collections
from pathlib import Path
import direct_386_backend as d
import rewrite_blocks_386 as b
from pe_append_386 import Image
R=d.R;OUT=R/'installer-v33'

def selector(p,plans,rva,iat,state,status,flags,ntdll,ntmeta):
    nb=ntmeta['original_base'];nt=d.pefile.PE(str(R/'installer-v32/ntdll.dll'))
    nt_offset=nt.DOS_HEADER.e_lfanew
    a=['pushfd','pushad','mov ebp,esp','call anchor','anchor: pop ebx','sub ebx,0x12345678',
       'mov eax,1',f'xchg eax,[ebx+{state}]','test eax,eax','jnz done',
       f'cmp dword ptr [ebx+{iat}],{nb+ntmeta["ntprotect_rva"]}','jne done',
       f'cmp word ptr [{nb}],0x5a4d','jne done',f'cmp dword ptr [{nb+0x3c}],{nt_offset}','jne done',
       f'cmp dword ptr [{nb+nt_offset}],0x4550','jne done',
       f'cmp dword ptr [{nb+nt_offset+8}],{nt.FILE_HEADER.TimeDateStamp}','jne done',
       f'cmp dword ptr [{nb+nt_offset+0x50}],{nt.OPTIONAL_HEADER.SizeOfImage}','jne done',
       f'cmp dword ptr [{nb+nt_offset+0x58}],{nt.OPTIONAL_HEADER.CheckSum}','jne done',
       f'cmp dword ptr [{nb+ntmeta["mode_rva"]}],3','jne done',
       'mov eax,dword ptr fs:[0x30]','test eax,eax','jz done','cmp dword ptr [eax+0x64],1','jne done',
       'and esp,0xfffffffc','sub esp,32','mov edi,esp','cld']
    pages=collections.defaultdict(list)
    for n,x in enumerate(plans):pages[x['rva']&~4095].append((n,x))
    def protect(protection,oldptr):
        return [f'lea eax,[edi+{oldptr}]','push eax',f'push {protection}','lea eax,[edi+4]','push eax','push edi','push -1',f'call dword ptr [ebx+{iat}]']
    for k,(page,active) in enumerate(sorted(pages.items())):
        a += [f'lea eax,[ebx+{page}]','mov [edi],eax','mov dword ptr [edi+4],4096']
        a += protect('0x40',8)+[f'mov [ebx+{status}],eax','test eax,eax',f'js page_done{k}']
        # Validate first, then modify: proof ranges may share original bytes.
        for n,x in active:
            skip=f'site_skip{n}';a += [f'mov byte ptr [ebx+{flags+n}],0']
            a += b.check_bytes(x,skip)
            for guard in x['extra_guards']:a += b.check_bytes(guard,skip)
            a += [f'mov byte ptr [ebx+{flags+n}],1',skip+':']
        for n,x in active:
            skip=f'apply_skip{n}'
            a += [f'cmp byte ptr [ebx+{flags+n}],0',f'je {skip}',f'mov word ptr [ebx+{x["patch_rva"]}],{x["new_word"]}',skip+':']
        a += protect('dword ptr [edi+8]',12)+[f'mov [ebx+{status}],eax','test eax,eax',f'jns page_done{k}']
        for n,x in active:
            skip=f'rollback_skip{n}'
            a += [f'cmp byte ptr [ebx+{flags+n}],0',f'je {skip}',f'mov word ptr [ebx+{x["patch_rva"]}],{x["old_word"]}',skip+':']
        a += protect('dword ptr [edi+8]',12)+[f'mov [ebx+{status}],eax',f'page_done{k}:']
    a += ['done:','mov esp,ebp','popad','popfd',f'jmp {p.OPTIONAL_HEADER.AddressOfEntryPoint}']
    code=d.asm(';'.join(a),rva);anchor=next(i for i in d.MD.disasm(code,rva) if i.mnemonic=='pop' and i.op_str=='ebx').address
    needle=b'\x81\xeb\x78\x56\x34\x12';assert code.count(needle)==1
    return code.replace(needle,b'\x81\xeb'+struct.pack('<I',anchor))

def main():
    assert not OUT.exists();OUT.mkdir();(OUT/'user').mkdir()
    audit=json.loads((R/'reports/native-atomic-opportunities/audit.json').read_text());assert audit['status']=='PASS'
    ntmeta=json.loads((R/'installer-v32/user-bswap.json').read_text());assert d.sha((R/'installer-v32/ntdll.dll').read_bytes())==ntmeta['sha256']
    canonical=json.loads((R/'installer-v32/ntoskrnl.exe.manifest.json').read_text())['items'];modules=[];rejected=[]
    for mod in audit['xadd_modules']:
        if mod['mode']!='user':continue
        candidates=[x for x in mod['xadd'] if x['validated'] and x['proof']['proved']]
        if not candidates:continue
        source=Path(mod['source']);raw=source.read_bytes();assert d.sha(raw)==mod['sha256'];p=d.pefile.PE(data=raw);image=Image(raw)
        assert p.OPTIONAL_HEADER.AddressOfEntryPoint and not p.OPTIONAL_HEADER.DATA_DIRECTORY[9].Size,'TLS requires a separately verified earlier hook'
        relevant=[x for x in canonical if x.get('domain')=='user' and x['module']['sha256']==mod['sha256']]
        assert relevant and not any(x.get('header_guard') for x in relevant),'Update checked image alternatives before changing this image'
        rel=[e.rva for block in p.DIRECTORY_ENTRY_BASERELOC for e in block.entries if e.type==3];plans=[]
        for x in candidates:
            proof=x['proof'];at=x['rva']
            if proof['kind']!='all_paths_nonfaulting_full_kill':
                rejected.append(dict(module=mod['module'],rva=at,reason='A memory-load kill can fault with a live old result; Ring 3 cannot use the kernel PTE preflight'));continue
            original=bytes.fromhex(x['bytes']);ins=next(d.MD.disasm(original,at));args=[b.operand(ins,o) for o in ins.operands]
            locked=original.startswith(b'\xf0');off=1 if locked else 0;assert original[off:off+2]==b'\x0f\xc1'
            segment=0x36 if args[0]['base'] in ('ebp','esp') else 0x3e
            replacement=original[:off]+bytes([segment,0x01])+original[off+2:]
            native=next(d.MD.disasm(replacement,at));assert native.size==ins.size and native.mnemonic==('lock add' if locked else 'add')
            assert native.operands[0].size==native.operands[1].size==4
            assert not any(at+off<r+4 and at+off+2>r for r in rel)
            guards=[]
            for node in proof['instructions']:
                size=len(bytes.fromhex(node['bytes']));assert (node['rva']&~4095)==(at&~4095) and (node['rva']+size-1)&~4095==at&~4095
                guards.append(dict(rva=node['rva'],window_bytes=node['bytes'],original_base=p.OPTIONAL_HEADER.ImageBase,relocations=[r for r in rel if node['rva']<=r and r+4<=node['rva']+size]))
            plans.append(dict(rva=at,window_size=len(original),window_bytes=original.hex(),replacement_bytes=replacement.hex(),
                patch_rva=at+off,old_word=0xc10f,new_word=0x100|segment,source_register=proof['source_register'],memory=args[0],locked=locked,
                original_base=p.OPTIONAL_HEADER.ImageBase,relocations=[r for r in rel if at<=r and r+4<=at+len(original)],extra_guards=guards,proof=proof))
        if not plans:continue
        iat=image.import_pointer('ntdll.dll','NtProtectVirtualMemory');state=image.reserve(4,4);status=image.reserve(4,4);flags=image.reserve(len(plans),4)
        at=image.start+d.align(len(image.blob),16);code=selector(p,plans,at,iat,state,status,flags,None,ntmeta);assert image.add(code,16)==at
        assert not any(i.mnemonic.removeprefix('lock ') in ('cli','sti','cpuid','cmpxchg','xadd','bswap') for i in d.MD.disasm(code,at))
        binary=image.finish(entry=at);q=d.pefile.PE(data=binary);target=OUT/'user'/mod['module'];target.write_bytes(binary)
        row=dict(module=mod['module'],source=str(source),original_sha256=mod['sha256'],sha256=d.sha(binary),path=str(target),original_base=p.OPTIONAL_HEADER.ImageBase,
            original_entry_rva=p.OPTIONAL_HEADER.AddressOfEntryPoint,entry_rva=at,ntprotect_iat=iat,state_rva=state,status_rva=status,flags_rva=flags,selected=plans,
            image_size=q.OPTIONAL_HEADER.SizeOfImage,checksum=q.OPTIONAL_HEADER.CheckSum,selector='Reuse process NTDLL mode; family 3 and PEB processor count 1; one selection before original DLL entry',
            runtime_header_guard_compatibility='Existing user catalog has exact opcode guards and no PE checksum/size guard for this source; remaining original sites keep their validated RVAs/bytes')
        modules.append(row);print(mod['module'],len(plans),'native ADD sites',row['sha256'],flush=True)
    report=dict(iteration=33,modules=modules,native_add_sites=sum(len(m['selected']) for m in modules),rejected=rejected,ntdll_selection=ntmeta,
        cpus='386 / one processor only; 486+ retains original XADD; no hot-path CPU check',kernel_changed=False,vm_modified=False,iso_modified=False)
    assert report['native_add_sites']==90
    (OUT/'user-native-atomics.json').write_text(json.dumps(report,indent=2)+'\n')
if __name__=='__main__':main()
