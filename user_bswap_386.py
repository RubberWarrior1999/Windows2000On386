"""Select direct shared NTDLL ByteSwap routines once per process.

No kernel-only instructions in the user selector. A stack-aligned AC-flag probe
distinguishes 386 from 486+ without executing CPUID on the 386. NtProtectVirtual-
Memory makes a private writable copy of the exact code page and restores its
original protection. Other user-mode compatibility instructions retain #UD.
"""
import struct,json
import direct_386_backend as d
from pe_append_386 import Image

def wrapper(p,rva,state,mode,status,plans,ntprotect,hook,prefix):
    a=['pushfd','pushad','mov ebp,esp','call anchor','anchor: pop ebx','sub ebx,0x12345678',
       'mov eax,1',f'xchg eax,[ebx+{state}]','test eax,eax','jnz done',
       'and esp,0xfffffffc','sub esp,32','mov edi,esp','cld',
       'pushfd','pop eax','mov ecx,eax','xor eax,0x40000','push eax','popfd',
       'pushfd','pop eax','push ecx','popfd','xor eax,ecx','test eax,0x40000','jnz native',
       f'mov dword ptr [ebx+{mode}],3']
    pages={x['rva']&~4095 for x in plans}
    def protect(protection,oldptr):
        return [f'lea eax,[edi+{oldptr}]','push eax',f'push {protection}','lea eax,[edi+4]','push eax','push edi','push -1',
                f'lea eax,[ebx+{ntprotect}]','call eax']
    for n,page in enumerate(sorted(pages)):
        a += [f'lea eax,[ebx+{page}]','mov [edi],eax','mov dword ptr [edi+4],4096']
        a += protect('0x40',8)+[f'mov [ebx+{status}],eax','test eax,eax',f'js page_done{n}']
        active=[x for x in plans if x['rva']&~4095==page]
        for j,x in enumerate(active):
            skip=f'function_skip{n}_{j}'
            a += [f'mov dword ptr [edi+{16+j*4}],0']
            # Exact whole exported functions; no relocated bytes in these windows.
            raw=bytes.fromhex(x['window_bytes']);off=0
            while off<len(raw):
                width=4 if len(raw)-off>=4 else 2 if len(raw)-off>=2 else 1
                a += [f'cmp { {1:"byte",2:"word",4:"dword"}[width] } ptr [ebx+{x["rva"]+off}],{int.from_bytes(raw[off:off+width],"little")}',f'jne {skip}'];off+=width
            a += d.restore_instructions(d.jump(x['rva'],x['thunk_rva'],x['window_size']),x['rva'])+[f'mov dword ptr [edi+{16+j*4}],1',skip+':']
        a += protect('dword ptr [edi+8]',12)+[f'mov [ebx+{status}],eax','test eax,eax',f'jns page_done{n}']
        # A failed protection restore rolls back code changes before one retry.
        for j,x in enumerate(active):
            skip=f'rollback_skip{n}_{j}'
            a += [f'cmp dword ptr [edi+{16+j*4}],0',f'je {skip}']+d.restore_instructions(bytes.fromhex(x['window_bytes']),x['rva'])+[skip+':']
        a += protect('dword ptr [edi+8]',12)+[f'mov [ebx+{status}],eax',f'page_done{n}:']
    a += ['jmp done','native:',f'mov dword ptr [ebx+{mode}],4','done:','mov esp,ebp','popad','popfd']
    binary=d.asm(';'.join(a),rva)
    decoded=list(d.MD.disasm(binary,rva));anchor=next(i for i in decoded if i.mnemonic=='pop' and i.op_str=='ebx').address
    probe=next(i for i in decoded if i.mnemonic=='xor' and i.op_str=='eax, 0x40000')
    after=next(i for i in decoded if i.address>probe.address and i.mnemonic=='popfd').address+1
    needle=b'\x81\xeb\x78\x56\x34\x12';assert binary.count(needle)==1
    binary=binary.replace(needle,b'\x81\xeb'+struct.pack('<I',anchor))
    binary+=prefix+d.jump(rva+len(binary)+len(prefix),hook+len(prefix))
    return binary,after

def build_ntdll(out):
    original=d.R/'expanded/ntdll.dll';raw=original.read_bytes();image=Image(raw);p=image.p
    exports={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    at=image.start+d.align(len(image.blob),16);code,plans=d.kernel_byte_swap_functions(p,at);assert image.add(code,16)==at
    state=image.reserve(4,4);mode=image.reserve(4,4);status=image.reserve(4,4)
    hook=exports['LdrInitializeThunk'];prefix=p.get_data(hook,8)
    assert prefix==bytes.fromhex('8d44241089442404'),'Review the exact process initialization prologue'
    assert not any(hook<=e.rva<hook+8 for b in p.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type)
    entry=image.start+d.align(len(image.blob),16)
    code,probe=wrapper(p,entry,state,mode,status,plans,exports['NtProtectVirtualMemory'],hook,prefix)
    assert image.add(code,16)==entry
    image.patches.append((hook,d.jump(hook,entry,len(prefix))))
    binary=image.finish();q=d.pefile.PE(data=binary)
    target=out/'ntdll.dll';target.write_bytes(binary)
    report=dict(module='ntdll.dll',source=str(original),original_sha256=d.sha(raw),sha256=d.sha(binary),path=str(target),
                hook_rva=hook,original_prefix=prefix.hex(),selector_rva=entry,probe_after_popfd_rva=probe,
                state_rva=state,mode_rva=mode,status_rva=status,ntprotect_rva=exports['NtProtectVirtualMemory'],
                selected=plans,original_base=p.OPTIONAL_HEADER.ImageBase,image_size=q.OPTIONAL_HEADER.SizeOfImage,
                selector='Once per process: 386 AC-bit probe; no CPUID or per-operation CPU test',
                scope='Three BSWAP instructions in the two shared NTDLL exported routines; runtime call frequency was not measured',
                other_user_instructions_unchanged=True,vm_modified=False,iso_modified=False)
    (out/'user-bswap.json').write_text(json.dumps(report,indent=2)+'\n');return report
