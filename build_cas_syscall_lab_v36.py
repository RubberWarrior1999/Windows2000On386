"""Windows 2000-specific private CAS syscall experiment; never installed.

Adapt the NT4 experiment's CF result channel to the verified W2K thread/frame
and MmAccessFault ABI. Error/unsupported paths in KERNEL32 restore the input
state and execute the original CMPXCHG at its existing #UD address. No SSDT,
IDT, public QSI class or live guest is changed by this script.
"""
import copy, json, struct
from pathlib import Path
import direct_386_backend as d
import build_interlocked_v34 as userbuild
import rewrite_blocks_386 as blocks
from pe_append_raw_v35 import Image, checksum

R=d.R; O=R/'cas-syscall-lab-v36'; MAGIC=0x386ca500
NT=json.loads((R/'installer-v34/interlocked.json').read_text())['ntdll_selection']
QSI_STUB=NT['original_base']+0x89dc; QSI_RETURN=QSI_STUB+11


def kernel(name):
    source=R/'installer-v36'/name;raw=source.read_bytes()
    m=json.loads(source.with_name(name+'.manifest.json').read_text())
    assert d.sha(raw)==m['output_sha256']
    p=d.pefile.PE(data=raw);ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    entry=ex['NtQuerySystemInformation'];prefix=p.get_data(entry,5)
    assert prefix.hex()=='558bec6aff'
    start=d.align(m['shim_rva']+m['shim_size'],16);tail=bytearray()
    def add(code):
        at=start+len(tail);tail.extend(code);return at
    def align():tail.extend(bytes((-len(tail))%16))
    stats=add(bytes(16));align();helper=start+len(tail)
    a=f'''push ebp; mov ebp,esp; pushfd; push ebx; push esi; push edi; sub esp,16;
    call pc; pc: pop ebx; sub ebx,pc;
    mov esi,[ebp+12]; mov edi,[ebp]; cli;
    inc dword ptr [ebx+{stats}];
    cmp byte ptr fs:[0x24],0; jne bad;
    test dword ptr [ebp-4],0x200; jz bad;
    cmp esi,0x10000; jb bad; mov eax,esi; add eax,3; jc bad;
    cmp eax,[ebx+{ex['MmUserProbeAddress']}]; jae bad;
    mov [ebp-20],eax; mov dword ptr [ebp-24],0;
    retry: mov ecx,esi;
    page: mov eax,ecx; shr eax,22; mov edx,[eax*4+0xc0300000];
    test edx,1; jz resolve; test edx,0x98; jnz bad; test edx,4; jz bad;
    mov eax,ecx; shr eax,10; and eax,0x3ffffc; mov eax,[eax+0xc0000000];
    test eax,1; jz resolve; test eax,0x418; jnz bad; test eax,4; jz bad;
    mov [ebp-28],eax; and eax,0xfffff000; cmp eax,0x2000000; jae bad;
    cmp eax,0xa0000; jb rights; cmp eax,0x100000; jb bad;
    rights: test edx,2; jz resolve; test dword ptr [ebp-28],0x200; jnz resolve;
    test dword ptr [ebp-28],2; jz resolve;
    mov eax,ecx; xor eax,[ebp-20]; and eax,0xfffff000; jz commit;
    mov ecx,[ebp-20]; jmp page;
    resolve: inc dword ptr [ebp-24]; cmp dword ptr [ebp-24],6; ja bad;
    inc dword ptr [ebx+{stats+4}];
    push edi; push 1; push ecx; push 1; sti; call {m['cow_native_mm_rva']}; cli;
    test eax,eax; js failed; jmp retry;
    commit: mov eax,[esi]; cmp [ebp+20],eax; jne unchanged;
    mov edx,[ebp+16]; mov [esi],edx; jmp success;
    unchanged: mov [esi],eax;
    success: and dword ptr [edi+0x70],0xfffffffe; jmp done;
    bad: mov eax,0xc0000005;
    failed: inc dword ptr [ebx+{stats+8}]; or dword ptr [edi+0x70],1;
    done: add esp,16; pop edi; pop esi; pop ebx; popfd; pop ebp; ret 16'''
    code=d.asm(a,helper);assert add(code)==helper
    align();gate=start+len(tail)
    ga=f'''pushfd; pushad; cmp dword ptr [esp+40],{MAGIC}; jne native;
    cmp byte ptr fs:[0x138],3; jne native;
    mov ecx,fs:[0x124]; cmp byte ptr [ecx+0x134],1; jne native;
    mov edx,[ecx+0x128]; cmp edx,[esp+8]; jne native;
    cmp word ptr [edx+0x6c],0x1b; jne native;
    test dword ptr [edx+0x70],0x20000; jnz native;
    cmp dword ptr [edx+0x68],{QSI_RETURN}; jne native;
    call gp; gp: pop ebx; sub ebx,gp;
    cmp byte ptr [ebx+{ex['KeNumberProcessors']}],1; jne native;
    popad; popfd; jmp {helper};
    native: popad; popfd; push ebp; mov ebp,esp; push -1; jmp {entry+5}'''
    gcode=d.asm(ga,gate);assert add(gcode)==gate
    assert start+len(tail)<m['stats_rva']
    off=p.get_offset_from_rva(start);assert not any(raw[off:off+len(tail)])
    result=bytearray(raw);result[off:off+len(tail)]=tail
    hook=p.get_offset_from_rva(entry);result[hook:hook+5]=d.jump(entry,gate)
    co=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');struct.pack_into('<I',result,co,checksum(bytes(result)))
    allowed=[(off,off+len(tail)),(hook,hook+5),(co,co+4)]
    assert all(any(lo<=n<hi for lo,hi in allowed) for n,(a,b) in enumerate(zip(raw,result)) if a!=b)
    q=d.pefile.PE(data=bytes(result),fast_load=True);assert q.verify_checksum()
    path=O/name;path.write_bytes(result)
    return dict(name=name,path=str(path),source=str(source),source_sha256=d.sha(raw),sha256=d.sha(result),
                qsi_entry_rva=entry,qsi_native_rva=entry+5,gate_rva=gate,gate_size=len(gcode),gate_asm=ga,
                helper_rva=helper,helper_size=len(code),helper_asm=a,stats_rva=stats,
                memory_manager_rva=m['cow_native_mm_rva'],exports=ex,allowed_delta_file_ranges=allowed,
                previous_mode_offset=0x134,trapframe_offset=0x128,trap_eflags_offset=0x70,
                unchanged_ssdt_and_idt=True,original_public_prefix=prefix.hex())


def user(filename):
    source=R/'installer-v34/user'/filename;raw=source.read_bytes();p=d.pefile.PE(data=raw);image=Image(raw)
    base=p.OPTIONAL_HEADER.ImageBase;at=0xb5fc;size=19
    original=p.get_data(at,size)
    assert original.hex() in ('8b4c24048b5424088b44240cf00fb111c20c00','8b4c24048b5424088b44240c900fb111c20c00')
    _,_,direct,fixed,_=blocks.index_image(p)
    assert not any(at<t<at+8 for t in fixed)
    assert not any(at<t<at+8 and any(not at<=src<at+8 for src in origins) for t,origins in direct.items())
    query=image.import_pointer('ntdll.dll','NtQuerySystemInformation')
    protect=image.import_pointer('ntdll.dll','NtProtectVirtualMemory')
    native=image.start+d.align(len(image.blob),16)
    assert image.add(original[:8]+d.jump(native+8,at+8),16)==native
    helper=image.start+d.align(len(image.blob),16)
    a=f'''pushfd; pushad; mov ebp,esp;
    test dword ptr [ebp+32],0x100; jnz slow;
    call anchor; anchor: pop ebx; sub ebx,anchor;
    push dword ptr [ebp+48]; push dword ptr [ebp+44]; push dword ptr [ebp+40]; push {MAGIC};
    stc; call dword ptr [ebx+{query}]; jc slow;
    mov [ebp+28],eax;
    mov ecx,[ebp+40]; mov [ebp+24],ecx;
    mov ecx,[ebp+44]; mov [ebp+20],ecx;
    mov ecx,[ebp+48]; cmp ecx,eax; pushfd; pop ecx;
    and ecx,{d.FLAGS}; and dword ptr [ebp+32],{(~d.FLAGS)&0xffffffff}; or [ebp+32],ecx;
    popad; popfd; ret 12;
    slow: popad; popfd; jmp {native}'''
    code=d.asm(a,helper)
    anchor=next(i for i in d.MD.disasm(code,helper) if i.mnemonic=='pop' and i.op_str=='ebx').address
    needle=b'\x81\xeb'+struct.pack('<I',anchor)
    assert code.count(needle)==1
    # SUB anchor is an RVA, not an absolute VA; no relocation is introduced.
    assert image.add(code,16)==helper
    assert not any(i.mnemonic.removeprefix('lock ') in ('cli','sti','cmpxchg','xadd','cpuid') for i in d.MD.disasm(code,helper))
    plan=userbuild.original_guard(p,at,size)
    replacement=d.jump(at,helper,8)+original[8:]
    alternative=bytearray(original);alternative[12]=0x90 if original[12]==0xf0 else 0xf0
    stub=d.pefile.PE(NT['path']).get_data(0x89dc,14)
    assert stub.hex()=='b8970000008d542404cd2ec21000'
    plan.update(kind='cas_syscall_function',replacement_bytes=replacement.hex(),alternative_window_bytes=alternative.hex(),
                import_guards=[dict(iat_rva=query,pointer=QSI_STUB,implementation_bytes=stub.hex(),alternative_bytes=stub.hex())])
    plan['patches']=[dict(rva=at,before=original[:8].hex(),after=replacement[:8].hex())]
    state=image.reserve(4,4);status=image.reserve(4,4);flags=image.reserve(1,4)
    entry=image.start+d.align(len(image.blob),16)
    init,_=userbuild.selector(p,[plan],entry,state,status,flags,NT,iat=protect,resume=p.OPTIONAL_HEADER.AddressOfEntryPoint)
    assert image.add(init,16)==entry
    result=image.finish(entry=entry);q=d.pefile.PE(data=result)
    assert q.get_data(at,size)==original,'Only the family-3 process initializer may alter the original API bytes'
    path=O/'user'/filename;path.write_bytes(result)
    return dict(module='kernel32.dll',path=str(path),source=str(source),source_sha256=d.sha(raw),sha256=d.sha(result),
                original_base=base,entry_rva=entry,resume_entry_rva=p.OPTIONAL_HEADER.AddressOfEntryPoint,
                state_rva=state,status_rva=status,flags_rva=flags,ntprotect_iat=protect,query_iat=query,
                helper_rva=helper,helper_size=len(code),helper_asm=a,native_rva=native,selected=[plan],
                original_cas_rva=at,original_lock_slot_rva=at+12,
                error_policy='Restore all input GPRs/EFLAGS/SP, then original KERNEL32 CMPXCHG; never interpret old EAX as NTSTATUS')


def main():
    assert not O.exists(),'Never overwrite an existing laboratory'
    O.mkdir();(O/'user').mkdir()
    kernels=[kernel(n) for n in ('ntoskrnl.exe','ntkrnlmp.exe')]
    users=[user(n) for n in ('kernel32.dll','up-kernel32.dll')]
    m=dict(status='BUILT_NOT_TESTED',prototype_only=True,private_class=hex(MAGIC),
           query_stub=QSI_STUB,query_return=QSI_RETURN,ntdll_selection=NT,kernels=kernels,modules=users,
           protocol='EAX=full old 32-bit value and saved user CF=0; on error EAX=NTSTATUS and CF=1',
           policy='Process-selected 386/UP wrapper; 486+ API bytes stay native; family-3 kernel gate verifies genuine user syscall frame',
           inherited_nt4_design=str(R.parent/'nt4-386-audit/cas_syscall_lab.py'),
           differences_from_nt4=['W2K PreviousMode 0x134 instead of 0x137','W2K syscall 0x97 and exact NTDLL return PC',
             'MmAccessFault(1,VA,UserMode,TrapFrame)','Errors return to existing #UD instead of RtlRaiseStatus',
             'CPU selection once in process initializer; no CPU test per user call',
             'Reject noncacheable/prototype/large/supervisor/non-RAM pages; revalidate after every page resolution'],
           not_claimed=['Identical internal debug PCs or single-step traces','NMI/DMA/shared-device atomicity',
                        'Live paging/COW integration','Speed improvement without real 386 benchmark'],
           installed=False,vm_modified=False,iso_generated=False)
    (O/'manifest.json').write_text(json.dumps(m,indent=2)+'\n')
    print('Built isolated W2K CAS syscall prototype; release/VM unchanged',flush=True)


if __name__=='__main__':main()
