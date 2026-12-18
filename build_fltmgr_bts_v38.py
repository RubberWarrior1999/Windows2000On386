"""Guarded family-3/UP FLTMGR BTS with full EDX and original faulting code.

Only OR EDX,1 / MOV ECX,EDI (five register-only bytes) are detoured. The
original read, PUSH, indirect CALL, CAS and return PCs are not relocated.
Cold admission replays those nonfaulting register instructions and rejoins the
original CALL path without restoring code or touching the operand.
"""
import json,struct
from pathlib import Path
import direct_386_backend as d
import rewrite_blocks_386 as blocks
from pe_append_raw_v35 import Image

R=d.R;O=R/'installer-v38';START=0x1953c;LOOP=0x19547;PATCH=0x1954a;RESUME=0x1954f;DONE=0x1955b
SOURCE_SHA='a8382b636bc966228000c7c59323903638e005154f02e00f408e64050179a7a9'


def helper(rva,image_size):
    # Before any added stack write, reject an almost exhausted stack page and
    # target overlap with the scratch area/live function frame. ECX and flags
    # may be scratch here: original OR/MOV reproduce their exact CALL state.
    a=['mov ecx,esp','and ecx,0xfff','cmp ecx,64','jb cold_pre',
       'cmp edi,0x80000000','jb cold_pre','cmp edi,0xfffffffc','ja cold_pre',
       'test edi,3','jnz cold_pre',
       'lea ecx,[esp-67]','cmp edi,ecx','jb stack_clear',
       'lea ecx,[esp+32]','cmp edi,ecx','jb cold_pre','stack_clear:',
       'pushfd','cli','pushad','mov ebp,esp','call anchor','anchor: pop ebx','sub ebx,0x12345678',
       'test dword ptr [ebp+32],0x100','jnz cold',
       # Reject this driver's code/data and the page-table self map.
       'lea ecx,[edi+3]','cmp ecx,ebx','jb own_ok',
       f'lea ecx,[ebx+{image_size}]','cmp edi,ecx','jb cold','own_ok:',
       'cmp edi,0xc0000000','jb map_ok','cmp edi,0xc0400000','jb cold','map_ok:',
       'mov edx,edi','shr edx,22','mov eax,[edx*4+0xc0300000]',
       'and eax,0x9f','cmp eax,3','jne cold',
       'mov edx,edi','shr edx,10','and edx,0x3ffffc','mov eax,[edx+0xc0000000]',
       'mov edx,eax','and edx,0x61f','cmp edx,3','jne cold',
       'and eax,0xfffff000','cmp eax,0x2000000','jae cold',
       'cmp eax,0xa0000','jb ram_ok','cmp eax,0x100000','jb cold','ram_ok:',
       # Same UP/ordinary-RAM exclusion of NMI/DMA writers as the existing
       # kernel compatibility backend. No racing reread after the atomic op.
       'mov eax,[edi]','mov edx,eax','or edx,1','lock bts dword ptr [edi],0',
       'mov [ebp+28],eax','mov [ebp+20],edx','mov [ebp+4],eax','mov [ebp+24],edi',
       f'and dword ptr [ebp+32],{(~d.FLAGS)&0xffffffff}','or dword ptr [ebp+32],0x44',
       'popad','popfd','lea esp,[esp+4]',f'jmp {DONE}',
       'cold:','popad','popfd','cold_pre:','or edx,1','mov ecx,edi',f'jmp {RESUME}']
    code=d.asm(';'.join(a),rva)
    anchor=next(i.address for i in d.MD.disasm(code,rva) if i.mnemonic=='pop' and i.op_str=='ebx')
    needle=b'\x81\xeb\x78\x56\x34\x12';assert code.count(needle)==1
    code=code.replace(needle,b'\x81\xeb'+struct.pack('<I',anchor))
    return code,a


def kernel_identities():
    rows=[]
    for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
        path=R/'installer-v34'/name;m=json.loads(path.with_name(name+'.manifest.json').read_text())
        raw=path.read_bytes();assert d.sha(raw)==m['output_sha256'];p=d.pefile.PE(data=raw)
        ex={s.name.decode():s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
        at=ex['InterlockedCompareExchange'];plan=next(x for x in m['direct_privileged_backend']['selected'] if x['rva']==at)
        native=p.get_data(at,12);runtime=d.jump(at,plan['thunk_rva'],plan['patch_size'])+native[plan['patch_size']:]
        variants=[native.hex(),runtime.hex()]
        if native[4]==0xf0:
            alternate=bytearray(native);alternate[4]=0x90;variants.append(alternate.hex())
        assert not any(x.get('module_name')=='fltmgr.sys' for x in m['items']), 'New exact driver identity must be added if a FLTMGR guard exists'
        rows.append(dict(name=name,path=str(path),sha256=d.sha(raw),nt_offset=p.DOS_HEADER.e_lfanew,
            size=p.OPTIONAL_HEADER.SizeOfImage,checksum=p.OPTIONAL_HEADER.CheckSum,timestamp=p.FILE_HEADER.TimeDateStamp,
            cpu_rva=ex['KeNumberProcessors'],cas_rva=at,cas_variants=variants))
    return rows


def selector(p,plan,rva,flag,cpuiat,casiat,kernels):
    a=['pushfd','pushad','cld','call init_pc','init_pc: pop ebx','sub ebx,0x12345678',
       'cmp byte ptr fs:[0x138],3','jne done',f'mov eax,[ebx+{cpuiat}]','test eax,eax','jz done',
       'cmp byte ptr [eax],1','jne done']
    for n,k in enumerate(kernels):
        bad=f'kernel_next{n}';good=f'kernel_code_ok{n}'
        a += [f'mov eax,[ebx+{cpuiat}]',f'sub eax,{k["cpu_rva"]}',
              'cmp eax,0x80000000',f'jb {bad}',f'lea edx,[eax+{k["cas_rva"]}]',f'cmp [ebx+{casiat}],edx',f'jne {bad}',
              'cmp word ptr [eax],0x5a4d',f'jne {bad}',f'cmp dword ptr [eax+0x3c],{k["nt_offset"]}',f'jne {bad}',
              f'cmp dword ptr [eax+{k["nt_offset"]}],0x4550',f'jne {bad}',
              f'cmp dword ptr [eax+{k["nt_offset"]+8}],{k["timestamp"]}',f'jne {bad}',
              f'cmp dword ptr [eax+{k["nt_offset"]+0x50}],{k["size"]}',f'jne {bad}',
              f'cmp dword ptr [eax+{k["nt_offset"]+0x58}],{k["checksum"]}',f'jne {bad}']
        for j,variant in enumerate(k['cas_variants']):
            no=f'kernel_variant{n}_{j}_bad';binary=bytes.fromhex(variant)
            for off in range(0,len(binary),4):
                a += [f'cmp dword ptr [edx+{off}],{int.from_bytes(binary[off:off+4],"little")}',f'jne {no}']
            a += [f'jmp {good}',no+':']
        a += [f'jmp {bad}',good+':','jmp kernel_ok',bad+':']
    a += ['jmp done','kernel_ok:']
    for guard in plan['guards']:a += blocks.check_bytes(guard,'done')
    a += d.restore_instructions(d.jump(PATCH,plan['helper_rva']),PATCH)
    a += [f'mov dword ptr [ebx+{flag}],1','done:','popad','popfd',f'jmp {p.OPTIONAL_HEADER.AddressOfEntryPoint}']
    code=d.asm(';'.join(a),rva);anchor=next(i.address for i in d.MD.disasm(code,rva) if i.mnemonic=='pop' and i.op_str=='ebx')
    needle=b'\x81\xeb\x78\x56\x34\x12';assert code.count(needle)==1
    return code.replace(needle,b'\x81\xeb'+struct.pack('<I',anchor))


def main():
    assert not O.exists(),'Do not overwrite any prior iteration'
    source=Path(json.loads((R/'reports/bit-cas-v37/fltmgr-bts-prototype-tests.json').read_text())['source'])
    raw=source.read_bytes();assert d.sha(raw)==SOURCE_SHA;p=d.pefile.PE(data=raw)
    assert p.OPTIONAL_HEADER.SectionAlignment==p.OPTIONAL_HEADER.FileAlignment==0x20
    assert p.get_data(PATCH,5).hex()=='83ca018bcf'
    forward,prev,direct,fixed,rel=blocks.index_image(p)
    assert not any(PATCH<x<PATCH+5 for x in fixed)
    assert not any(PATCH<x<PATCH+5 for x in direct)
    assert not any(PATCH<=x<PATCH+5 for x in rel)
    assert 0x19553 in rel, 'The original indirect CALL relocation must stay outside the patch'
    def guard(at,size):return dict(rva=at,window_bytes=p.get_data(at,size).hex(),window_size=size,
        original_base=p.OPTIONAL_HEADER.ImageBase,relocations=[x for x in rel if at<=x and x+4<=at+size])
    image=Image(raw);flag=image.reserve(4,4);at=image.start+d.align(len(image.blob),16)
    # Use the final SizeOfImage to exclude self-modifying target aliasing.
    code,asm=helper(at,0x7fffffff);reserved_helper_size=len(code);helper_rva=image.add(code,16)
    imports={x.name.decode():x.address-p.OPTIONAL_HEADER.ImageBase for ds in p.DIRECTORY_ENTRY_IMPORT for x in ds.imports if x.name}
    plan=dict(patch_rva=PATCH,patch_size=5,before=p.get_data(PATCH,5).hex(),helper_rva=helper_rva,
              guards=[guard(START,0x1956c-START)],original_call_rva=0x19551,original_return_rva=0x19557,
              original_read_rva=0x19545,original_push_rva=0x19549,resume_rva=RESUME,success_rva=DONE)
    # The actual function ends at 0x1956C. No partial following function is guarded.
    kernels=kernel_identities();entry=image.start+d.align(len(image.blob),16)
    init=selector(p,plan,entry,flag,imports['KeNumberProcessors'],imports['InterlockedCompareExchange'],kernels)
    assert image.add(init,16)==entry
    # Helper instruction length is invariant for a DWORD displacement. Resolve
    # final image size without changing layout after checksum generation.
    last=image.last;end=image.start+len(image.blob)
    final_size=d.align(last.VirtualAddress+max(d.align(end-last.VirtualAddress,p.OPTIONAL_HEADER.FileAlignment),end-last.VirtualAddress),p.OPTIONAL_HEADER.SectionAlignment)
    code,asm=helper(helper_rva,final_size);assert len(code)==reserved_helper_size
    image.put(helper_rva,code);out=image.finish(entry=entry);q=d.pefile.PE(data=out)
    assert q.OPTIONAL_HEADER.SizeOfImage==final_size
    assert q.get_data(START,0x1956c-START)==p.get_data(START,0x1956c-START)
    assert q.get_data(p.OPTIONAL_HEADER.DATA_DIRECTORY[5].VirtualAddress,p.OPTIONAL_HEADER.DATA_DIRECTORY[5].Size)==p.get_data(p.OPTIONAL_HEADER.DATA_DIRECTORY[5].VirtualAddress,p.OPTIONAL_HEADER.DATA_DIRECTORY[5].Size)
    assert q.get_section_by_rva(PATCH).Characteristics==p.get_section_by_rva(PATCH).Characteristics
    O.mkdir();path=O/'fltmgr.sys';path.write_bytes(out)
    m=dict(status='BUILT_NOT_TESTED',iteration=38,module='fltmgr.sys',source=str(source),source_sha256=SOURCE_SHA,path=str(path),sha256=d.sha(out),
        original_base=p.OPTIONAL_HEADER.ImageBase,image_size=final_size,checksum=q.OPTIONAL_HEADER.CheckSum,
        original_entry_rva=p.OPTIONAL_HEADER.AddressOfEntryPoint,entry_rva=entry,flag_rva=flag,cpu_iat_rva=imports['KeNumberProcessors'],
        cas_iat_rva=imports['InterlockedCompareExchange'],plan=plan,helper_asm=asm,helper_bytes=code.hex(),helper_size=len(code),
        selector_bytes=init.hex(),selector_size=len(init),accepted_kernels=kernels,
        warm_policy='Family 3 / one processor, aligned kernel resident writable ordinary RAM below 32MiB physical; no NMI/DMA writers; pre-admitted stack scratch; interrupts disabled during full-word snapshot and BTS',
        fault_policy='The read/PUSH/CALL/CAS stay at original addresses. Cold route moves only OR EDX,1 and MOV ECX,EDI, both nonfaulting register instructions; original IAT relocation and call return are retained.',
        EDX_policy='Read the complete old DWORD before BTS in the same UP interrupt-disabled critical section; no post-update reread',
        no_runtime_cpuid=True,no_per_operation_cpu_test=True,no_added_operand_access_before_admission=True,
        kernel_module_identity_update_required=False,kernel_reason='Both retained kernels have no FLTMGR-specific #UD module guard; imported kernel CAS remains unchanged',
        runtime_compatibility=['Known exact native and existing boot-detoured kernel CAS forms accepted','486+ and SMP keep original function bytes'],
        limits=['Not transparent to instruction single-stepping or asynchronous debug/NMI observation',
                'Does not promise recovery from corrupted kernel page tables, stale invalid TLB state or kernel-stack corruption',
                'Live 386 paging/loader validation and timing are separate from offline execution'],
        vm_modified=False,iso_modified=False)
    (O/'fltmgr-bts.json').write_text(json.dumps(m,indent=2)+'\n')
    print('Built',path,m['sha256'],'helper',len(code),'selector',len(init),flush=True)


if __name__=='__main__':main()
