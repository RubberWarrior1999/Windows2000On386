"""Validated indirect CAS bit-clear with an admitted stack-local comparator.

The original PUSH/store/CALL/CMP addresses remain available on every cold path.
The hot path requires both ordinary target RAM and same-page live stack storage.
"""
import json,struct
from pathlib import Path
import direct_386_backend as d
import rewrite_blocks_386 as b
from pe_append_raw_v35 import Image
import build_fltmgr_bts_v38 as v38
import build_fltmgr_native_v39 as v39

R=d.R;O=R/'installer-v40';LOOP=0xfc65;PATCH=0xfc68;RESUME=0xfc6d;CALL=0xfc70;DONE=0xfc77


def helper(rva,image_size,casiat):
    _,a=v38.helper(rva,image_size)
    pos=a.index('test dword ptr [ebp+32],0x100')
    a[pos:pos]=[
        # The recovered CFG binds ESI to CAS. Independently verify the live
        # register too; an unusual entry/changed IAT must retain original code.
        f'mov eax,[ebx+{casiat}]','cmp [ebp+4],eax','jne cold',
        'mov esi,[ebp+8]','lea esi,[esi+8]',
        # PUSHAD saved ESP is the value after PUSHFD; recover original ESP.
        'mov edx,[ebp+12]','add edx,4','lea ecx,[edx+4]','cmp esi,ecx','jb cold',
        'mov ecx,esi','xor ecx,edx','and ecx,0xfffff000','jnz cold',
        'test esi,3','jnz cold','cmp esi,edi','je cold',
        # Same-page original PUSH succeeded, yet explicitly retain ordinary
        # RAM/PTE admission rather than assuming a legitimate kernel stack.
        'mov edx,esi','shr edx,22','mov eax,[edx*4+0xc0300000]','and eax,0x9f','cmp eax,3','jne cold',
        'mov edx,esi','shr edx,10','and edx,0x3ffffc','mov eax,[edx+0xc0000000]',
        'mov edx,eax','and edx,0x61f','cmp edx,3','jne cold',
        'and eax,0xfffff000','cmp eax,0x2000000','jae cold',
        'cmp eax,0xa0000','jb stack_ram_ok','cmp eax,0x100000','jb cold','stack_ram_ok:',
        # POPAD deliberately discards its saved-ESP slot. Original ESP was
        # already consumed above, so this slot can hold the stack PFN safely.
        'mov [ebp+12],eax']
    # Reject any target alias of the comparator/scratch stack physical page,
    # even if its virtual address is completely different.
    target_frame=max(n for n,s in enumerate(a) if s=='and eax,0xfffff000')
    a[target_frame+1:target_frame+1]=['cmp eax,[ebp+12]','je cold']
    start=a.index('mov eax,[edi]');end=a.index(f'and dword ptr [ebp+32],{(~d.FLAGS)&0xffffffff}')
    a[start:end]=['mov eax,[edi]','mov edx,eax','and edx,0xfffffffd',
        'mov [esi],eax','lock btr dword ptr [edi],1',
        'mov [ebp+28],eax','mov [ebp+20],edx','mov [ebp+24],edi']
    a[a.index('lea esp,[esp+4]')+1]=f'jmp {DONE}'
    cold=a.index('cold_pre:');a[cold+1:]=['and edx,0xfffffffd','mov ecx,edi',f'jmp {RESUME}']
    code=d.asm(';'.join(a),rva);anchor=next(i.address for i in d.MD.disasm(code,rva) if i.mnemonic=='pop' and i.op_str=='ebx')
    code=code.replace(b'\x81\xeb\x78\x56\x34\x12',b'\x81\xeb'+struct.pack('<I',anchor))
    return code,a


def main():
    assert not O.exists(),'Do not overwrite any release'
    parent=json.loads((R/'installer-v39/fltmgr-native.json').read_text());source=Path(parent['path']);raw=source.read_bytes()
    assert d.sha(raw)==parent['sha256'];p=d.pefile.PE(data=raw);fw,prev,direct,fixed,rel=b.index_image(p)
    expected=['mov edx, eax','push eax','and edx, 0xfffffffd','mov ecx, edi','mov dword ptr [ebp + 8], eax',
              'call esi','cmp dword ptr [ebp + 8], eax','jne 0xfc65']
    ins=list(d.MD.disasm(p.get_data(LOOP,DONE-LOOP),LOOP));assert [i.mnemonic+' '+i.op_str for i in ins]==expected
    assert p.get_data(PATCH,5).hex()=='83e2fd8bcf'
    assert not any(PATCH<x<RESUME for x in set(direct)|fixed)
    assert not any(PATCH<=x<RESUME for x in rel)
    evidence=json.loads((R/'reports/indirect-cas-v40/targets.json').read_text())
    target=next(x for x in evidence['sites_reviewed'] if x['module']=='fltmgr.sys' and x['rva']==CALL)
    assert target['analysis']['target_is_single_CAS_import'] and not target['analysis']['unmodeled_edges']
    def guard(at,n):return dict(rva=at,window_size=n,window_bytes=p.get_data(at,n).hex(),original_base=p.OPTIONAL_HEADER.ImageBase,
        relocations=[r for r in rel if at<=r and r+4<=at+n])
    image=Image(raw);flag=image.reserve(4,4);at=image.start+d.align(len(image.blob),16)
    code,_=helper(at,0x7fffffff,parent['cas_iat_rva']);hr=image.add(code,16)
    plan=dict(loop_rva=LOOP,patch_rva=PATCH,patch_size=5,before=p.get_data(PATCH,5).hex(),helper_rva=hr,helper_size=len(code),flag_rva=flag,
        original_push_rva=0xfc67,original_store_rva=RESUME,original_call_rva=CALL,resume_rva=RESUME,success_rva=DONE,
        operation='btr',argument=1,pointer='edi',comparator='stack_ebp_plus_8',
        guards=[guard(LOOP,DONE-LOOP),guard(0xfc44,6),guard(0xfc62,3)],
        replay=['and edx,0xfffffffd','mov ecx,edi'],instructions=expected)
    entry=image.start+d.align(len(image.blob),16)
    init=v39.selector(p,[plan],entry,parent['cpu_iat_rva'],parent['cas_iat_rva'],parent['accepted_kernels']);assert image.add(init,16)==entry
    end=image.start+len(image.blob);last=image.last
    size=d.align(last.VirtualAddress+max(d.align(end-last.VirtualAddress,p.OPTIONAL_HEADER.FileAlignment),end-last.VirtualAddress),p.OPTIONAL_HEADER.SectionAlignment)
    code,assembly=helper(hr,size,parent['cas_iat_rva']);assert len(code)==plan['helper_size'];image.put(hr,code)
    plan.update(helper_bytes=code.hex(),helper_asm=assembly)
    retained=[]
    for old in parent['plans']:
        data,asm=v39.helper(old,old['helper_rva'],size);assert len(data)==old['helper_size']
        image.patches.append((old['helper_rva'],data));retained.append(dict(old,helper_bytes=data.hex(),helper_asm=asm))
    meta38=json.loads(Path(parent['retained_v38_manifest']).read_text());data38,_=v38.helper(meta38['plan']['helper_rva'],size)
    image.patches.append((meta38['plan']['helper_rva'],data38))
    out=image.finish(entry=entry);q=d.pefile.PE(data=out);assert q.OPTIONAL_HEADER.SizeOfImage==size
    directory=p.OPTIONAL_HEADER.DATA_DIRECTORY[5];assert q.get_data(directory.VirtualAddress,directory.Size)==p.get_data(directory.VirtualAddress,directory.Size)
    for old in retained+[plan]:assert q.get_data(old['loop_rva'],old['success_rva']-old['loop_rva'])==p.get_data(old['loop_rva'],old['success_rva']-old['loop_rva'])
    O.mkdir();path=O/'fltmgr.sys';path.write_bytes(out)
    manifest=dict(iteration=40,status='BUILT_NOT_TESTED',source=str(source),source_sha256=d.sha(raw),path=str(path),sha256=d.sha(out),
        original_base=p.OPTIONAL_HEADER.ImageBase,image_size=size,checksum=q.OPTIONAL_HEADER.CheckSum,
        entry_rva=entry,original_entry_rva=p.OPTIONAL_HEADER.AddressOfEntryPoint,selector_size=len(init),
        plan=plan,plans=retained+[plan],retained_v39_manifest=str(R/'installer-v39/fltmgr-native.json'),
        retained_v38_manifest=parent['retained_v38_manifest'],retained_v38_original_entry_rva=parent['retained_v38_original_entry_rva'],
        retained_v38_helper_bytes=data38.hex(),cpu_iat_rva=parent['cpu_iat_rva'],cas_iat_rva=parent['cas_iat_rva'],accepted_kernels=parent['accepted_kernels'],
        limits=parent['limits'],vm_modified=False,iso_modified=False,live_boot_tested=False,
        stack_policy='Comparator must be DWORD aligned, above the original pushed comparand, in the same writable ordinary-RAM stack page, distinct from target',
        physical_alias_policy='Reject target PFN equal to the admitted stack/comparator PFN, regardless of virtual addresses',
        indirect_target_policy='Exact recovered CFG plus per-operation comparison of original ESI with the guarded module CAS import',
        fault_policy='Cold route restores original state and replays only register instructions; original store, PUSH, CALL and return PCs retained',
        source_guard_policy='Exact loop, original target read and relocated CAS-pointer load; known kernel headers/imports/code; no new relocations')
    (O/'fltmgr-indirect.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print('Built FLTMGR indirect BTR site',hex(CALL),manifest['sha256'],flush=True)


if __name__=='__main__':main()
