"""Replace exact unconditional UP kernel CAS retry loops by native XCHG.

Only two-instruction CMPXCHG [ECX],EDX / JNE self windows qualify. Retain the
existing UP/family-3 boot gate and PTE/COW/ordinary-RAM admission. All failures
restore the original loop before operand access; no memory read follows XCHG.
"""
import json,struct,copy
import direct_386_backend as d
from pe_append_386 import kernel_initializer
R=d.R;O=R/'installer-v34';BASE=R/'installer-v32'

def helper(plan,rva):
    assert plan['window_size']==plan['patch_size']==5 and not plan['relocations']
    assert [x['op'] for x in plan['ir']]==['cmpxchg','jne']
    assert plan['ir'][0]['bytes']=='0fb111' and plan['ir'][1]['args'][0]['value']==plan['rva']
    a=['pushfd','cli','pushad','mov ebp,esp','call anchor','anchor: pop ebx','sub ebx,0x12345678',
       'test dword ptr [ebp+32],0x100','jnz cold','mov edi,[ebp+24]',
       'cmp edi,0x10000','jb cold','cmp edi,0x7fff0000','jb range_ok','cmp edi,0x80000000','jb cold','range_ok:',
       'lea eax,[ebp-4]','lea edx,[edi+4]','cmp edx,eax','jbe scratch_ok','lea eax,[ebp+36]','cmp edi,eax','jb cold','scratch_ok:',
       'cmp edi,0xc0000000','jb no_selfmap','cmp edi,0xc0400000','jb cold','no_selfmap:',
       'mov edx,edi','and edx,0xfff','cmp edx,0xffc','ja cold',
       'mov edx,edi','shr edx,22','mov eax,[edx*4+0xc0300000]','mov edx,eax','and edx,0x9b','cmp edx,3','jne cold',
       'cmp edi,0x80000000','jae pde_ok','test eax,4','jz cold','pde_ok:',
       'mov edx,edi','shr edx,10','and edx,0x3ffffc','mov eax,[edx+0xc0000000]','mov edx,eax','and edx,0x61b','cmp edx,3','jne cold',
       'cmp edi,0x80000000','jae pte_ok','test eax,4','jz cold','pte_ok:',
       'and eax,0xfffff000','cmp eax,0x2000000','jae cold','cmp eax,0xa0000','jb ram_ok','cmp eax,0x100000','jb cold','ram_ok:',
       'mov eax,[ebp+20]','xchg dword ptr [edi],eax','mov [ebp+28],eax',
       f'and dword ptr [ebp+32],{(~d.FLAGS)&0xffffffff}','or dword ptr [ebp+32],0x44',
       'popad','popfd',f'jmp {plan["rva"]+5}','cold:']
    a+=d.restore_instructions(bytes.fromhex(plan['window_bytes']),plan['rva'])+['popad','popfd',f'jmp {plan["rva"]}']
    raw=d.asm(';'.join(a),rva);anchor=next(i for i in d.MD.disasm(raw,rva) if i.mnemonic=='pop' and i.op_str=='ebx').address
    needle=b'\x81\xeb\x78\x56\x34\x12';assert raw.count(needle)==1
    return raw.replace(needle,b'\x81\xeb'+struct.pack('<I',anchor))

def main():
    name='ntoskrnl.exe';old=(BASE/name).read_bytes();m=json.loads((BASE/(name+'.manifest.json')).read_text());assert d.sha(old)==m['output_sha256']
    if (O/name).exists():
        previous=json.loads((O/(name+'.manifest.json')).read_text());assert d.sha((O/name).read_bytes())==previous['output_sha256']
    be=m['direct_privileged_backend'];original_selected=copy.deepcopy(be['selected']);at=m['shim_rva']+m['shim_size'];start=at;tail=bytearray();changed=[]
    def align():
        nonlocal at
        n=(-at)%16;tail.extend(b'\x90'*n);at+=n
    for plan in be['selected']:
        if [x['op'] for x in plan.get('ir',[])]!=['cmpxchg','jne'] or plan['ir'][1]['args'][0]['value']!=plan['rva']:continue
        align();code=helper(plan,at);plan.update(thunk_rva=at,thunk_bytes=code.hex(),native_unconditional_exchange=True)
        changed.append(copy.deepcopy(plan));tail.extend(code);at+=len(code)
    assert len(changed)==103
    align();flags=at;tail.extend(bytes(len(be['selected'])));at+=len(be['selected']);align();entry=at
    source=d.pefile.PE(str(R/'expanded'/name));exports={e.name.decode():e.address for e in source.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    init=kernel_initializer(be['selected'],entry,cpu_count_rva=exports['KeNumberProcessors'],flags_rva=flags);assert init[-1:]==b'\xc3'
    tail.extend(init[:-1]);at+=len(init)-1;code=d.asm('cmp byte ptr [esi+0x18],3',at);tail.extend(code);at+=len(code)
    code=d.jump(at,m['config']['gate']+17);tail.extend(code);at+=len(code);assert at<m['stats_rva']
    p=d.pefile.PE(data=old);off=p.get_offset_from_rva(start);assert not any(old[off:off+len(tail)])
    out=bytearray(old);out[off:off+len(tail)]=tail;gate_off=p.get_offset_from_rva(be['gate_rva']);assert old[gate_off:gate_off+6].hex()==be['gate_bytes']
    gate=d.jump(be['gate_rva'],entry,6);out[gate_off:gate_off+6]=gate
    q=d.pefile.PE(data=bytes(out));co=q.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');struct.pack_into('<I',out,co,q.generate_checksum())
    q=d.pefile.PE(data=bytes(out));assert q.verify_checksum() and q.OPTIONAL_HEADER.SizeOfImage==p.OPTIONAL_HEADER.SizeOfImage
    allowed=[(off,off+len(tail)),(gate_off,gate_off+6),(co,co+4)]
    assert len(out)==len(old) and all(any(lo<=i<hi for lo,hi in allowed) for i,(a,b) in enumerate(zip(old,out)) if a!=b)
    be.update(initializer_rva=entry,flags_rva=flags,gate_bytes=gate.hex(),helper_size=at-be['helper_rva'])
    m.update(shim_size=at-m['shim_rva'],output_sha256=d.sha(out))
    m['v34_native_exchange']=dict(parent_sha256=d.sha(old),selected=changed,allowed_delta_file_ranges=allowed,
        handlers_stats_relocations_and_all_existing_helpers_unchanged=True,driver_binaries_unchanged=True,
        scope='103 exact unconditional two-instruction CAS loops; guarded ordinary RAM, family 3 / UP; original IF and full GPR/flags restoration')
    (O/name).write_bytes(out);(O/(name+'.manifest.json')).write_text(json.dumps(m,indent=2)+'\n');(O/(name+'.shim.bin')).write_bytes(q.get_data(m['shim_rva'],m['shim_size']))
    user=O/'interlocked.json';u=json.loads(user.read_text());u['kernel_changed']=True;u['kernel_native_exchange_sites']=len(changed);u['kernel_sha256']=m['output_sha256'];user.write_text(json.dumps(u,indent=2)+'\n')
    print('Native kernel exchanges',len(changed),'SHA',m['output_sha256'],flush=True)
if __name__=='__main__':main()
