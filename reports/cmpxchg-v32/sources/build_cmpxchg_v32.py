"""Add the final validated UP CMPXCHG detour without rebuilding v31 handlers.

Reuse all exact v31 binaries. The UP delta is restricted to its checksum, boot
selector branch and unused resident padding. Native #UD/#PF code, old helpers,
stats, relocations, image size and all original instruction RVAs stay identical.
"""
import json,copy,struct,shutil
from pathlib import Path
import direct_386_backend as d
import rewrite_blocks_386 as b
from pe_append_386 import kernel_initializer
R=d.R;BASE=R/'installer-v31';OUT=R/'installer-v32'

def main():
    assert not OUT.exists();OUT.mkdir();(OUT/'drivers').mkdir()
    drivers=json.loads((BASE/'direct-drivers.json').read_text());drivers['iteration']=32
    for row in drivers['modules']:
        if not row.get('path'):continue
        src=Path(row['path']);assert d.sha(src.read_bytes())==row['sha256'];target=OUT/'drivers'/src.name
        shutil.copyfile(src,target);row['path']=str(target)
    (OUT/'direct-drivers.json').write_text(json.dumps(drivers,indent=2)+'\n')
    user=json.loads((BASE/'user-bswap.json').read_text());assert d.sha((BASE/'ntdll.dll').read_bytes())==user['sha256']
    shutil.copyfile(BASE/'ntdll.dll',OUT/'ntdll.dll');user['path']=str(OUT/'ntdll.dll');(OUT/'user-bswap.json').write_text(json.dumps(user,indent=2)+'\n')
    name='ntkrnlmp.exe'
    for suffix in ('','.manifest.json','.shim.asm','.shim.bin'):shutil.copyfile(BASE/(name+suffix),OUT/(name+suffix))
    name='ntoskrnl.exe';old=(BASE/name).read_bytes();m=json.loads((BASE/(name+'.manifest.json')).read_text());assert d.sha(old)==m['output_sha256']
    source=(R/'expanded'/name).read_bytes();assert d.sha(source)==m['config']['sha'];p=d.pefile.PE(data=source);current=d.pefile.PE(data=old)
    backend=m['direct_privileged_backend'];site=next(x for x in m['items'] if x.get('domain','kernel')=='kernel' and x['rva']==0xde000)
    assert site['op']=='cmpxchg' and site['bytes']=='0fb111'
    forbidden=[(x['rva'],x['rva']+x.get('patch_size',x['window_size'])) for x in backend['selected']]
    plans,pending=b.plan_bswaps(p,[site],forbidden);assert len(plans)==1 and not pending
    plan=plans[0];assert plan['rva']==0xde000 and plan['patch_size']==6 and plan['optimized_instruction_rvas']==[0xde000]
    old_end=m['shim_rva']+m['shim_size'];cursor=d.align(old_end,16);tail=bytearray(b'\x90'*(cursor-old_end))
    code=b.compile_block(plan,cursor);plan.update(thunk_rva=cursor,thunk_bytes=code.hex());tail+=code;cursor+=len(code)
    padding=(-cursor)%16;tail+=b'\x90'*padding;cursor+=padding
    selected=copy.deepcopy(backend['selected'])+[plan];flags=cursor;tail+=bytes(len(selected));cursor+=len(selected)
    padding=(-cursor)%16;tail+=b'\x90'*padding;cursor+=padding;entry=cursor
    exports={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    init=kernel_initializer(selected,entry,cpu_count_rva=exports['KeNumberProcessors'],flags_rva=flags);assert init[-1:]==b'\xc3'
    tail+=init[:-1];cursor+=len(init)-1
    preserve=d.asm('cmp byte ptr [esi+0x18],3',cursor);tail+=preserve;cursor+=len(preserve)
    jump=d.jump(cursor,m['config']['gate']+17);tail+=jump;cursor+=len(jump)
    assert cursor<m['stats_rva'],'Resident reserve exhausted'
    tail_offset=current.get_offset_from_rva(old_end);assert not any(old[tail_offset:tail_offset+len(tail)])
    out=bytearray(old);out[tail_offset:tail_offset+len(tail)]=tail
    gate_offset=current.get_offset_from_rva(backend['gate_rva']);assert old[gate_offset:gate_offset+6].hex()==backend['gate_bytes']
    gate=d.jump(backend['gate_rva'],entry,6);out[gate_offset:gate_offset+6]=gate
    q=d.pefile.PE(data=bytes(out),fast_load=True);checksum_offset=q.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');struct.pack_into('<I',out,checksum_offset,q.generate_checksum())
    q=d.pefile.PE(data=bytes(out));assert q.verify_checksum() and q.OPTIONAL_HEADER.SizeOfImage==current.OPTIONAL_HEADER.SizeOfImage
    allowed=[(checksum_offset,checksum_offset+4),(gate_offset,gate_offset+6),(tail_offset,tail_offset+len(tail))]
    changed=[i for i,(a,c) in enumerate(zip(old,out)) if a!=c]
    assert len(out)==len(old) and all(any(lo<=i<hi for lo,hi in allowed) for i in changed)
    backend.update(selected=selected,excluded=[x for x in backend['excluded'] if x['rva']!=0xde000],initializer_rva=entry,flags_rva=flags,
                   gate_bytes=gate.hex(),helper_size=cursor-backend['helper_rva'])
    m.update(shim_size=cursor-m['shim_rva'],output_sha256=d.sha(bytes(out)))
    m['v32_cmpxchg_completion']=dict(parent_sha256=d.sha(old),source_original_sha256=d.sha(source),site_rva=0xde000,new_plan=plan,
       old_shim_end_rva=old_end,new_shim_end_rva=cursor,allowed_delta_file_ranges=allowed,changed_bytes=len(changed),
       exception_handlers_and_existing_helpers_unchanged=True,stats_and_relocations_unchanged=True,reason='Support read-only CMP/TEST memory operands following a direct CMPXCHG')
    (OUT/name).write_bytes(out);(OUT/(name+'.manifest.json')).write_text(json.dumps(m,indent=2)+'\n')
    shutil.copyfile(BASE/(name+'.shim.asm'),OUT/(name+'.shim.asm'))
    (OUT/(name+'.shim.bin')).write_bytes(q.get_data(m['shim_rva'],m['shim_size']))
    (OUT/'cmpxchg-new-helper.disasm.txt').write_text('\n'.join(f'{i.address:08x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}' for i in d.MD.disasm(code,plan['thunk_rva']))+'\n')
    print('UP added',hex(site['rva']),'helper',hex(plan['thunk_rva']),'remaining CMPXCHG',len(backend['excluded']),'SHA256',m['output_sha256'],flush=True)
if __name__=='__main__':main()
