"""Refresh unreleased v27 initializers without rerunning static reachability.

Reassemble each selector and require its sole code difference to be CLI->NOP.
Bind new driver checksums to the exact kernel identity alternatives. No guest
or ISO files are modified. This also documents why old attempt tests are void.
"""
import direct_386_backend as d
import json,struct
from datetime import datetime,timezone
O=d.R/'installer-v27'
report=json.loads((O/'direct-drivers.json').read_text());changed={};rows=[]
for row in report['modules']:
    if not row.get('path'):continue
    path=d.Path(row['path']);raw=path.read_bytes();p=d.pefile.PE(data=raw)
    assert d.sha(raw)==row['sha256'] and p.verify_checksum()
    new=d.initializer(row['selected'],row['entry_rva'],cpu_count_iat=row['cpu_count_iat'],resume=row['original_entry_rva'])
    old=p.get_data(row['entry_rva'],len(new));assert old[:4]==bytes.fromhex('9cfa60fc')
    assert new==old[:1]+b'\x90'+old[2:]
    out=bytearray(raw);off=p.get_offset_from_rva(row['entry_rva']);out[off:off+len(new)]=new
    check=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');q=d.pefile.PE(data=bytes(out))
    struct.pack_into('<I',out,check,q.generate_checksum());q=d.pefile.PE(data=bytes(out));assert q.verify_checksum()
    oldsum=row['checksum'];newsum=q.OPTIONAL_HEADER.CheckSum;changed[oldsum]=newsum
    rows.append(dict(module=row['module'],before_sha256=d.sha(raw),after_sha256=d.sha(out),initializer_diff_offset=off+1))
    row.update(sha256=d.sha(out),checksum=newsum,entry_preserves_interrupt_enable=True)
    path.write_bytes(out)
(O/'direct-drivers.json').write_text(json.dumps(report,indent=2)+'\n')
by_sha={r['original_sha256']:r for r in report['modules'] if r.get('path')}
for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
    path=O/name;raw=path.read_bytes();p=d.pefile.PE(data=raw);m=json.loads(path.with_name(name+'.manifest.json').read_text())
    assert d.sha(raw)==m['output_sha256'];out=bytearray(raw)
    dr=m['direct_privileged_backend'];at=p.get_offset_from_rva(dr['initializer_rva'])
    assert out[at:at+4]==bytes.fromhex('9cfa60fc');out[at+1]=0x90
    asm_path=path.with_name(name+'.shim.asm');assembly=asm_path.read_text()
    for old,new in changed.items():
        needle=b'\x81\x7f\x40'+struct.pack('<I',old)
        assert out.count(needle)==1,(name,old,out.count(needle))
        out=out.replace(needle,b'\x81\x7f\x40'+struct.pack('<I',new))
        text=f'cmp dword ptr [edi+0x40],{old}';assert assembly.count(text)==1
        assembly=assembly.replace(text,f'cmp dword ptr [edi+0x40],{new}')
    for x in m['items']:
        if x.get('domain')=='driver' and x['module']['sha256'] in by_sha:
            r=by_sha[x['module']['sha256']];x['module']['compatible_images']=[{k:r[k] for k in ('checksum','image_size','sha256')}]
    check=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    q=d.pefile.PE(data=bytes(out));struct.pack_into('<I',out,check,q.generate_checksum());q=d.pefile.PE(data=bytes(out));assert q.verify_checksum()
    m['output_sha256']=d.sha(out);dr['entry_preserves_interrupt_enable']=True
    if 'boot_animation_patch' in m:
        animation=m['boot_animation_patch'];original=bytearray(out)
        at=p.get_offset_from_rva(animation['call_rva']);original[at:at+5]=bytes.fromhex(animation['original_call'])
        at=p.get_offset_from_rva(animation['thunk_rva']);original[at:at+13]=bytes(13)
        before=d.pefile.PE(data=bytes(original));struct.pack_into('<I',original,check,before.generate_checksum())
        animation['original_kernel_sha256']=d.sha(original)
    path.write_bytes(out);path.with_name(name+'.manifest.json').write_text(json.dumps(m,indent=2)+'\n')
    path.with_name(name+'.shim.bin').write_bytes(q.get_data(m['shim_rva'],m['shim_size']))
    asm_path.write_text(assembly)
    rows.append(dict(module=name,before_sha256=d.sha(raw),after_sha256=d.sha(out)))
(O/'initializer-refresh.json').write_text(json.dumps(dict(utc=datetime.now(timezone.utc).isoformat(),changes=rows,
    reason='Allow native code-page faults at module entry before publishing callbacks; avoid disabling interrupts across a pageable image scan',
    preceding_test_attempts_cancelled=True,vm_modified=False,iso_modified=False),indent=2)+'\n')
print('Refreshed',len(rows),'binaries; fresh tests required')
