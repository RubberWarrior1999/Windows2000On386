"""Use native 386 ADD in two proven dead-result XADD direct paths.

Preserve the existing admission/cold-fault route and every code RVA. This is a
separate experimental copy of v27. No VM/ISO modification or blind XADD rewrite.
"""
from pathlib import Path
from datetime import datetime,timezone
import json,copy,struct,shutil
import direct_386_backend as d
R=d.R;OLD=R/'installer-v27';OUT=R/'installer-v28'

def proof(p,x):
    if x['op']!='xadd' or 'memory' not in x:return None
    at=x['rva']+x['size'];ins=list(d.MD.disasm(p.get_data(at,16),at))
    if not ins:return None
    i=ins[0];s=x['source_register']
    if not (i.mnemonic=='mov' and len(i.operands)==2 and i.operands[0].type==d.X86_OP_REG and i.reg_name(i.operands[0].reg)==s):return None
    rhs=i.operands[1]
    # A full register overwrite, no partial alias/readback and no memory fault.
    if rhs.type==d.X86_OP_REG:
        if rhs.size!=4 or i.reg_name(rhs.reg) not in d.SAVED or i.reg_name(rhs.reg)==s:return None
    elif rhs.type!=d.X86_OP_IMM:return None
    if i.operands[0].size!=4:return None
    if i.address+i.size>x['rva']+x['window_size']:return None
    if (x['rva']&~4095)!=((i.address+i.size-1)&~4095):return None
    return dict(source_register=s,kill_rva=i.address,end_rva=i.address+i.size,
                kill_bytes=i.bytes.hex(),kill_asm=i.mnemonic+' '+i.op_str,
                guarded_bytes=x['window_bytes'],reason='Immediate full MOV overwrite without a source read, branch, or memory access')

def build():
    assert not OUT.exists();OUT.mkdir();(OUT/'drivers').mkdir()
    report=copy.deepcopy(json.loads((OLD/'direct-drivers.json').read_text()));changes=[];identities={}
    for row in report['modules']:
        if not row.get('path'):continue
        old_path=Path(row['path']);raw=old_path.read_bytes();assert d.sha(raw)==row['sha256']
        p=d.pefile.PE(data=raw);changed=bytearray(raw);applied=[]
        for x in row['selected']:
            evidence=proof(p,x)
            if not evidence:continue
            original=bytes.fromhex(x['thunk_bytes']);assert p.get_data(x['thunk_rva'],len(original))==original
            x['native_add_dead_result']=evidence
            new=d.thunk(x,x['thunk_rva']);assert len(new)<=len(original)
            offset=p.get_offset_from_rva(x['thunk_rva']);changed[offset:offset+len(original)]=new.ljust(len(original),b'\x90')
            x['thunk_bytes']=new.hex();applied.append(dict(rva=hex(x['rva']),proof=evidence,old_thunk_sha256=d.sha(original),new_thunk_sha256=d.sha(new)))
        if applied:
            q=d.pefile.PE(data=bytes(changed));offset=q.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
            struct.pack_into('<I',changed,offset,q.generate_checksum());q=d.pefile.PE(data=bytes(changed));assert q.verify_checksum()
            identities[row['original_sha256']]=dict(before_checksum=row['checksum'],checksum=q.OPTIONAL_HEADER.CheckSum,
                                                  image_size=q.OPTIONAL_HEADER.SizeOfImage,sha256=d.sha(changed))
            changes.append(dict(module=row['module'],before_sha256=d.sha(raw),sha256=d.sha(changed),sites=applied))
            row.update(checksum=q.OPTIONAL_HEADER.CheckSum,sha256=d.sha(changed))
        target=OUT/'drivers'/old_path.name;target.write_bytes(changed);row['path']=str(target)
    report['iteration']=28;report['native_add_pilot']=changes
    (OUT/'direct-drivers.json').write_text(json.dumps(report,indent=2)+'\n')
    kernels=[]
    for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
        raw=(OLD/name).read_bytes();m=json.loads((OLD/(name+'.manifest.json')).read_text());assert d.sha(raw)==m['output_sha256']
        changed=bytearray(raw);offsets=[]
        for identity in identities.values():
            needle=b'\x81\x7f\x40'+struct.pack('<I',identity['before_checksum']);assert changed.count(needle)==1
            at=changed.find(needle)+3;changed[at:at+4]=struct.pack('<I',identity['checksum']);offsets.append(at)
        p=d.pefile.PE(data=raw);check=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
        q=d.pefile.PE(data=bytes(changed));struct.pack_into('<I',changed,check,q.generate_checksum());q=d.pefile.PE(data=bytes(changed));assert q.verify_checksum()
        allowed=[(at,at+4) for at in offsets]+[(check,check+4)]
        assert all(any(a<=n<b for a,b in allowed) for n,(x,y) in enumerate(zip(raw,changed)) if x!=y)
        for x in m['items']:
            if x.get('domain')=='driver' and x['module']['sha256'] in identities:
                identity=identities[x['module']['sha256']]
                x['module']['compatible_images']=[{k:identity[k] for k in ('checksum','image_size','sha256')}]
        m.update(iteration=28,output_sha256=d.sha(changed),native_add_pilot_compatibility=dict(
            base_kernel_sha256=d.sha(raw),changed_identity_immediate_offsets=offsets,
            trap_entry_handler_and_return_code_unchanged_except_identity_constants=True))
        (OUT/name).write_bytes(changed);(OUT/(name+'.manifest.json')).write_text(json.dumps(m,indent=2)+'\n')
        kernels.append(dict(kernel=name,sha256=d.sha(changed),base_sha256=d.sha(raw),changed_identity_offsets=offsets))
    result=dict(utc=datetime.now(timezone.utc).isoformat(),iteration=28,changes=changes,kernels=kernels,
                cpu_selection='Existing module-entry family-3 UP selection; no per-operation CPUID',
                preserved='Existing PTE/COW checks and original-PC cold restoration; LOCK prefix retained',
                limits='Pilot for proven immediate nonfaulting overwrites. Does not establish complete privileged direct coverage.',
                iso_modified=False,vm_modified=False)
    (OUT/'native-add-pilot.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(dict(modules=len(changes),sites=sum(len(x['sites']) for x in changes))))

if __name__=='__main__':build()
