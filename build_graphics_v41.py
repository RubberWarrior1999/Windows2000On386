"""Short register-only BSWAP blocks and exact VideoPort return-new atomics.

Preserve image sizes, selectors, source instruction PCs, relocations, overlays
and all cold fallback paths. Extend exact kernel identity alternatives in
reserved shim space and update FLTMGR's exact kernel checksum expectations.
"""
import json,copy,struct,inspect
from pathlib import Path
import direct_386_backend as d
from pe_append_raw_v35 import checksum

R=d.R;O=R/'installer-v41';BSWAPS={'win32k.sys':{0x361f3,0x36216},'vga.dll':{0x853d}}


def fix_checksum(out):
    p=d.pefile.PE(data=bytes(out),fast_load=True);offset=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    struct.pack_into('<I',out,offset,checksum(bytes(out)));p=d.pefile.PE(data=bytes(out),fast_load=True)
    assert p.OPTIONAL_HEADER.CheckSum==p.generate_checksum()==checksum(bytes(out))
    return bytes(out),p,offset


def counter_thunk(plan):
    old=inspect.getsource(d.thunk)
    old=old.replace('def thunk(x, rva):','def counter(x, rva):')
    old=old.replace("suffix=bytes.fromhex(x['suffix_bytes'])","suffix=b''")
    before="""a += ['mov eax,[edi]','mov edx,eax',f'add edx,[ebp+{src}]','pushfd','pop ecx',
                  f'mov [ebp+{src}],eax','mov [edi],edx']"""
    decrement=plan['suffix_bytes']=='48'
    assert plan['suffix_bytes'] in ('40','48') and plan['source_register']=='eax'
    after="a += ['cmp dword ptr [ebp+28],"+('-1' if decrement else '1')+"','jne cold','lock "+('sub' if decrement else 'add')+" dword ptr [edi],1',"+ ("'cmc'," if decrement else '') +"'mov eax,[edi]','pushfd','pop ecx','mov [ebp+28],eax']"
    assert old.count(before)==1;old=old.replace(before,after);namespace=dict(d.__dict__);exec(old,namespace)
    return namespace['counter'](plan,plan['thunk_rva'])


def bswap_thunk(module,plan):
    at=plan['rva'];swap=lambda r:[f'xchg {r}l,{r}h',f'rol e{r}x,16',f'xchg {r}l,{r}h']
    if module=='win32k.sys' and at==0x361f3:
        # EDX first: flags at the retained SHR EDX,8 come from SHR EAX,8,
        # just as they did in the original block. No stack or memory access.
        assembly=swap('d')+swap('a')+['shr eax,8']
    elif module=='win32k.sys' and at==0x36216:assembly=swap('a')+['shr eax,8']
    elif module=='vga.dll' and at==0x853d:
        # The unrelated ADD is performed last to retain every defined flag.
        assembly=swap('d')+['add esi,4']
    else:raise AssertionError((module,at))
    assembly+=[f'jmp {at+plan["window_size"]}'];code=d.asm(';'.join(assembly),plan['thunk_rva'])
    assert not any(i.mnemonic in ('push','pop','pushfd','popfd','cli','sti','bswap','xadd','cmpxchg') for i in d.MD.disasm(code,plan['thunk_rva']))
    return code,assembly


def kernel_identity(name,changes):
    src=R/'installer-v34'/name;raw=src.read_bytes();m=json.loads(src.with_name(name+'.manifest.json').read_text());assert d.sha(raw)==m['output_sha256']
    p=d.pefile.PE(data=raw);out=bytearray(raw);start=d.align(m['shim_rva']+m['shim_size'],16);at=start;updates=[];allowed=[]
    for change in changes:
        expected=b'\x81\x7f\x40'+struct.pack('<I',change['old_checksum']);data=p.get_data(m['shim_rva'],m['shim_size'])
        matches=[m['shim_rva']+n for n in range(len(data)) if data.startswith(expected,n)];assert len(matches)==1,(name,change['module'],matches)
        site=matches[0];ins=list(d.MD.disasm(p.get_data(site,24),site))[:2];assert ins[1].mnemonic=='jne'
        size=sum(i.size for i in ins);good=site+size;bad=ins[1].operands[0].imm
        if change.get('old_image_size',change['image_size'])==change['image_size']:
            asm=f'cmp dword ptr [edi+0x40],{change["old_checksum"]}; je {good}; cmp dword ptr [edi+0x40],{change["checksum"]}; je {good}; jmp {bad}'
        else:
            size_code=list(d.MD.disasm(p.get_data(good,48),good));success=next(i.operands[0].imm for i in size_code if i.mnemonic=='je')
            asm=f'cmp dword ptr [edi+0x40],{change["old_checksum"]}; je {good}; cmp dword ptr [edi+0x40],{change["checksum"]}; jne {bad}; cmp dword ptr [edi+0x20],{change["image_size"]}; je {success}; cmp dword ptr [edi+0x20],{d.align(change["image_size"],4096)}; je {success}; jmp {bad}'
        code=d.asm(asm,at)
        offset=p.get_offset_from_rva(at);assert not any(raw[offset:offset+len(code)]) and at+len(code)<m['stats_rva']
        out[offset:offset+len(code)]=code;off=p.get_offset_from_rva(site);out[off:off+size]=d.jump(site,at,size)
        allowed.extend([(offset,offset+len(code)),(off,off+size)])
        updates.append(dict(module=change['module'],rva=site,size=size,before=p.get_data(site,size).hex(),after=d.jump(site,at,size).hex(),
            thunk_rva=at,thunk_bytes=code.hex(),retained_checksum=change['old_checksum'],additional_checksum=change['checksum'],
            old_image_size=change.get('old_image_size',change['image_size']),image_size=change['image_size']))
        at=d.align(at+len(code),16)
        for item in m['items']:
            if item.get('module_name')==change['module']:
                item['module'].setdefault('compatible_images',[]).append(dict(checksum=change['checksum'],image_size=change['image_size'],sha256=change['sha256']))
    binary,q,co=fix_checksum(out);allowed.append((co,co+4))
    assert len(binary)==len(raw) and all(any(a<=n<b for a,b in allowed) for n,(x,y) in enumerate(zip(raw,binary)) if x!=y)
    path=O/name;path.write_bytes(binary);m.update(output_sha256=d.sha(binary),shim_size=at-m['shim_rva'])
    m['v41_graphics_identities']=dict(parent_sha256=d.sha(raw),updates=updates,allowed_delta_file_ranges=allowed,
        all_prior_identities_retained=True,size_timestamp_original_entry_export_RVAs_and_code_relocations_unchanged=True)
    (O/(name+'.manifest.json')).write_text(json.dumps(m,indent=2)+'\n')
    return dict(name=name,path=str(path),source=str(src),source_sha256=d.sha(raw),sha256=d.sha(binary),old_checksum=p.OPTIONAL_HEADER.CheckSum,
        checksum=q.OPTIONAL_HEADER.CheckSum,image_size=q.OPTIONAL_HEADER.SizeOfImage,identity_updates=updates,allowed_delta_file_ranges=allowed)


def main():
    assert not (O/'graphics.json').exists(),'Do not overwrite a completed build'
    O.mkdir(exist_ok=True);(O/'drivers').mkdir(exist_ok=True)
    catalog=json.loads((R/'installer-v34/direct-drivers.json').read_text());changed=[];modules=[]
    for original in catalog['modules']:
        if original['module'] not in ('win32k.sys','vga.dll','videoprt.sys'):continue
        row=copy.deepcopy(original);source=Path(row['path']);raw=source.read_bytes();assert d.sha(raw)==row['sha256'];p=d.pefile.PE(data=raw);out=bytearray(raw);allowed=[];updates=[]
        starts=sorted(x['thunk_rva'] for x in row['selected'])+[row.get('flags_rva',row['entry_rva'])]
        for plan in row['selected']:
            if row['module'] in BSWAPS and plan['rva'] in BSWAPS[row['module']]:
                code,assembly=bswap_thunk(row['module'],plan);kind='register_only_bswap'
            elif row['module']=='videoprt.sys':
                code=counter_thunk(plan);assembly=None;kind='native_return_new_counter'
            else:continue
            old=bytes.fromhex(plan['thunk_bytes']);limit=min(x for x in starts if x>plan['thunk_rva'])-plan['thunk_rva']
            reserve=max(len(old),len(code));assert reserve<=limit,(row['module'],hex(plan['rva']),len(code),len(old),limit)
            off=p.get_offset_from_rva(plan['thunk_rva']);assert raw[off:off+len(old)]==old
            assert all(x in (0,0x90) for x in raw[off+len(old):off+reserve])
            body=code+b'\x90'*(reserve-len(code));out[off:off+reserve]=body;allowed.append((off,off+reserve))
            updates.append(dict(rva=plan['rva'],kind=kind,plan=copy.deepcopy(plan),thunk_rva=plan['thunk_rva'],
                old_thunk_size=len(old),new_code_size=len(code),reserved_size=reserve,code=code.hex(),assembly=assembly))
            plan.update(thunk_bytes=body.hex(),v41_optimization=kind)
        binary,q,co=fix_checksum(out);allowed.append((co,co+4));assert q.OPTIONAL_HEADER.SizeOfImage==p.OPTIONAL_HEADER.SizeOfImage
        assert len(binary)==len(raw) and all(any(a<=n<b for a,b in allowed) for n,(x,y) in enumerate(zip(raw,binary)) if x!=y)
        path=O/'drivers'/source.name;path.write_bytes(binary)
        row.update(path=str(path),source_path=str(source),source_sha256=d.sha(raw),sha256=d.sha(binary),checksum=q.OPTIONAL_HEADER.CheckSum,
            v41_updates=updates,allowed_delta_file_ranges=allowed)
        modules.append(row);changed.append(dict(module=row['module'],old_checksum=p.OPTIONAL_HEADER.CheckSum,checksum=q.OPTIONAL_HEADER.CheckSum,image_size=q.OPTIONAL_HEADER.SizeOfImage,sha256=row['sha256']))
        print(row['module'],len(updates),'shortened blocks',flush=True)
    assert len(modules)==3 and sum(len(x['v41_updates']) for x in modules)==8
    kernels=[kernel_identity(name,changed) for name in ('ntoskrnl.exe','ntkrnlmp.exe')]
    # Retain every FLTMGR fast path with the exact new kernel header checksums.
    fm=json.loads((R/'installer-v40/fltmgr-indirect.json').read_text());source=Path(fm['path']);raw=source.read_bytes();assert d.sha(raw)==fm['sha256'];out=bytearray(raw);allowed=[];checks=[]
    p=d.pefile.PE(data=raw)
    older39=json.loads(Path(fm['retained_v39_manifest']).read_text());older38=json.loads(Path(fm['retained_v38_manifest']).read_text())
    selectors=[(x['entry_rva'],x['selector_size']) for x in (fm,older39,older38)]
    for k in kernels:
        pattern=b'\x81\xb8';matches=[]
        for start,length in selectors:
            for i in d.MD.disasm(p.get_data(start,length),start):
                if i.mnemonic=='cmp' and len(i.operands)==2 and i.operands[1].type==d.X86_OP_IMM and i.operands[1].imm==k['old_checksum']:
                    if i.operands[0].type==d.X86_OP_MEM and i.reg_name(i.operands[0].mem.base)=='eax':matches.append(i)
        assert len(matches)==3,(k['name'],len(matches))
        for i in matches:
            at=p.get_offset_from_rva(i.address)+i.imm_offset;struct.pack_into('<I',out,at,k['checksum']);allowed.append((at,at+4));checks.append(dict(kernel=k['name'],rva=i.address,before=i.bytes.hex(),old_checksum=k['old_checksum'],checksum=k['checksum']))
    binary,q,co=fix_checksum(out);allowed.append((co,co+4));assert len(binary)==len(raw)
    assert all(any(a<=n<b for a,b in allowed) for n,(x,y) in enumerate(zip(raw,binary)) if x!=y)
    path=O/'drivers/fltmgr.sys';path.write_bytes(binary);fm.update(path=str(path),source=str(source),source_sha256=d.sha(raw),sha256=d.sha(binary),checksum=q.OPTIONAL_HEADER.CheckSum)
    for k in fm['accepted_kernels']:
        new=next(x for x in kernels if x['name']==k['name']);k.update(path=new['path'],sha256=new['sha256'],checksum=new['checksum'])
    (O/'fltmgr-indirect.json').write_text(json.dumps(fm,indent=2)+'\n')
    m=dict(iteration=41,status='BUILT_NOT_TESTED',modules=modules,kernels=kernels,fltmgr=dict(path=str(path),source=str(source),source_sha256=d.sha(raw),sha256=d.sha(binary),checks=checks,allowed_delta_file_ranges=allowed),
        bswap_sites=4,bswap_blocks=3,videoprt_native_return_new_sites=5,
        all_original_instruction_RVAs_sizes_selectors_relocations_and_overlays_preserved=True,
        policy='Existing once-per-module family-3/UP selection; no CPU check on hot path; retain all exact old kernel module identities and add new ones',
        vm_modified=False,live_boot_tested=False)
    (O/'graphics.json').write_text(json.dumps(m,indent=2)+'\n');print('Built v41 exact graphics candidates and retained identity chains',flush=True)


if __name__=='__main__':main()
