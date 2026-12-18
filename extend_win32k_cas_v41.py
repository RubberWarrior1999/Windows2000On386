"""Two exact call-site CAS backends, without changing Win32k lock protocols.

The original call is six bytes. CALL rel32 + NOP retains its original PC;
the callee first advances the already-written return word by one. Caller PUSH,
auxiliary stores, owner predicates, waits and continuation PCs remain original.
"""
import json,copy,struct,inspect
from pathlib import Path
import direct_386_backend as d
import rewrite_blocks_386 as b
from pe_append_raw_v35 import Image,checksum
import build_fltmgr_bts_v38 as common
import build_graphics_v41 as graphics

R=d.R;O=R/'installer-v41';REPORT=R/'reports/graphics-v41'


def cas_helper(at,casiat,base,mode):
    # EAX is overwritten by the original exported CAS's first argument load.
    # EDX is reconstructed from the exact guarded call setup. Every supported
    # normal-entry caller has already PUSHed its stack comparand successfully.
    a=['mov eax,[esp]','lea eax,[eax+1]','mov [esp],eax',
       'lahf','seto al','mov edx,eax',
       'mov eax,esp','and eax,0xfff','cmp eax,64','jb cold_pre',
       'cmp ecx,0x80000000','jb cold_pre','cmp ecx,0xfffffffc','ja cold_pre','test ecx,3','jnz cold_pre',
       # Page-offset exclusion protects scratch AND live call words even when
       # another virtual address aliases the stack's physical page.
       'mov eax,ecx','sub eax,esp','add eax,80','and eax,0xfff','cmp eax,128','jb cold_pre']
    def recover():
        if mode=='or_bit0':return ['mov eax,[esp+4]','or eax,1','xchg eax,edx','add al,0x7f','sahf','mov eax,[esp+4]']
        return ['mov eax,edx','mov edx,1','add al,0x7f','sahf','mov eax,[esp+4]']
    a+=recover()+['pushfd','cli','pushad','mov ebp,esp','mov edi,[ebp+24]',
        'test dword ptr [ebp+32],0x100','jnz cold',
        'cmp edi,0xc0000000','jb map_ok','cmp edi,0xc0400000','jb cold','map_ok:',
        'mov edx,edi','shr edx,22','mov eax,[edx*4+0xc0300000]','and eax,0x9f','cmp eax,3','jne cold',
        'mov edx,edi','shr edx,10','and edx,0x3ffffc','mov eax,[edx+0xc0000000]',
        'mov edx,eax','and edx,0x61f','cmp edx,3','jne cold','and eax,0xfffff000','cmp eax,0x2000000','jae cold',
        'cmp eax,0xa0000','jb ram_ok','cmp eax,0x100000','jb cold','ram_ok:',
        'mov eax,[edi]','mov edx,[ebp+28]','cmp edx,eax','pushfd','pop ecx','jne mismatch']
    a+=['lock bts dword ptr [edi],0'] if mode=='or_bit0' else ['mov edx,1','xchg [edi],edx']
    a+=['jmp commit','mismatch:','lock or dword ptr [edi],0','commit:',
        'mov [ebp+28],eax',f'and ecx,{d.FLAGS}',f'and dword ptr [ebp+32],{(~d.FLAGS)&0xffffffff}',
        'or [ebp+32],ecx','popad','popfd','ret 4',
        'cold:','popad','popfd',f'jmp dword ptr [{base+casiat}]','cold_pre:']+recover()+[f'jmp dword ptr [{base+casiat}]']
    code=d.asm(';'.join(a),at)
    reloc=[i.address+i.disp_offset for i in d.MD.disasm(code,at) if i.mnemonic=='jmp' and i.op_str.startswith('dword ptr [')]
    assert len(reloc)==2
    return code,a,reloc


def selector(p,plans,at,cpu,casiat,pairs,kernels):
    source=inspect.getsource(common.selector);source=source[:source.index("    for guard in plan['guards']")]
    source=source.replace('def selector(p,plan,rva,flag,cpuiat,casiat,kernels):','def prefix(p,rva,cpuiat,casiat,kernels):')+'    return a\n'
    ns=dict(d=d,struct=struct);exec(source,ns)
    a=ns['prefix'](p,at,cpu,casiat,kernels)
    for k in kernels:
        compare=f'cmp dword ptr [eax+{k["nt_offset"]+0x58}],{k["checksum"]}'
        assert a.count(compare)==1
        n=a.index(compare);a[n:n+1]=[f'mov ecx,[ebx+{pairs[k["name"]]}]',f'cmp [eax+{k["nt_offset"]+0x58}],ecx']
    for n,plan in enumerate(plans):
        skip=f'call_skip{n}'
        for guard in plan['guards']:a+=b.check_bytes(guard,skip)
        patch=b'\xe8'+struct.pack('<I',(plan['helper_rva']-plan['rva']-5)&0xffffffff)+b'\x90'
        a+=d.restore_instructions(patch,plan['rva'])+[f'mov dword ptr [ebx+{plan["flag_rva"]}],1',skip+':']
    a+=['done:','popad','popfd',f'jmp {p.OPTIONAL_HEADER.AddressOfEntryPoint}']
    code=d.asm(';'.join(a),at);anchor=next(i.address for i in d.MD.disasm(code,at) if i.mnemonic=='pop' and i.op_str=='ebx')
    return code.replace(b'\x81\xeb\x78\x56\x34\x12',b'\x81\xeb'+struct.pack('<I',anchor))


def relocations(p,extra):
    old=p.OPTIONAL_HEADER.DATA_DIRECTORY[5];raw=p.get_data(old.VirtualAddress,old.Size);groups={};cursor=0
    while cursor+8<=len(raw):
        page,size=struct.unpack_from('<II',raw,cursor)
        if not size:break
        assert size>=8 and cursor+size<=len(raw);cursor+=size
    assert not any(raw[cursor:]);raw=raw[:cursor]
    for rva in extra:groups.setdefault(rva&~4095,[]).append(0x3000|(rva&4095))
    more=b''
    for page,entries in sorted(groups.items()):
        entries=sorted(entries)
        if len(entries)%2:entries.append(0)
        more+=struct.pack('<II',page,8+len(entries)*2)+struct.pack('<'+'H'*len(entries),*entries)
    return raw+more


def main():
    REPORT.mkdir(exist_ok=True);path=O/'graphics.json';m=json.loads(path.read_text());assert 'cas_extension' not in m
    row=next(x for x in m['modules'] if x['module']=='win32k.sys');source=Path(row['path']);raw=source.read_bytes();assert d.sha(raw)==row['sha256']
    archive=REPORT/'register-stage';archive.mkdir();(archive/source.name).write_bytes(raw);(archive/'graphics.json').write_text(json.dumps(m,indent=2)+'\n')
    p=d.pefile.PE(data=raw);image=Image(raw);base=p.OPTIONAL_HEADER.ImageBase;casiat=0x164b5c
    forward,previous,direct,fixed,rel=b.index_image(p)
    plans=[];extra=[]
    for call,mode,guard_start,guard_end in ((0xa749,'or_bit0',0xa738,0xa754),(0xb2597,'one',0xb2591,0xb259d)):
        assert p.get_data(call,6).hex()=='ff155c4b16a0';assert call+2 in rel
        assert not any(call<t<call+6 for t in set(direct)|fixed)
        flag=image.reserve(4,4);at=image.start+d.align(len(image.blob),16);code,asm,fix=cas_helper(at,casiat,base,mode)
        assert image.add(code,16)==at;extra+=fix
        guard=dict(rva=guard_start,window_size=guard_end-guard_start,window_bytes=p.get_data(guard_start,guard_end-guard_start).hex(),
            original_base=base,relocations=[r for r in rel if guard_start<=r and r+4<=guard_end])
        plans.append(dict(rva=call,mode=mode,helper_rva=at,helper_bytes=code.hex(),helper_size=len(code),helper_asm=asm,
            flag_rva=flag,guards=[guard],return_rva=call+6,new_relocations=fix))
    # Paired checksum/complement metadata makes the true PE checksum independent
    # of the final exact kernel checksums, avoiding a circular build dependency.
    pairs={}
    for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
        at=image.reserve(8,4);image.put(at,struct.pack('<II',0,0xffffffff));pairs[name]=at
    kernelmeta=common.kernel_identities();entry=image.start+d.align(len(image.blob),16)
    init=selector(p,plans,entry,row['cpu_count_iat'],casiat,pairs,kernelmeta);assert image.add(init,16)==entry
    newrel=relocations(p,extra);relrva=image.add(newrel,4);binary=image.finish(entry=entry);out=bytearray(binary)
    q=d.pefile.PE(data=binary,fast_load=True);directory=q.OPTIONAL_HEADER.DATA_DIRECTORY[5]
    struct.pack_into('<I',out,directory.get_field_absolute_offset('VirtualAddress'),relrva)
    struct.pack_into('<I',out,directory.get_field_absolute_offset('Size'),len(newrel))
    binary,q,co=graphics.fix_checksum(out);source.write_bytes(binary)
    row.update(sha256=d.sha(binary),checksum=q.OPTIONAL_HEADER.CheckSum,image_size=q.OPTIONAL_HEADER.SizeOfImage)
    # Rebuild identities from the preserved v34 kernels. Old v31/v40 graphics
    # variants and the new variant remain explicitly distinguishable.
    changes=[]
    for x in m['modules']:
        old=d.pefile.PE(x['source_path'],fast_load=True)
        changes.append(dict(module=x['module'],old_checksum=old.OPTIONAL_HEADER.CheckSum,old_image_size=old.OPTIONAL_HEADER.SizeOfImage,
            checksum=x['checksum'],image_size=x['image_size'],sha256=x['sha256']))
    kernels=[graphics.kernel_identity(name,changes) for name in ('ntoskrnl.exe','ntkrnlmp.exe')]
    out=bytearray(source.read_bytes());view=d.pefile.PE(data=bytes(out),fast_load=True)
    for k in kernels:
        off=view.get_offset_from_rva(pairs[k['name']]);struct.pack_into('<II',out,off,k['checksum'],k['checksum']^0xffffffff)
    assert checksum(bytes(out))==view.OPTIONAL_HEADER.CheckSum
    source.write_bytes(out);row['sha256']=d.sha(bytes(out))
    for k in kernels:
        kp=O/(k['name']+'.manifest.json');km=json.loads(kp.read_text())
        for item in km['items']:
            if item.get('module_name')=='win32k.sys':
                for identity in item['module'].get('compatible_images',[]):
                    if identity['checksum']==row['checksum'] and identity['image_size']==row['image_size']:identity['sha256']=row['sha256']
        kp.write_text(json.dumps(km,indent=2)+'\n')
    # Source v40 FLTMGR is re-emitted against final kernel checksums, retaining
    # all 13 prior sites. No source file from v40 is overwritten.
    fm=json.loads((R/'installer-v40/fltmgr-indirect.json').read_text());fr=Path(fm['path']).read_bytes();assert d.sha(fr)==fm['sha256']
    fp=d.pefile.PE(data=fr);fout=bytearray(fr);checks=[];allowed=[]
    old39=json.loads(Path(fm['retained_v39_manifest']).read_text());old38=json.loads(Path(fm['retained_v38_manifest']).read_text())
    for k in kernels:
        found=[]
        for parent in (fm,old39,old38):
            for i in d.MD.disasm(fp.get_data(parent['entry_rva'],parent['selector_size']),parent['entry_rva']):
                if i.mnemonic=='cmp' and len(i.operands)==2 and i.operands[1].type==d.X86_OP_IMM and i.operands[1].imm==k['old_checksum']:
                    if i.operands[0].type==d.X86_OP_MEM and i.reg_name(i.operands[0].mem.base)=='eax':found.append(i)
        assert len(found)==3
        for i in found:
            off=fp.get_offset_from_rva(i.address)+i.imm_offset;struct.pack_into('<I',fout,off,k['checksum']);allowed.append((off,off+4));checks.append(dict(kernel=k['name'],rva=i.address,old_checksum=k['old_checksum'],checksum=k['checksum']))
    fb,fq,co=graphics.fix_checksum(fout);allowed.append((co,co+4));fpath=O/'drivers/fltmgr.sys';fpath.write_bytes(fb)
    m['fltmgr'].update(sha256=d.sha(fb),checks=checks,allowed_delta_file_ranges=allowed)
    fm.update(path=str(fpath),source=str(Path(fm['path'])),source_sha256=d.sha(fr),sha256=d.sha(fb),checksum=fq.OPTIONAL_HEADER.CheckSum)
    for ki in fm['accepted_kernels']:
        k=next(x for x in kernels if x['name']==ki['name']);ki.update(path=k['path'],sha256=k['sha256'],checksum=k['checksum'])
    (O/'fltmgr-indirect.json').write_text(json.dumps(fm,indent=2)+'\n')
    row['cas_extension']=dict(entry_rva=entry,original_entry_rva=p.OPTIONAL_HEADER.AddressOfEntryPoint,selector_size=len(init),
        checksum_pair_rvas=pairs,plans=plans,cas_iat_rva=casiat,new_relocations=extra,relocation_directory_rva=relrva,
        old_relocations_preserved=True,old_image_size=p.OPTIONAL_HEADER.SizeOfImage,
        scope='Exact normal-entry Win32k callers with valid previously pushed stack arguments; debug/single-step and corrupt kernel stacks are excluded',
        fault_policy='Retain caller stores/PUSH/CALL PCs, fix return word before any pointer access, preserve original kernel-CAS data-fault context on cold paths')
    m.update(kernels=kernels,cas_extension=True,cas_call_sites=2);path.write_text(json.dumps(m,indent=2)+'\n')
    print('Extended two Win32k CAS calls, exact new identities and retained FLTMGR guards',flush=True)


if __name__=='__main__':main()
