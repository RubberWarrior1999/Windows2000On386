"""Exact pure FLTMGR CAS loops, selected once for known UP family-3 kernels.

Append to v38; preserve its existing site and original faulting CALL/PUSH PCs.
No stack-local/memory-mask loop is moved. See manifest for exclusions/limits.
"""
import json, struct
from pathlib import Path
import direct_386_backend as d
import rewrite_blocks_386 as blocks
from pe_append_raw_v35 import Image
import build_fltmgr_bts_v38 as prior

R=d.R; O=R/'installer-v39'
SITES={0x1ae7:('bts',1),0x8916:('btr',16),0x8949:('btr',16),
       0xd08e:('bts',5),0xd10f:('bts',5),0x15f05:('bts',10),
       0x16335:('bts',10),0x1647c:('bts',15),0x1654c:('bts',14),
       0x1a6b6:('btr',1),0x15fe3:('or_register','edi')}


def plans(p):
    row=next(x for x in json.loads((R/'reports/interlocked-v34/audit.json').read_text())['all_import_images']
             if x['module']=='fltmgr.sys')
    forward,prev,direct,fixed,rel=blocks.index_image(p); out=[]
    for c in row['calls']:
        if c['rva'] not in SITES: continue
        w=min(c['retry_windows'],key=lambda x:x['end']-x['start'])
        at=w['start']; end=w['end']; ins=list(d.MD.disasm(p.get_data(at,end-at),at))
        # No faulting or unrelated instruction is moved into the helper.
        assert all(i.mnemonic in ('mov','push','or','and','call','cmp','jne') for i in ins)
        call=next(i for i in ins if i.mnemonic=='call'); ci=ins.index(call)
        assert call.address==c['rva'] and call.op_str=='dword ptr [0x193cc]'
        assert ins[-1].mnemonic=='jne' and int(ins[-1].op_str,16)==at
        assert ins[-2].mnemonic=='cmp' and ins[-2].op_str in ('ebx, eax','esi, eax','edi, eax')
        comparator=ins[-2].op_str.split(',')[0]; pointer=next(i.op_str.split(', ')[1] for i in ins[:ci] if i.mnemonic=='mov' and i.op_str.startswith('ecx, '))
        assert pointer in ('esi','edi') and comparator!=pointer
        assert sum(i.mnemonic=='push' for i in ins)==1
        push=next(i for i in ins if i.mnemonic=='push'); assert push.op_str=='eax'
        arithmetic=next(i for i in ins[:ci] if i.mnemonic in ('and','or'))
        operation,arg=SITES[c['rva']]
        if operation=='or_register': assert arithmetic.op_str=='edx, '+arg and arg not in (pointer,comparator)
        else:
            dest,imm=arithmetic.op_str.split(', ');mask=(int(imm,16) if imm.startswith('0x') else int(imm))&0xffffffff
            if dest=='dh': mask<<=8
            assert dest in ('edx','dh')
            assert (operation=='bts' and arithmetic.mnemonic=='or' and mask==1<<arg) or (operation=='btr' and arithmetic.mnemonic=='and' and mask==(~(1<<arg)&0xffffffff))
        for i in ins[:ci]:
            if i.mnemonic=='mov': assert i.op_str in ('edx, eax',f'ecx, {pointer}',f'{comparator}, eax')
        assert sum(i.op_str=='edx, eax' for i in ins[:ci])==1
        assert sum(i.op_str==f'{comparator}, eax' for i in ins[:ci])==1
        after=ins[ins.index(push)+1:ci]; prefix=[]; n=0
        for i in after:
            prefix.append(i);n+=i.size
            if n>=5:break
        patch=prefix[0].address; resume=patch+n
        assert n>=5 and all(i.mnemonic in ('mov','or','and') for i in prefix)
        assert not any(patch<x<resume for x in set(direct)|fixed)
        assert not any(patch<=x<resume for x in rel)
        assert call.address+2 in rel and not patch<=call.address+2<resume
        guard=dict(rva=at,window_bytes=p.get_data(at,end-at).hex(),window_size=end-at,
                   original_base=p.OPTIONAL_HEADER.ImageBase,relocations=[x for x in rel if at<=x and x+4<=end])
        out.append(dict(loop_rva=at,success_rva=end,original_push_rva=push.address,original_call_rva=call.address,
            patch_rva=patch,patch_size=n,resume_rva=resume,before=p.get_data(patch,n).hex(),
            replay=[i.mnemonic+' '+i.op_str for i in prefix],pointer=pointer,comparator=comparator,
            operation=operation,argument=arg,guards=[guard],instructions=[i.mnemonic+' '+i.op_str for i in ins]))
    assert len(out)==len(SITES)
    return sorted(out,key=lambda x:x['original_call_rva'])


def helper(plan,rva,image_size):
    _,a=prior.helper(rva,image_size)
    # Reuse the v38 page/stack admission, with explicit original saved registers.
    pointer=plan['pointer'];comp=plan['comparator'];op=plan['operation'];arg=plan['argument']
    a=[s.replace('edi',pointer) if n<a.index('pushfd') else s for n,s in enumerate(a)]
    pos=a.index('mov ebp,esp'); a.insert(pos+1,f'mov edi,[ebp+{d.SAVED[pointer]}]')
    start=a.index('mov eax,[edi]'); end=a.index(f'and dword ptr [ebp+32],{(~d.FLAGS)&0xffffffff}')
    hot=['mov eax,[edi]','mov edx,eax']
    if op=='or_register':
        hot += [f'mov ecx,[ebp+{d.SAVED[arg]}]','or edx,ecx','lock or dword ptr [edi],ecx']
    else:
        hot += [f'or edx,{1<<arg}' if op=='bts' else f'and edx,{~(1<<arg)&0xffffffff}',f'lock {op} dword ptr [edi],{arg}']
    hot += ['mov [ebp+28],eax','mov [ebp+20],edx',f'mov [ebp+{d.SAVED[comp]}],eax','mov [ebp+24],edi']
    a[start:end]=hot
    done=a.index('lea esp,[esp+4]')+1;a[done]=f'jmp {plan["success_rva"]}'
    cold=a.index('cold_pre:');a[cold+1:]=plan['replay']+[f'jmp {plan["resume_rva"]}']
    code=d.asm(';'.join(a),rva)
    anchor=next(i.address for i in d.MD.disasm(code,rva) if i.mnemonic=='pop' and i.op_str=='ebx')
    code=code.replace(b'\x81\xeb\x78\x56\x34\x12',b'\x81\xeb'+struct.pack('<I',anchor))
    return code,a


def selector(p,plans,rva,cpuiat,casiat,kernels):
    # Same exact-kernel selector as v38, one shared admission for every site.
    import inspect
    source=inspect.getsource(prior.selector)
    source=source[:source.index("    for guard in plan['guards']")]
    namespace=dict(struct=struct,d=d,blocks=blocks)
    source=source.replace('def selector(p,plan,rva,flag,cpuiat,casiat,kernels):','def admission(p,rva,cpuiat,casiat,kernels):')
    source+='    return a\n';exec(source,namespace)
    a=namespace['admission'](p,rva,cpuiat,casiat,kernels)
    for n,plan in enumerate(plans):
        skip=f'site_skip{n}'
        for guard in plan['guards']:a+=blocks.check_bytes(guard,skip)
        a+=d.restore_instructions(d.jump(plan['patch_rva'],plan['helper_rva'],plan['patch_size']),plan['patch_rva'])
        a += [f'mov dword ptr [ebx+{plan["flag_rva"]}],1',skip+':']
    a+=['done:','popad','popfd',f'jmp {p.OPTIONAL_HEADER.AddressOfEntryPoint}']
    code=d.asm(';'.join(a),rva)
    anchor=next(i.address for i in d.MD.disasm(code,rva) if i.mnemonic=='pop' and i.op_str=='ebx')
    return code.replace(b'\x81\xeb\x78\x56\x34\x12',b'\x81\xeb'+struct.pack('<I',anchor))


def main():
    assert not O.exists(),'Do not overwrite prior output'
    m38=json.loads((R/'installer-v38/fltmgr-bts.json').read_text());source=Path(m38['path']);raw=source.read_bytes()
    assert d.sha(raw)==m38['sha256'];p=d.pefile.PE(data=raw);selected=plans(p);image=Image(raw)
    for plan in selected:
        plan['flag_rva']=image.reserve(4,4);at=image.start+d.align(len(image.blob),16)
        code,_=helper(plan,at,0x7fffffff);plan['helper_rva']=image.add(code,16);plan['helper_size']=len(code)
    kernels=prior.kernel_identities();entry=image.start+d.align(len(image.blob),16)
    init=selector(p,selected,entry,m38['cpu_iat_rva'],m38['cas_iat_rva'],kernels);assert image.add(init,16)==entry
    end=image.start+len(image.blob);last=image.last
    final_size=d.align(last.VirtualAddress+max(d.align(end-last.VirtualAddress,p.OPTIONAL_HEADER.FileAlignment),end-last.VirtualAddress),p.OPTIONAL_HEADER.SectionAlignment)
    for plan in selected:
        code,asm=helper(plan,plan['helper_rva'],final_size);assert len(code)==plan['helper_size']
        image.put(plan['helper_rva'],code);plan.update(helper_bytes=code.hex(),helper_asm=asm)
    # The retained v38 helper must reject aliases of the entire enlarged image.
    old_helper,_=prior.helper(m38['plan']['helper_rva'],final_size);assert len(old_helper)==m38['helper_size']
    image.patches.append((m38['plan']['helper_rva'],old_helper))
    out=image.finish(entry=entry);q=d.pefile.PE(data=out);assert q.OPTIONAL_HEADER.SizeOfImage==final_size
    for plan in selected:
        assert q.get_data(plan['loop_rva'],plan['success_rva']-plan['loop_rva'])==p.get_data(plan['loop_rva'],plan['success_rva']-plan['loop_rva'])
    rel=p.OPTIONAL_HEADER.DATA_DIRECTORY[5];assert q.get_data(rel.VirtualAddress,rel.Size)==p.get_data(rel.VirtualAddress,rel.Size)
    O.mkdir();path=O/'fltmgr.sys';path.write_bytes(out)
    result=dict(iteration=39,status='BUILT_NOT_TESTED',source=str(source),source_sha256=d.sha(raw),path=str(path),sha256=d.sha(out),
        original_base=p.OPTIONAL_HEADER.ImageBase,image_size=final_size,checksum=q.OPTIONAL_HEADER.CheckSum,
        entry_rva=entry,original_entry_rva=p.OPTIONAL_HEADER.AddressOfEntryPoint,plans=selected,
        cpu_iat_rva=m38['cpu_iat_rva'],cas_iat_rva=m38['cas_iat_rva'],accepted_kernels=kernels,
        selector_size=len(init),retained_v38_manifest=str(R/'installer-v38/fltmgr-bts.json'),
        retained_v38_helper_updated_bound=True,retained_v38_helper_bytes=old_helper.hex(),
        retained_v38_original_entry_rva=m38['original_entry_rva'],limits=m38['limits'],
        exclusions=[dict(cas_rva=0x6d21,reason='Comparator stored in a faulting stack-local MOV inside retry loop; not moved'),
            dict(scope='Other FLTMGR bit loops',reason='Memory comparator, memory mask or additional faulting operations need separate proof'),
            dict(scope='User-mode full-word CAS returns',reason='BTS/BTR CF alone loses the complete returned old DWORD; no CLI/STI in Ring 3')],
        policy=m38['warm_policy'],vm_modified=False,live_boot_tested=False,iso_modified=False)
    (O/'fltmgr-native.json').write_text(json.dumps(result,indent=2)+'\n')
    print('Built',len(selected),'new sites',str(path),result['sha256'],flush=True)


if __name__=='__main__':main()
