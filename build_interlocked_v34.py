"""Boot/process selected native Ring-3 atomics, preserving the function ABI.

Whole InterlockedExchange is replaced as a function (including its old-value
return and final comparison flags). This does not promise identical internal
debug/fault PCs: operand access violations still propagate without completion.
No CLI/STI, per-operation CPU tests, or after-the-atomic shared-memory rereads.
"""
import json,struct,copy,collections
from pathlib import Path
import direct_386_backend as d
import rewrite_blocks_386 as b
from pe_append_386 import Image
R=d.R;OUT=R/'installer-v34'

def patches(plan):
    if 'patches' in plan:return plan['patches']
    old=bytes.fromhex(plan['window_bytes']);new=bytes.fromhex(plan['replacement_bytes']);assert len(old)==len(new)
    if plan['kind']=='imported_increment_discarded':
        assert plan['relocations']==[plan['rva']+2]
        return [dict(rva=plan['rva'],before=old.hex(),after=new.hex(),relocations=plan['relocations'])]
    changes=[];n=0
    while n<len(old):
        if old[n]==new[n]:n+=1;continue
        end=n+1
        while end<len(old) and old[end]!=new[end]:end+=1
        changes.append(dict(rva=plan['rva']+n,before=old[n:end].hex(),after=new[n:end].hex()));n=end
    assert not any(x['rva']<rel+4 and x['rva']+len(bytes.fromhex(x['after']))>rel for x in changes for rel in plan['relocations'])
    return changes

def selector(p,plans,rva,state,status,flags,ntmeta,iat=None,mode=None,hook=None,prefix=b'',resume=None):
    self_nt=mode is not None
    a=['pushfd','pushad','mov ebp,esp','call anchor','anchor: pop ebx','sub ebx,0x12345678',
       'mov eax,1',f'xchg eax,[ebx+{state}]','test eax,eax','jnz done',
       'and esp,0xfffffffc','sub esp,32','mov edi,esp','cld']
    if self_nt:
        a += ['pushfd','pop eax','mov ecx,eax','xor eax,0x40000','push eax','popfd','pushfd','pop eax','push ecx','popfd',
              'xor eax,ecx','test eax,0x40000','jnz native',f'mov dword ptr [ebx+{mode}],3']
    else:
        nt=d.pefile.PE(ntmeta['path']);nb=ntmeta['original_base'];no=nt.DOS_HEADER.e_lfanew
        a += [f'cmp dword ptr [ebx+{iat}],{nb+ntmeta["ntprotect_rva"]}','jne done',
              f'cmp word ptr [{nb}],0x5a4d','jne done',f'cmp dword ptr [{nb+0x3c}],{no}','jne done',f'cmp dword ptr [{nb+no}],0x4550','jne done',
              f'cmp dword ptr [{nb+no+8}],{nt.FILE_HEADER.TimeDateStamp}','jne done',
              f'cmp dword ptr [{nb+no+0x50}],{nt.OPTIONAL_HEADER.SizeOfImage}','jne done',
              f'cmp dword ptr [{nb+no+0x58}],{nt.OPTIONAL_HEADER.CheckSum}','jne done',
              f'cmp dword ptr [{nb+ntmeta["mode_rva"]}],3','jne done']
    a += ['mov eax,dword ptr fs:[0x30]','test eax,eax','jz done','cmp dword ptr [eax+0x64],1','jne done']
    pages=collections.defaultdict(list)
    for n,x in enumerate(plans):pages[x['rva']&~4095].append((n,x))
    def protect(prot,oldptr):
        call=[f'lea eax,[ebx+{ntmeta["ntprotect_rva"]}]','call eax'] if self_nt else [f'call dword ptr [ebx+{iat}]']
        return [f'lea eax,[edi+{oldptr}]','push eax',f'push {prot}','lea eax,[edi+4]','push eax','push edi','push -1']+call
    for k,(page,active) in enumerate(sorted(pages.items())):
        a += [f'lea eax,[ebx+{page}]','mov [edi],eax','mov dword ptr [edi+4],4096']+protect('0x40',8)
        a += [f'mov [ebx+{status}],eax','test eax,eax',f'js page_done{k}']
        for n,x in active:
            skip=f'guard_skip{n}';a += [f'mov byte ptr [ebx+{flags+n}],0']
            if x.get('alternative_window_bytes'):
                accepted=f'accepted{n}';alternate=f'alternate{n}'
                a += b.check_bytes(x,alternate)+[f'jmp {accepted}',alternate+':']
                a += b.check_bytes(dict(x,window_bytes=x['alternative_window_bytes']),skip)+[accepted+':']
            else:a += b.check_bytes(x,skip)
            for guard in x.get('extra_guards',[]):a+=b.check_bytes(guard,skip)
            for guard in x.get('import_guards',[]):
                a += [f'cmp dword ptr [ebx+{guard["iat_rva"]}],{guard["pointer"]}',f'jne {skip}']
                def external_check(raw,fail):
                    result=[];data=bytes.fromhex(raw);off=0
                    while off<len(data):
                        width=4 if len(data)-off>=4 else 2 if len(data)-off>=2 else 1
                        result += [f'cmp { {1:"byte",2:"word",4:"dword"}[width] } ptr [{guard["pointer"]+off}],{int.from_bytes(data[off:off+width],"little")}',f'jne {fail}'];off+=width
                    return result
                bad=f'import_alt{n}';good=f'import_good{n}'
                a += external_check(guard['implementation_bytes'],bad)+[f'jmp {good}',bad+':']
                a += external_check(guard['alternative_bytes'],skip)+[good+':']
            a += [f'mov byte ptr [ebx+{flags+n}],1',skip+':']
        for n,x in active:
            skip=f'apply_skip{n}';a += [f'cmp byte ptr [ebx+{flags+n}],0',f'je {skip}']
            for patch in x['patches']:a+=d.restore_instructions(bytes.fromhex(patch['after']),patch['rva'])
            a += [skip+':']
        a += protect('dword ptr [edi+8]',12)+[f'mov [ebx+{status}],eax','test eax,eax',f'jns page_done{k}']
        for n,x in active:
            skip=f'rollback_skip{n}';a += [f'cmp byte ptr [ebx+{flags+n}],0',f'je {skip}']
            for patch in x['patches']:
                original=bytes.fromhex(patch['before']);a+=d.restore_instructions(original,patch['rva'])
                for rel in patch.get('relocations',[]):
                    off=rel-patch['rva'];value=int.from_bytes(original[off:off+4],'little')-p.OPTIONAL_HEADER.ImageBase
                    a += [f'lea eax,[ebx+{value}]',f'mov [ebx+{rel}],eax']
            a += [skip+':']
        a += protect('dword ptr [edi+8]',12)+[f'mov [ebx+{status}],eax',f'page_done{k}:']
    a += ['jmp done']
    if self_nt:a += ['native:',f'mov dword ptr [ebx+{mode}],4']
    a += ['done:','mov esp,ebp','popad','popfd']
    if self_nt:a += []
    else:a += [f'jmp {resume if resume is not None else p.OPTIONAL_HEADER.AddressOfEntryPoint}']
    code=d.asm(';'.join(a),rva)
    anchor=next(i for i in d.MD.disasm(code,rva) if i.mnemonic=='pop' and i.op_str=='ebx').address
    needle=b'\x81\xeb\x78\x56\x34\x12';assert code.count(needle)==1
    code=code.replace(needle,b'\x81\xeb'+struct.pack('<I',anchor));probe=None
    if self_nt:
        decoded=list(d.MD.disasm(code,rva));flip=next(i for i in decoded if i.mnemonic=='xor' and i.op_str=='eax, 0x40000')
        probe=next(i for i in decoded if i.address>flip.address and i.mnemonic=='popfd').address+1
        code += prefix+d.jump(rva+len(code)+len(prefix),hook+len(prefix))
    assert not any(i.mnemonic.removeprefix('lock ') in ('cli','sti','cpuid','cmpxchg','xadd','bswap') for i in d.MD.disasm(code,rva))
    return code,probe

def original_guard(p,at,size):
    rel=[e.rva for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in block.entries if e.type==3]
    return dict(rva=at,window_bytes=p.get_data(at,size).hex(),window_size=size,original_base=p.OPTIONAL_HEADER.ImageBase,
                relocations=[r for r in rel if at<=r and r+4<=at+size],extra_guards=[])

def build_module(row,ntmeta,previous=None):
    path=Path(row['source']);raw=path.read_bytes();assert d.sha(raw)==row['sha256'];p=d.pefile.PE(data=raw);image=Image(raw)
    assert not p.OPTIONAL_HEADER.DATA_DIRECTORY[9].Size,'TLS hook not validated'
    plans=copy.deepcopy(row['increment_plans']);base=row['base'];ntself=row['module']=='ntdll.dll';mode=None;probe=None
    if ntself:
        # Identical prefix layout keeps the existing NTDLL process-mode offsets.
        at=image.start+d.align(len(image.blob),16);code,bs=d.kernel_byte_swap_functions(p,at);assert image.add(code,16)==at
        for x in bs:
            z=dict(x,original_base=base,relocations=[],extra_guards=[],kind='bswap_function')
            z['replacement_bytes']=d.jump(z['rva'],z['thunk_rva'],z['window_size']).hex();plans.append(z)
        state=image.reserve(4,4);mode=image.reserve(4,4);status=image.reserve(4,4)
        assert mode==ntmeta['mode_rva'] and state==ntmeta['state_rva']
    else:
        state=image.reserve(4,4);status=image.reserve(4,4)
    if row['module']=='kernel32.dll':
        exports={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
        start=exports['InterlockedExchange'];assert start==0xb5e8
        original=p.get_data(start,19);assert original.hex() in ('8b4c24048b5424088b01f00fb11175fac20800','8b4c24048b5424088b01900fb11175fac20800')
        # Keep the loader's LockPrefixTable slot intact. A UP loader may change
        # F0 to NOP there; XCHG remains locked even without an explicit prefix.
        code=bytearray(d.asm('mov ecx,[esp+4]; mov edx,[esp+8]; mov eax,edx; nop; xchg dword ptr [ecx],eax; cmp eax,eax; nop; ret 8',start))
        code[10]=original[10];code=bytes(code)
        assert len(code)==19;z=original_guard(p,start,19)
        z.update(kind='exchange_function',replacement_bytes=code.hex(),
            return_contract='EAX=old word; EDX=desired; ECX=target; all other GPRs unchanged; flags match the successful CMPXCHG comparison; RET 8',
            memory_contract='One atomic implicit-LOCK XCHG, no read of target after the exchange, full barrier; LockPrefixTable slot preserved for UP loader patching',
            fault_contract='Access fault propagates at the same target without an atomic write; internal PCs and scratch EAX in a write fault are not a bit-identical debug context')
        _,_,direct,fixed,_=b.index_image(p)
        table=p.DIRECTORY_ENTRY_LOAD_CONFIG.struct.LockPrefixTable-base
        lock_slots=set()
        while True:
            value=int.from_bytes(p.get_data(table,4),'little');table+=4
            if not value:break
            lock_slots.add(value-base)
        assert start+10 in lock_slots and not any(start<t<start+19 and t not in lock_slots for t in fixed)
        assert code[10]==original[10]
        alt=bytearray(original);alt[10]=0x90 if original[10]==0xf0 else 0xf0
        z['alternative_window_bytes']=alt.hex()
        assert not any(start<t<start+19 and any(not start<=src<start+19 for src in origins) for t,origins in direct.items())
        plans.append(z)
    if previous:
        for old in previous['selected']:
            z=copy.deepcopy(old);z['kind']='v33_native_add';z['patches']=[dict(rva=z['patch_rva'],before=struct.pack('<H',z['old_word']).hex(),after=struct.pack('<H',z['new_word']).hex())];plans.append(z)
    # Per-call result-discard variants of imported Increment. This is a call
    # ABI transformation; no general volatile-register assumptions authorize it.
    for call in row['calls']:
        if call['name']!='InterlockedIncrement' or call['size']!=6 or not call['bytes'].startswith('ff15') or not call.get('discarded_result_proof',{}).get('proved'):continue
        assert call['dll'].lower()=='kernel32.dll'
        helper=image.start+d.align(len(image.blob),16);code=d.asm('mov ecx,[esp+4]; lock add dword ptr [ecx],1; ret 4',helper);assert image.add(code,16)==helper
        implementation=d.pefile.PE(str(R/'expanded/kernel32.dll')).get_data(0xb5c0,17);alternative=bytearray(implementation);assert alternative[9]==0xf0;alternative[9]=0x90
        z=original_guard(p,call['rva'],6);z.update(kind='imported_increment_discarded',proof=call['discarded_result_proof'],thunk_rva=helper,thunk_bytes=code.hex(),
             replacement_bytes=(b'\xe8'+struct.pack('<I',(helper-call['rva']-5)&0xffffffff)+b'\x90').hex(),
             import_guards=[dict(iat_rva=call['iat_rva'],pointer=0x7c570000+0xb5c0,implementation_bytes=implementation.hex(),alternative_bytes=bytes(alternative).hex())])
        for node in z['proof']['instructions']:z['extra_guards'].append(original_guard(p,node['rva'],len(bytes.fromhex(node['bytes']))))
        plans.append(z)
    assert plans
    for z in plans:z['patches']=patches(z)
    spans=[]
    for z in plans:
        assert z['rva']&~4095==(z['rva']+z['window_size']-1)&~4095
        for patch in z['patches']:
            hi=patch['rva']+len(bytes.fromhex(patch['after']));assert not any(patch['rva']<y and hi>x for x,y in spans)
            spans.append((patch['rva'],hi))
    flags=image.reserve(len(plans),4);iat=None if ntself else image.import_pointer('ntdll.dll','NtProtectVirtualMemory')
    original_entry=p.OPTIONAL_HEADER.AddressOfEntryPoint;resume=original_entry
    if not ntself and not resume:
        # A DLL with no original DllMain gains a trivial successful callback;
        # its existing exported initialization routines are left byte-identical.
        resume=image.add(d.asm('mov eax,1; ret 12',image.start+d.align(len(image.blob),16)),16)
    entry=image.start+d.align(len(image.blob),16)
    if ntself:
        exports={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name};hook=exports['LdrInitializeThunk'];prefix=p.get_data(hook,8)
        assert prefix.hex()=='8d44241089442404'
        code,probe=selector(p,plans,entry,state,status,flags,ntmeta,mode=mode,hook=hook,prefix=prefix)
        assert image.add(code,16)==entry;image.patches.append((hook,d.jump(hook,entry,8)));binary=image.finish()
    else:
        hook=None;prefix=b''
        code,_=selector(p,plans,entry,state,status,flags,ntmeta,iat=iat,resume=resume);assert image.add(code,16)==entry;binary=image.finish(entry=entry)
    q=d.pefile.PE(data=binary);target=OUT/'user'/('up-kernel32.dll' if row['module']=='kernel32.dll' and 'uniproc' in str(path) else row['module']);target.write_bytes(binary)
    result=dict(module=row['module'],source=str(path),original_sha256=row['sha256'],sha256=d.sha(binary),path=str(target),original_base=base,
        original_entry_rva=original_entry,resume_entry_rva=resume,entry_rva=entry,state_rva=state,status_rva=status,flags_rva=flags,ntprotect_iat=iat,
        selected=plans,image_size=q.OPTIONAL_HEADER.SizeOfImage,checksum=q.OPTIONAL_HEADER.CheckSum,hook_rva=hook,original_prefix=prefix.hex(),probe_after_popfd_rva=probe,
        ntprotect_rva=ntmeta['ntprotect_rva'],mode_rva=mode)
    if ntself:result['selector_rva']=entry
    print(target.name,dict(collections.Counter(z['kind'] for z in plans)),result['sha256'],flush=True);return result

def main():
    assert not (OUT/'interlocked.json').exists();OUT.mkdir(exist_ok=True);(OUT/'user').mkdir(exist_ok=True)
    audit=json.loads((R/'reports/interlocked-v34/audit.json').read_text());assert audit['status']=='PASS'
    ntold=json.loads((R/'installer-v32/user-bswap.json').read_text());rows=audit['core_modules'];mods=[]
    ntrow=next(x for x in rows if x['module']=='ntdll.dll');nt=build_module(ntrow,ntold);mods.append(nt)
    previous=json.loads((R/'installer-v33/user-native-atomics.json').read_text())
    for row in rows:
        if row['module']=='ntdll.dll':continue
        if row['module']=='kernel32.dll' or row['increment_plans'] or any(x.get('discarded_result_proof',{}).get('proved') and x['size']==6 for x in row['calls']):mods.append(build_module(row,nt))
    for old in previous['modules']:
        row=dict(module=old['module'],source=old['source'],sha256=old['original_sha256'],base=old['original_base'],increment_plans=[],calls=[])
        mods.append(build_module(row,nt,old))
    report=dict(iteration=34,modules=mods,ntdll_selection=nt,counts=dict(collections.Counter(z['kind'] for m in mods for z in m['selected'])),
        parent_iso=str(R.parent/'Windows 2000 - 386 installer v33 experimental.iso'),kernel_changed=False,vm_modified=False,live_boot_tested=False,
        selection='NTDLL process AC-bit probe once; family 3 and one processor; all other families retain original instructions; no hot-path CPU tests')
    (OUT/'interlocked.json').write_text(json.dumps(report,indent=2)+'\n')
    print('COUNTS',report['counts'],flush=True)
if __name__=='__main__':main()
