"""All proved, media-matched user atomics; no user privileged instructions.

Imported-result-discard helpers preserve arithmetic flags and every observable
GPR. A PIC guard at each call respects later IAT/code hooks by tail-relaying
with the incoming GPRs, flags and argument stack. CPU selection stays at load.
"""
import json,copy,struct,collections
from pathlib import Path
import direct_386_backend as d
from pe_append_raw_v35 import Image
import build_interlocked_v34 as common
R=d.R;O=R/'installer-v35'
FUNCTIONS={
    'InterlockedIncrement':dict(rva=0xb5c0,size=17,lock_offset=9,args=4,body='mov ecx,[esp+4]; mov eax,1; lock add dword ptr [ecx],eax; ret 4'),
    'InterlockedDecrement':dict(rva=0xb5d4,size=17,lock_offset=9,args=4,body='mov ecx,[esp+4]; mov eax,0xffffffff; lock sub dword ptr [ecx],1; cmc; ret 4'),
    'InterlockedExchangeAdd':dict(rva=0xb610,size=15,lock_offset=8,args=8,body='mov ecx,[esp+4]; mov eax,[esp+8]; lock add dword ptr [ecx],eax; ret 8'),
}
KERNEL32_BASE=0x7c570000

def implementation(name):
    f=FUNCTIONS[name];p=d.pefile.PE(str(R/'expanded/kernel32.dll'));raw=p.get_data(f['rva'],f['size']);assert raw[f['lock_offset']]==0xf0
    alt=bytearray(raw);alt[f['lock_offset']]=0x90
    return dict(pointer=KERNEL32_BASE+f['rva'],implementation_bytes=raw.hex(),alternative_bytes=bytes(alt).hex())

def helper(name,iat_rva,rva):
    f=FUNCTIONS[name];identity=implementation(name);pointer=identity['pointer'];raw=bytes.fromhex(identity['implementation_bytes']);lock=f['lock_offset']
    a=['pushfd','push eax','call anchor','anchor: pop eax','sub eax,0x12345678',f'cmp dword ptr [eax+{iat_rva}],{pointer}','jne relay']
    # Match every callee byte, allowing only the documented UP lock-prefix NOP.
    for first,last in ((0,lock),(lock+1,len(raw))):
        off=first
        while off<last:
            width=4 if last-off>=4 else 2 if last-off>=2 else 1
            a += [f'cmp { {1:"byte",2:"word",4:"dword"}[width] } ptr [{pointer+off}],{int.from_bytes(raw[off:off+width],"little")}','jne relay'];off+=width
    a += [f'cmp byte ptr [{pointer+lock}],0xf0','je native',f'cmp byte ptr [{pointer+lock}],0x90','jne relay',
          'native:','pop eax','popfd',f['body'],
          # Tail transfer without a LOCKed stack XCHG or any arithmetic flag
          # changes after POPFD. RET 4 discards our saved flag slot, not args.
          'relay:',f'mov eax,[eax+{iat_rva}]','push ecx','mov ecx,eax','mov eax,[esp+4]','mov [esp+4],ecx','pop ecx',
          'push dword ptr [esp+4]','popfd','ret 4']
    code=d.asm(';'.join(a),rva);anchor=next(i for i in d.MD.disasm(code,rva) if i.mnemonic=='pop' and i.op_str=='eax').address
    needle=b'\x2d\x78\x56\x34\x12';assert code.count(needle)==1;code=code.replace(needle,b'\x2d'+struct.pack('<I',anchor))
    assert not any(i.mnemonic.removeprefix('lock ') in ('cli','sti','cpuid','cmpxchg','xadd','bswap') for i in d.MD.disasm(code,rva))
    return code,identity

def build(row,parent,nt):
    source=Path(row['source']);raw=source.read_bytes();assert d.sha(raw)==row['sha256'];image=Image(raw);p=image.p;base=p.OPTIONAL_HEADER.ImageBase
    assert not p.OPTIONAL_HEADER.DATA_DIRECTORY[9].Size and not p.OPTIONAL_HEADER.DATA_DIRECTORY[14].Size
    assert not p.sections[-1].Characteristics&0x10000000 and p.OPTIONAL_HEADER.SectionAlignment>=4096,'Shared/low-alignment resident state needs a separate layout'
    plans=[];helpers={};occupied=[]
    for x in row['plans']:
        if x['kind']=='imported_discarded':
            key=x['operation'],x['iat_rva']
            if key not in helpers:
                at=image.start+d.align(len(image.blob),16);code,identity=helper(*key,at);assert image.add(code,16)==at
                helpers[key]=dict(rva=at,bytes=code.hex(),identity=identity,operation=key[0],iat_rva=key[1])
            h=helpers[key];z=common.original_guard(p,x['rva'],6);assert z['relocations']==[x['rva']+2]
            replacement=b'\xe8'+struct.pack('<I',(h['rva']-x['rva']-5)&0xffffffff)+b'\x90'
            z.update(kind='imported_atomic_discarded',operation=x['operation'],proof=x['proof'],inherited=x.get('inherited',False),
                thunk_rva=h['rva'],thunk_bytes=h['bytes'],replacement_bytes=replacement.hex(),
                patches=[dict(rva=x['rva'],before=x['window_bytes'],after=replacement.hex(),relocations=z['relocations'])],
                import_guards=[dict(iat_rva=x['iat_rva'],**h['identity'])],control_flow_evidence=x['control_flow_evidence'])
            for node in x['proof']['instructions']:z['extra_guards'].append(common.original_guard(p,node['rva'],len(bytes.fromhex(node['bytes']))))
        else:
            z=copy.deepcopy(x);z['patches']=common.patches(z);z['inherited']=False
        plans.append(z);occupied.append((z['rva'],z['rva']+z['window_size']))
    # When rebuilding an already optimized DLL from its original exact source,
    # retain every prior independent site. Inherited imported calls above gain
    # the new hook-preserving helper rather than stacking two initializers.
    if parent:
        for old in parent['selected']:
            if any(old['rva']<hi and old['rva']+old['window_size']>lo for lo,hi in occupied):continue
            assert old['kind'] not in ('exchange_function','bswap_function')
            if old['kind']=='imported_increment_discarded':raise AssertionError('An inherited call needs a newly proved guarded helper')
            z=copy.deepcopy(old);z['inherited']=True;z['operation']='inherited_'+z['kind'];plans.append(z)
    assert plans
    for z in plans:
        assert z['rva']&~4095==(z['rva']+z['window_size']-1)&~4095
        assert p.get_data(z['rva'],z['window_size']).hex()==z['window_bytes']
    state=image.reserve(4,4);status=image.reserve(4,4);flags=image.reserve(len(plans),4);iat=image.import_pointer('ntdll.dll','NtProtectVirtualMemory')
    original_entry=p.OPTIONAL_HEADER.AddressOfEntryPoint;resume=original_entry
    if not resume:
        assert row['dll'];resume=image.add(d.asm('mov eax,1; ret 12',image.start+d.align(len(image.blob),16)),16)
    at=image.start+d.align(len(image.blob),16);code,_=common.selector(p,plans,at,state,status,flags,nt,iat=iat,resume=resume);assert image.add(code,16)==at
    binary=image.finish(entry=at);q=d.pefile.PE(data=binary);target=O/'user'/(row['sha256'][:16]+'-'+row['module']);target.write_bytes(binary)
    result=dict(module=row['module'],source=str(source),original_sha256=row['sha256'],sha256=d.sha(binary),path=str(target),original_base=base,selected=plans,
        helpers=list(helpers.values()),original_entry_rva=original_entry,resume_entry_rva=resume,entry_rva=at,state_rva=state,status_rva=status,flags_rva=flags,
        ntprotect_iat=iat,image_size=q.OPTIONAL_HEADER.SizeOfImage,checksum=q.OPTIONAL_HEADER.CheckSum,subsystem=row['subsystem'],dll=row['dll'],hook_rva=None,
        old_media_sha256=parent['sha256'] if parent else row['sha256'],normal_contract='Result is discarded on all proved paths before another possible synchronous fault; other GPRs, flags, memory and argument cleanup preserved',
        import_hooks='Every rewritten call checks IAT and original callee bytes; changed targets/code tail-relay with original incoming GPRs, flags and argument stack',
        control_flow_scope='Static entry/export/relocated-pointer reachability; unknown dynamic indirect destinations not guessed')
    return result

def main():
    assert not (O/'user-atomics.json').exists();(O/'user').mkdir(exist_ok=True)
    validated=json.loads((R/'reports/user-atomics-v35/validated.json').read_text());index=json.loads((O/'media-index.json').read_text());assert validated['status']==index['status']=='PASS'
    parent=json.loads((R/'installer-v34/interlocked.json').read_text());nt=parent['ntdll_selection'];assert d.sha(Path(nt['path']).read_bytes())==nt['sha256']
    prior={x['original_sha256']:x for x in parent['modules']};found={x['canonical_sha256'] for x in index['entries']};mods=[]
    for row in validated['modules']:
        if row['sha256'] not in found:continue
        out=build(row,prior.get(row['sha256']),nt);mods.append(out)
        print(out['module'],len(out['selected']),'sites',len(out['helpers']),'shared helpers',flush=True)
    report=dict(iteration=35,modules=mods,ntdll_selection=nt,parent_iso=index['source'],parent_iso_sha256=index['source_sha256'],
        selected_sites=sum(len(x['selected']) for x in mods),new_sites=sum(not z.get('inherited') for x in mods for z in x['selected']),
        operations=dict(collections.Counter(z['operation'] for x in mods for z in x['selected'])),
        kernel_changed=False,ntdll_changed=False,vm_modified=False,live_boot_tested=False,
        selection='Existing v34 NTDLL CPU mode once per process; family 3 and one processor; original code retained for other CPUs; no per-operation CPU check')
    (O/'user-atomics.json').write_text(json.dumps(report,indent=2)+'\n');print('BUILT',len(mods),'images / new sites',report['new_sites'],'all sites',report['selected_sites'],flush=True)
if __name__=='__main__':main()
