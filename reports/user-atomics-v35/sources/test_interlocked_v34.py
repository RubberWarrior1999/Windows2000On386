"""Differential final-PE execution in CPL3, selectors and imported atomics.

An optimized exported function preserves its normal ABI and access-fault
propagation, not the debug PC / scratch context of its internal instructions.
Inline discarded-XADD transformations also compare exact synchronous faults.
"""
import json,struct,random,collections
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
from test_user_native_atomics_v33 import ring3,STACK,TEB,PEB
from test_user_native_atomics_v33 import native as old_native
from unicorn import *
from unicorn.x86_const import *
R=d.R;O=R/'installer-v34';M=json.loads((O/'interlocked.json').read_text());NT=M['ntdll_selection'];NR=Path(NT['path']).read_bytes()

def selector(row,base,family=3,cpus=1,failure=None,corrupt=None,bad_identity=False,loader_prefix=False,implementation_pointer=0x7c57b5c0,implementation_lock_offset=9):
    raw=Path(row['path']).read_bytes();image=t.loaded(raw,base);u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    mapping(base,len(image));u.mem_write(base,image);nb=base if row['module']=='ntdll.dll' else NT['original_base']
    if row['module']!='ntdll.dll':
        other=t.loaded(NR,nb);mapping(nb,len(other));u.mem_write(nb,other);t.put(u,nb+NT['mode_rva'],3 if family==3 else 4)
        t.put(u,base+row['ntprotect_iat'],nb+NT['ntprotect_rva'])
        if bad_identity:
            p=d.pefile.PE(data=NR);t.put(u,nb+p.DOS_HEADER.e_lfanew+0x58,p.OPTIONAL_HEADER.CheckSum^1)
    mapping(STACK-8192,16384);mapping(TEB,4096);mapping(PEB,4096);t.put(u,TEB+0x30,PEB);t.put(u,PEB+0x64,cpus)
    if any(x.get('import_guards') for x in row['selected']):
        kr=t.loaded((R/'expanded/kernel32.dll').read_bytes(),0x7c570000);mapping(0x7c570000,len(kr));u.mem_write(0x7c570000,kr)
    for x in row['selected']:
        for guard in x.get('import_guards',[]):t.put(u,base+guard['iat_rva'],guard['pointer'])
        if loader_prefix and x['kind']=='exchange_function':u.mem_write(base+x['rva']+10,b'\x90')
    if loader_prefix and any(x.get('import_guards') for x in row['selected']):u.mem_write(implementation_pointer+implementation_lock_offset,b'\x90')
    chosen=row['selected'][0]
    if corrupt=='opcode':u.mem_write(base+chosen['rva'],b'\xcc')
    if corrupt=='proof' and chosen['extra_guards']:u.mem_write(base+chosen['extra_guards'][0]['rva'],b'\xcc')
    if corrupt=='import':
        chosen=next(x for x in row['selected'] if x.get('import_guards'));t.put(u,base+chosen['import_guards'][0]['iat_rva'],0x12345678)
    if corrupt=='implementation':u.mem_write(implementation_pointer+4,b'\xcc')
    before=bytes(u.mem_read(base,len(image)));want=bytearray(before)
    pages=sorted({x['rva']&~4095 for x in row['selected']});calls=[]
    for page in pages:u.mem_protect(base+page,4096,UC_PROT_READ|UC_PROT_EXEC)
    values={n:(0x12345678*(j+1))&0xffffffff for j,n in enumerate(t.REGS)};values['esp']=STACK;flags=0xed7
    def code(cpu,at,size,_):
        if row['module']=='ntdll.dll' and family==3 and at==base+row['probe_after_popfd_rva']:
            cpu.reg_write(UC_X86_REG_EFLAGS,cpu.reg_read(UC_X86_REG_EFLAGS)&~0x40000)
        if at==nb+NT['ntprotect_rva']:
            sp=cpu.reg_read(UC_X86_REG_ESP);proc,ptr,szptr,prot,oldptr=[t.get(cpu,sp+4+j*4) for j in range(5)]
            address=t.get(cpu,ptr);assert proc==0xffffffff and t.get(cpu,szptr)==4096 and address-base in pages
            seen=[c for c in calls if c['address']==address];first=address-base==pages[0]
            fail=first and (failure=='initial' and not seen or failure=='restore' and len(seen)==1)
            t.put(cpu,oldptr,0x20 if not seen else 0x40)
            if not fail:cpu.mem_protect(address,4096,UC_PROT_READ|UC_PROT_EXEC|(UC_PROT_WRITE if prot==0x40 else 0))
            calls.append(dict(address=address,prot=prot,failed=fail));cpu.reg_write(UC_X86_REG_EAX,0xc000000d if fail else 0)
            cpu.reg_write(UC_X86_REG_ESP,sp+24);cpu.reg_write(UC_X86_REG_EIP,t.get(cpu,sp))
    u.hook_add(UC_HOOK_CODE,code)
    ip=base+(row['hook_rva'] if row['module']=='ntdll.dll' else row['entry_rva'])
    end=base+(row['hook_rva']+8 if row['module']=='ntdll.dll' else row['resume_entry_rva'])
    start=ring3(u,mapping,ip,values,flags);u.emu_start(start,end,count=400000)
    expected=dict(values)
    if row['module']=='ntdll.dll':expected['eax']=STACK+16
    assert u.reg_read(UC_X86_REG_EIP)==end and u.reg_read(UC_X86_REG_CS)==0x1b
    assert {n:u.reg_read(r) for n,r in t.REGS.items()}==expected
    assert u.reg_read(UC_X86_REG_EFLAGS)==flags
    enabled=family==3 and cpus==1 and not bad_identity;delta=base-row['original_base']
    for x in row['selected']:
        good=enabled
        for g in [x]+x['extra_guards']:
            wanted=bytearray.fromhex(g['window_bytes'])
            for rel in g['relocations']:
                off=rel-g['rva'];struct.pack_into('<I',wanted,off,(int.from_bytes(wanted[off:off+4],'little')+delta)&0xffffffff)
            actual=before[g['rva']:g['rva']+len(wanted)]
            good &= actual==bytes(wanted) or g is x and actual==bytes.fromhex(g.get('alternative_window_bytes',''))
        for g in x.get('import_guards',[]):
            good &= int.from_bytes(before[g['iat_rva']:g['iat_rva']+4],'little')==g['pointer']
            good &= bytes(u.mem_read(g['pointer'],len(bytes.fromhex(g['implementation_bytes'])))) in (bytes.fromhex(g['implementation_bytes']),bytes.fromhex(g['alternative_bytes']))
        if failure and x['rva']&~4095==pages[0]:good=False
        if good:
            for z in x['patches']:want[z['rva']:z['rva']+len(bytes.fromhex(z['after']))]=bytes.fromhex(z['after'])
    for page in pages:assert bytes(u.mem_read(base+page,4096))==bytes(want[page:page+4096]),(row['module'],family,cpus,failure,corrupt,hex(page))
    assert bool(calls)==enabled
    prior=len(calls)
    for n,r in t.REGS.items():u.reg_write(r,values[n])
    u.reg_write(UC_X86_REG_EFLAGS,flags);u.emu_start(ip,end,count=400000);assert len(calls)==prior

def function(row,plan,base,seed,patched,interleave=False,fault=None,target_override=None):
    raw=Path(row['path']).read_bytes();image=t.loaded(raw,base);u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    mapping(base,len(image));u.mem_write(base,image);mapping(STACK-8192,16384);mapping(TEB,4096);mapping(PEB,4096)
    edge=(0,1,2,0xffffffff,0x7fffffff,0x80000000,0x12345678,0xfffffffe)
    desired=edge[seed%8];old=edge[(seed//8)%8];target=target_override or (0x45000ffe if seed&256 else 0x45000140)
    values={n:random.Random(seed+j).getrandbits(32) for j,n in enumerate(t.REGS)};values.update(esp=STACK,ebp=STACK+0x100)
    sentinel=0x46000000;mapping(sentinel,4096);t.put(u,STACK,sentinel);t.put(u,STACK+4,target);t.put(u,STACK+8,desired)
    if not fault or fault=='readonly':mapping(target,4);t.put(u,target,old)
    if patched:
        for z in plan['patches']:u.mem_write(base+z['rva'],bytes.fromhex(z['after']))
    if fault=='readonly':
        for page in range(target&~4095,(target+3)&~4095|1,4096):u.mem_protect(page,4096,UC_PROT_READ)
    flags=(0x202,0xed7,2,0xcd7)[seed%4];seen=[];writes=[];invalid=[];injected=[False];reads=[]
    def code(cpu,at,size,_):
        if at==sentinel:seen.append(at);cpu.emu_stop();return
        if base<=at<base+len(image):
            i=next(d.MD.disasm(bytes(cpu.mem_read(at,size)),at))
            atomic=i.mnemonic.removeprefix('lock ') in ('cmpxchg','xchg') and i.operands and i.operands[0].type==d.X86_OP_MEM
            if atomic and interleave and not injected[0]:t.put(cpu,target,edge[(seed+3)%8]);injected[0]=True
    def invalid_hook(cpu,access,at,size,value,_):invalid.append(dict(access=access,address=at,size=size,eip=cpu.reg_read(UC_X86_REG_EIP)));return False
    u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_INVALID,invalid_hook)
    u.hook_add(UC_HOOK_MEM_WRITE,lambda cpu,access,at,size,value,_:writes.append((at,size,value&0xffffffff)) if target<=at<target+4 else None)
    u.hook_add(UC_HOOK_MEM_READ,lambda cpu,access,at,size,value,_:reads.append(at) if target<=at<target+4 else None)
    start=ring3(u,mapping,base+plan['rva'],values,flags)
    try:u.emu_start(start,0,count=3000)
    except UcError:assert fault and invalid
    assert u.reg_read(UC_X86_REG_CS)==0x1b
    if fault:
        assert invalid and not seen and invalid[0]['address']==target
        if fault=='readonly':assert t.get(u,target)==old
        return (invalid[0]['access'],invalid[0]['address'],invalid[0]['size'])
    assert seen and not invalid and injected[0]==interleave
    result=dict(regs={n:u.reg_read(r) for n,r in t.REGS.items()},flags=u.reg_read(UC_X86_REG_EFLAGS),memory=t.get(u,target))
    assert result['regs']['eax']==(edge[(seed+3)%8] if interleave else old)
    assert result['regs']['edx']==desired and result['regs']['ecx']==target and result['memory']==desired
    assert result['regs']['esp']==STACK+12
    assert result['flags']==((flags&~d.FLAGS)|0x44)
    # An atomic write always exists even when old==new; do not weaken to MOV.
    assert writes and (not patched or len(writes)==1)
    return result

def inline(row,plan,base,seed,patched,fault=None):
    raw=Path(row['path']).read_bytes();image=t.loaded(raw,base);u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    mapping(base,len(image));u.mem_write(base,image);mapping(STACK-8192,16384);mapping(TEB,4096);mapping(PEB,4096)
    values={n:0x13572468*(j+1)&0xffffffff for j,n in enumerate(t.REGS)};values.update(esp=STACK,ebp=STACK+0x100)
    target=0x45000ffe if seed&16 else 0x45000140;edge=(0,1,2,0xffffffff,0x7fffffff,0x80000000,0x12345678,0xfffffffe)
    imported=plan['kind']=='imported_increment_discarded'
    if imported:
        target=0x45000140;t.put(u,STACK,target);values['eax']=0x13579bdf
        # Execute the actual original KERNEL32 implementation as the oracle.
        kr=(R/'expanded/kernel32.dll').read_bytes();ki=t.loaded(kr,0x7c570000);mapping(0x7c570000,len(ki));u.mem_write(0x7c570000,ki)
        t.put(u,base+plan['import_guards'][0]['iat_rva'],0x7c57b5c0)
    else:
        mem=plan['memory'];assert mem['base']!='esp' and mem['base']!=plan['source_register'] and not mem['index']
        values[mem['base']]=(target-mem['disp'])&0xffffffff;values[plan['source_register']]=plan.get('delta',edge[(seed+3)%8])
    if fault!='unmapped':mapping(target,4);t.put(u,target,edge[seed%8])
    if patched:
        for z in plan['patches']:u.mem_write(base+z['rva'],bytes.fromhex(z['after']))
    if fault=='readonly':
        u.mem_protect(target&~4095,4096,UC_PROT_READ)
        if target&4095>4092:u.mem_protect((target&~4095)+4096,4096,UC_PROT_READ)
    stop={base+at+len(bytes.fromhex(next(x['bytes'] for x in plan['proof']['instructions'] if x['rva']==at))) for at in plan['proof']['kill_rvas']}
    invalid=[];seen=[]
    def code(cpu,at,size,_):
        if at in stop:seen.append(at);cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,code)
    def bad(cpu,access,at,size,value,_):invalid.append((access,at,size,cpu.reg_read(UC_X86_REG_EIP)));return False
    u.hook_add(UC_HOOK_MEM_INVALID,bad);flags=(0x202,0xed7,2,0xcd7)[seed%4]
    start=ring3(u,mapping,base+plan['rva'],values,flags)
    try:u.emu_start(start,0,count=2000)
    except UcError:assert fault and invalid
    assert u.reg_read(UC_X86_REG_CS)==0x1b
    if fault:
        assert invalid and not seen
        if imported:return invalid[0][:3]
    else:assert seen and not invalid
    return dict(regs={n:u.reg_read(r) for n,r in t.REGS.items()},flags=u.reg_read(UC_X86_REG_EFLAGS),fault=invalid,
                memory=bytes(u.mem_read(target,4)).hex() if fault!='unmapped' else None)

def main():
    count=0;results=[]
    for row in M['modules']:
        assert d.sha(Path(row['path']).read_bytes())==row['sha256'];n=0
        for base in (row['original_base'],0x52000000):
            for family,cpus in ((3,1),(4,1),(6,1),(3,2),(3,0)):selector(row,base,family,cpus);n+=1
            for failure in ('initial','restore'):
                for corrupt in (None,'opcode','proof'):selector(row,base,failure=failure,corrupt=corrupt);n+=1
            for corrupt in ('opcode','proof'):selector(row,base,corrupt=corrupt);n+=1
            if row['module']!='ntdll.dll':selector(row,base,bad_identity=True);n+=1
            if any(x.get('import_guards') for x in row['selected']):
                selector(row,base,corrupt='import');selector(row,base,corrupt='implementation');selector(row,base,loader_prefix=True);n+=3
            if row['module']=='kernel32.dll':selector(row,base,loader_prefix=True);n+=1
        for plan in row['selected']:
            if plan['kind']=='exchange_function':
                for seed in range(64):
                    for interleave in (False,True):
                        base=row['original_base'] if seed%2 else 0x52000000
                        assert function(row,plan,base,seed,False,interleave)==function(row,plan,base,seed,True,interleave);n+=1
                for seed in (256,257,263):assert function(row,plan,row['original_base'],seed,False)==function(row,plan,row['original_base'],seed,True);n+=1
                for fault in ('readonly','unmapped'):
                    assert function(row,plan,row['original_base'],3,False,fault=fault)==function(row,plan,row['original_base'],3,True,fault=fault);n+=1
            elif plan['kind']=='v33_native_add':
                for seed in range(16):
                    base=row['original_base'] if seed%2 else 0x52000000
                    assert old_native(row,plan,base,seed,False)==old_native(row,plan,base,seed,True);n+=1
                for seed in (0,7):
                    assert old_native(row,plan,row['original_base'],seed,False,True)==old_native(row,plan,row['original_base'],seed,True,True);n+=1
            elif plan['kind'] in ('discarded_incdec','imported_increment_discarded'):
                for seed in range(16):
                    base=row['original_base'] if seed%2 else 0x52000000
                    assert inline(row,plan,base,seed,False)==inline(row,plan,base,seed,True),(row['module'],hex(plan['rva']),seed);n+=1
                for fault in ('readonly','unmapped'):
                    assert inline(row,plan,row['original_base'],3,False,fault)==inline(row,plan,row['original_base'],3,True,fault),(row['module'],hex(plan['rva']),fault);n+=1
            elif plan['kind']=='bswap_function':
                for seed in range(32):t.function_trial(Path(row['path']).read_bytes(),plan,row['original_base'],seed);n+=1
        results.append(dict(module=row['module'],sha256=row['sha256'],cases=n,passed=True));count+=n;print(row['module'],n,'PASS',flush=True)
    value=dict(status='PASS',cases=count,modules=results,normal_contract='All GPRs, flags, memory, atomic return values and stack cleanup compared in actual CPL3',
        fault_contract='Inline instruction changes compare fault EIP/registers. Whole-function/call substitutions compare propagated fault kind/address; internal debug PCs and scratch fault contexts are not identical',
        selector='Exact module guards, rebasing, CPU3/4/6, processor count, RX protection and failures/rollback; startup syscalls and 386 reserved AC behavior modeled',
        concurrency='Explicit adversarial write before atomic instruction; not a hardware SMP stress test',live_boot_tested=False,vm_modified=False)
    (R/'reports/iteration34-tests.json').write_text(json.dumps(value,indent=2)+'\n');print(count,'PASS',flush=True)
if __name__=='__main__':main()
