"""Verify all validated CMPXCHG routes and the incremental UP kernel delta."""
import json,collections,struct,copy
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
import test_advanced_386 as a
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn.x86_const import *
R=d.R;O=R/'installer-v32';OLD=R/'installer-v31';DATA=0x81000140;STACK=0x93008000
def load(p):return json.loads(Path(p).read_text())

def delta():
    old=(OLD/'ntoskrnl.exe').read_bytes();new=(O/'ntoskrnl.exe').read_bytes();m=load(O/'ntoskrnl.exe.manifest.json');prior=load(OLD/'ntoskrnl.exe.manifest.json')
    proof=m['v32_cmpxchg_completion'];assert d.sha(old)==proof['parent_sha256'] and d.sha(new)==m['output_sha256']
    allowed=proof['allowed_delta_file_ranges'];assert len(old)==len(new)
    assert all(any(lo<=i<hi for lo,hi in allowed) for i,(x,y) in enumerate(zip(old,new)) if x!=y)
    p=d.pefile.PE(data=old);q=d.pefile.PE(data=new)
    assert p.OPTIONAL_HEADER.SizeOfImage==q.OPTIONAL_HEADER.SizeOfImage and q.verify_checksum()
    assert q.get_data(prior['shim_rva'],prior['shim_size'])==p.get_data(prior['shim_rva'],prior['shim_size'])
    assert m['stats_rva']==prior['stats_rva'] and m['relocation_rva']==prior['relocation_rva']
    for plan in prior['direct_privileged_backend']['selected']:
        raw=bytes.fromhex(plan['thunk_bytes']);assert q.get_data(plan['thunk_rva'],len(raw))==raw
    assert m['direct_privileged_backend']['selected'][:-1]==prior['direct_privileged_backend']['selected']
    for name in ('ntkrnlmp.exe','ntdll.dll'):assert (O/name).read_bytes()==(OLD/name).read_bytes()
    rows=load(O/'direct-drivers.json')['modules'];previous={r['original_sha256']:r for r in load(OLD/'direct-drivers.json')['modules']}
    for row in rows:
        if row.get('path'):
            assert d.sha(Path(row['path']).read_bytes())==row['sha256']==previous[row['original_sha256']]['sha256']
    return new,m

def actual_case(raw,m,base,old,src,match,flags,guard=None):
    plan=m['v32_cmpxchg_completion']['new_plan'];ip=base+plan['rva'];end=ip+plan['window_size'];image=t.loaded(raw,base)
    values={n:0x12345678*(j+1)&0xffffffff for j,n in enumerate(t.REGS)}
    pointer=DATA if guard!='cross_page' else 0x81000ffe
    values.update(eax=old if match else old^0x80000000,ecx=pointer,edx=src,esp=STACK,ebp=STACK+0x100)
    operand_b=values['ebp']-4;original=bytes.fromhex(plan['window_bytes'])
    def fresh(patched):
        u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u);mapping(base,len(image));u.mem_write(base,image)
        mapping(STACK-8192,16384);mapping(pointer,8);t.put(u,pointer,old);t.put(u,operand_b,(old+0x12345678)&0xffffffff)
        for n,r in t.REGS.items():u.reg_write(r,values[n])
        u.reg_write(UC_X86_REG_EFLAGS,flags)
        if patched:
            u.mem_write(ip,d.jump(plan['rva'],plan['thunk_rva'],plan['patch_size']))
            for va in (pointer,operand_b):
                pd=0xc0300000+(va>>22)*4;pt=0xc0000000+((va>>10)&0x3ffffc);mapping(pd,4);mapping(pt,4)
                t.put(u,pd,0 if guard=='pde_missing' and va==pointer else 0x1000087 if guard=='large' and va==pointer else 0x1000007)
                pte=0x1000007
                if va==pointer:pte={'pte_missing':0,'readonly':0x1000005,'cow':0x1000205,'prototype':0x1000407,'cache':0x1000017,'mmio':0xb8007,'outside':0x2000007}.get(guard,pte)
                elif guard=='following_missing':pte=0
                elif guard=='following_readonly':pte=0x1000005
                t.put(u,pt,pte)
        return u
    ref=fresh(False);ref.emu_start(ip,end,count=20)
    expected={n:ref.reg_read(r) for n,r in t.REGS.items()};expected_flags=ref.reg_read(UC_X86_REG_EFLAGS);expected_memory=bytes(ref.mem_read(pointer,4))
    u=fresh(True);writes=[];reads=[];seen=[];cold=guard is not None and guard!='following_readonly';critical=[False];interrupt_after=[False];aborted=[False]
    def code(cpu,at,size,unused):
        seen.append(at)
        if at==ip and len(seen)>1 and cold:cpu.emu_stop();return
        if critical[0] and not writes and not aborted[0]:assert not cpu.reg_read(UC_X86_REG_EFLAGS)&0x200,('Interrupt window between compare and write',guard,hex(at))
        if writes and cpu.reg_read(UC_X86_REG_EFLAGS)&0x200:interrupt_after[0]=True
    def read(cpu,access,at,size,value,unused):
        if pointer<=at<pointer+4:
            assert not cpu.reg_read(UC_X86_REG_EFLAGS)&0x200
            critical[0]=True;reads.append(at)
    def write(cpu,access,at,size,value,unused):
        # Cold rollback has abandoned the atomic update. Restoring the old IF
        # during its epilogue is allowed; it must publish no operand write.
        if ip<=at<end:aborted[0]=True
        if pointer<=at<pointer+4:
            assert not cpu.reg_read(UC_X86_REG_EFLAGS)&0x200
            writes.append((at,size,value&0xffffffff))
    u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_READ,read);u.hook_add(UC_HOOK_MEM_WRITE,write)
    u.emu_start(ip,end,count=10000)
    got={n:u.reg_read(r) for n,r in t.REGS.items()}
    if cold:
        assert u.reg_read(UC_X86_REG_EIP)==ip and got==values and u.reg_read(UC_X86_REG_EFLAGS)==flags
        assert not writes and t.get(u,pointer)==old and bytes(u.mem_read(ip,len(original)))==original
    else:
        assert u.reg_read(UC_X86_REG_EIP)==end and got==expected
        assert u.reg_read(UC_X86_REG_EFLAGS)==expected_flags and bytes(u.mem_read(pointer,4))==expected_memory
        assert len(writes)==1 and writes[0][0:2]==(pointer,4),('Failed CMPXCHG must still perform writeback',writes)
        assert interrupt_after[0]==bool(flags&0x200)
    return dict(base=hex(base),match=match,initial_if=bool(flags&0x200),guard=guard,passed=True)

def main():
    raw,m=delta();count=0;rows=[];sources=collections.defaultdict(dict)
    manifest=load(R/'installer-v19/ntoskrnl.exe.manifest.json')
    for x in manifest['items']:
        if x.get('domain')=='driver':sources[x['module']['sha256']][x['rva']]=x
    work=[]
    for row in load(O/'direct-drivers.json')['modules']:
        if row.get('path'):work.append((row['module'],Path(row['path']).read_bytes(),row['selected'],sources[row['original_sha256']]))
    for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
        meta=load(O/(name+'.manifest.json'));items={x['rva']:x for x in meta['items'] if x.get('domain','kernel')=='kernel'}
        work.append((name,(O/name).read_bytes(),meta['direct_privileged_backend']['selected'],items))
    kinds=collections.Counter();legacy_cases=0
    for name,binary,plans,items in work:
        coverage={at:plan for plan in plans for at in plan.get('optimized_instruction_rvas',[plan['rva']])}
        for at,x in items.items():
            if x['op']!='cmpxchg':continue
            assert at in coverage,(name,hex(at));plan=coverage[at];decoded=list(d.MD.disasm(bytes.fromhex(plan['thunk_bytes']),plan['thunk_rva']))
            assert any(i.mnemonic=='cli' for i in decoded) and any(i.mnemonic=='popfd' for i in decoded)
            assert not any(i.mnemonic.removeprefix('lock ') in ('cmpxchg','xadd','bswap','cpuid','sti') or 'fs:' in i.op_str for i in decoded)
            kind='lock' if x['bytes'].startswith('f0') else 'unlocked';kinds[kind]+=1
            rows.append(dict(module=name,rva=hex(at),kind=kind,helper_rva=hex(plan['thunk_rva']),output_sha256=d.sha(binary)))
            if plan.get('op')=='cmpxchg':
                for seed in range(16):t.trial(binary,plan,0xf1400000 if seed%2 else 0x80400000,seed);legacy_cases+=1
                for guard in ('pde_missing','pte_missing','readonly','cow','prototype','large','mmio','outside','cache'):
                    t.trial(binary,plan,0x80400000,1,guard);legacy_cases+=1
    assert kinds=={'lock':67,'unlocked':174};count+=legacy_cases
    print('All 241 routes / legacy compare, flags and fault guards PASS',legacy_cases,flush=True)
    for base in (0x80400000,0xf1400000):
        for family,cpus in ((3,1),(4,1),(5,1),(6,1),(3,2),(3,0)):
            a.selector(raw,m['direct_privileged_backend'],base,family,cpus);count+=1
        a.selector(raw,m['direct_privileged_backend'],base,3,1,True);count+=1
    values=(0,1,0x7fffffff,0x80000000,0xffffffff,0x12345678,0xff,0xffffff00);actual=[]
    for base in (0x80400000,0xf1400000):
        for n,old in enumerate(values):
            for match in (False,True):
                for flags in (2,0x202,0xcd7,0x8d7):
                    actual.append(actual_case(raw,m,base,old,values[(n+3)%8],match,flags));count+=1
        for match in (False,True):
            for guard in ('pde_missing','pte_missing','readonly','cow','prototype','large','cache','mmio','outside','cross_page','following_missing','following_readonly'):
                actual.append(actual_case(raw,m,base,0x12345678,0x87654321,match,0x6d7,guard));count+=1
    report=dict(status='PASS',cases=count,legacy_cases=legacy_cases,new_helper_cases=len(actual),cmpxchg_sites=dict(kinds),coverage=rows,new_helper_results=actual,
       kernel_sha256=d.sha(raw),delta_proof=m['v32_cmpxchg_completion'],selector_cases=14,
       inherited_exact_or_unchanged_code_evidence=str(R/'reports/direct-386-v31/report.json'),
       interrupt_model='IF is checked on every helper instruction between operand read and write; original IF is restored after commit. Hardware interrupt delivery and NMI are not modeled.',
       limitations='Single family-3 processor, ordinary admitted RAM; no live boot/fresh-install validation')
    (R/'reports/iteration32-cmpxchg-tests.json').write_text(json.dumps(report,indent=2)+'\n');print('CMPXCHG',dict(kinds),'cases',count,'PASS',flush=True)
if __name__=='__main__':main()
