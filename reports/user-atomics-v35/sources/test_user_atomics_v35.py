"""Final user PE execution in CPL3, including late import/code hooks.

Compare normal post-discard GPRs/flags/memory/stack against the actual original
KERNEL32 routines. Operand faults compare GPRs/flags and bad address; PCs of
replacement calls change. Selectors model NtProtect using actual RX pages.
"""
import json,struct,random,collections
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
from test_user_native_atomics_v33 import ring3,STACK,TEB,PEB,native as old_native
from test_interlocked_v34 import selector as select_trial,inline as inline_trial
from build_user_atomics_v35 import FUNCTIONS,KERNEL32_BASE
from unicorn import *
from unicorn.x86_const import *
R=d.R;O=R/'installer-v35';KERNEL=(R/'expanded/kernel32.dll').read_bytes();KI=t.loaded(KERNEL,KERNEL32_BASE)
HOOK=0x47000000;EDGE=(0,1,0xf,0x10,0x7fffffff,0x80000000,0xffffffff,0x12345678)

def bases(row):
    nt=json.loads((R/'installer-v34/interlocked.json').read_text())['ntdll_selection'];nb=nt['original_base'];size=nt['image_size']
    b=row['original_base'];n=row['image_size']
    preferred=b if not (b<nb+size and b+n>nb or b<KERNEL32_BASE+len(KI) and b+n>KERNEL32_BASE) else 0x50000000
    return preferred,0x52000000

def call_trial(row,plan,base,seed,patched,hook=None,fault=None,up=False,delta_override=None):
    raw=Path(row['path']).read_bytes();image=t.loaded(raw,base);u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    mapping(base,len(image));u.mem_write(base,image);mapping(KERNEL32_BASE,len(KI));u.mem_write(KERNEL32_BASE,KI)
    mapping(STACK-8192,16384);mapping(TEB,4096);mapping(PEB,4096);mapping(HOOK,4096)
    f=FUNCTIONS[plan['operation']];ptr=KERNEL32_BASE+f['rva'];iat=base+plan['import_guards'][0]['iat_rva'];target=0x45000140
    values={n:random.Random(seed+97*j).getrandbits(32) for j,n in enumerate(t.REGS)};values.update(esp=STACK,ebp=STACK+0x100)
    t.put(u,STACK,target);delta=EDGE[(seed+3)%8] if delta_override is None else delta_override
    if f['args']==8:t.put(u,STACK+4,delta)
    if fault!='unmapped':mapping(target,4);t.put(u,target,EDGE[seed%8])
    if fault=='readonly':u.mem_protect(target&~4095,4096,UC_PROT_READ)
    t.put(u,iat,ptr)
    if up:u.mem_write(ptr+f['lock_offset'],b'\x90')
    if patched:
        for patch in plan['patches']:u.mem_write(base+patch['rva'],bytes.fromhex(patch['after']))
    # A hook is installed after selection, so the new per-call guard must relay.
    hook_entry=[]
    if hook:
        body=d.asm(f'mov ecx,[esp+4]; add dword ptr [ecx],7; mov edx,0xa5a5a5a5; mov eax,0x31415926; xor ebx,ebx; ret {f["args"]}',HOOK)
        u.mem_write(HOOK,body)
        if hook=='iat':t.put(u,iat,HOOK)
        elif hook=='code':u.mem_write(ptr,d.jump(ptr,HOOK,5))
        elif hook=='null':t.put(u,iat,0)
        else:raise ValueError(hook)
    stops={base+at+len(bytes.fromhex(next(x['bytes'] for x in plan['proof']['instructions'] if x['rva']==at))) for at in plan['proof']['kill_rvas']}
    seen=[];invalid=[];data_writes=[];flags=(0x202,0xed7,2,0xcd7)[seed%4]
    def code(cpu,at,size,_):
        if at in stops:seen.append(at);cpu.emu_stop()
        if at==HOOK:
            got={n:cpu.reg_read(r) for n,r in t.REGS.items()};expected=dict(values,esp=STACK-4)
            assert got==expected,(row['module'],plan['operation'],hook,'hook entry registers',got,expected)
            assert cpu.reg_read(UC_X86_REG_EFLAGS)==flags
            assert t.get(cpu,STACK)==target
            if f['args']==8:assert t.get(cpu,STACK+4)==delta
            hook_entry.append(True)
    def bad(cpu,access,at,size,value,_):invalid.append((access,at,size,cpu.reg_read(UC_X86_REG_EIP)));return False
    u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_INVALID,bad)
    u.hook_add(UC_HOOK_MEM_WRITE,lambda cpu,access,at,size,value,_:data_writes.append((at,size,value&0xffffffff)) if target<=at<target+4 else None)
    start=ring3(u,mapping,base+plan['rva'],values,flags)
    # A zero `until` would stop before fetching a null hook target, masking its
    # execution fault. Use an unreachable nonzero sentinel instead.
    try:u.emu_start(start,0x49000000,count=3000)
    except UcError:assert (fault or hook=='null') and invalid,(row['module'],hex(plan['rva']),hook,fault)
    assert u.reg_read(UC_X86_REG_CS)==0x1b
    if fault or hook=='null':
        assert invalid and not seen
        if fault:assert invalid[0][1]==target
        else:assert invalid[0][1]==0
    else:assert seen and not invalid and bool(hook_entry)==bool(hook)
    return dict(regs={n:u.reg_read(r) for n,r in t.REGS.items()},flags=u.reg_read(UC_X86_REG_EFLAGS),
        fault=[x[:3] for x in invalid],data=bytes(u.mem_read(target,4)).hex() if fault!='unmapped' else None,writes=data_writes)

def main():
    manifest=json.loads((O/'user-atomics.json').read_text());cases=0;rows=[]
    for row in manifest['modules']:
        assert d.sha(Path(row['path']).read_bytes())==row['sha256'];count=0;bp,br=bases(row)
        for base in (bp,br):
            for family,cpus in ((3,1),(4,1),(6,1),(3,2),(3,0)):select_trial(row,base,family,cpus);count+=1
            for failure in ('initial','restore'):
                for corrupt in (None,'opcode','proof'):select_trial(row,base,failure=failure,corrupt=corrupt);count+=1
            select_trial(row,base,corrupt='opcode');select_trial(row,base,corrupt='proof');select_trial(row,base,bad_identity=True);count+=3
            if row['helpers']:
                select_trial(row,base,corrupt='import');select_trial(row,base,corrupt='implementation');select_trial(row,base,loader_prefix=True);count+=3
        unique={}
        for plan in row['selected']:
            if plan['kind']=='imported_atomic_discarded':
                for seed in range(16):
                    base=bp if seed%2 else br
                    assert call_trial(row,plan,base,seed,False)==call_trial(row,plan,base,seed,True),(row['module'],plan['operation'],hex(plan['rva']),seed);count+=1
                for fault in ('readonly','unmapped'):
                    assert call_trial(row,plan,bp,3,False,fault=fault)==call_trial(row,plan,bp,3,True,fault=fault),(row['module'],plan['operation'],hex(plan['rva']),fault);count+=1
                unique.setdefault((plan['operation'],plan['thunk_rva']),plan)
            elif plan['kind']=='v33_native_add':
                for seed in range(16):
                    base=bp if seed%2 else br
                    assert old_native(row,plan,base,seed,False)==old_native(row,plan,base,seed,True);count+=1
                for seed in (0,7):
                    assert old_native(row,plan,bp,seed,False,True)==old_native(row,plan,bp,seed,True,True);count+=1
            else:
                assert plan['kind']=='discarded_incdec'
                for seed in range(16):
                    base=bp if seed%2 else br
                    assert inline_trial(row,plan,base,seed,False)==inline_trial(row,plan,base,seed,True),(row['module'],hex(plan['rva']),seed);count+=1
                for fault in ('readonly','unmapped'):
                    assert inline_trial(row,plan,bp,3,False,fault)==inline_trial(row,plan,bp,3,True,fault);count+=1
        for plan in unique.values():
            for base in (bp,br):
                for hook in ('iat','code','null'):
                    assert call_trial(row,plan,base,1,False,hook=hook)==call_trial(row,plan,base,1,True,hook=hook),(row['module'],plan['operation'],hook);count+=1
                assert call_trial(row,plan,base,7,False,up=True)==call_trial(row,plan,base,7,True,up=True);count+=1
            if plan['operation']=='InterlockedExchangeAdd':
                for seed in range(8):
                    for delta in EDGE:
                        assert call_trial(row,plan,bp,seed,False,delta_override=delta)==call_trial(row,plan,bp,seed,True,delta_override=delta);count+=1
        cases+=count;rows.append(dict(module=row['module'],sha256=row['sha256'],sites=len(row['selected']),helpers=len(row['helpers']),cases=count,passed=True))
        print(row['module'],count,'PASS; cumulative',cases,flush=True)
    result=dict(status='PASS',cases=cases,modules=rows,scope='Final PE bytes in actual CPL3; full post-discard registers, flags, memory/write cycles and argument cleanup; native/UP callees, dynamic IAT/code/null hooks, relocations and RX selector failures/rollback',
        fault_contract='Imported calls compare bad address, GPRs/flags and memory, but internal fault EIP/call return PC change. Inline changes compare exact synchronous fault EIP/state.',
        model='NtProtect outcomes/page permissions and NTDLL CPU choice modeled; native opcodes and CPL3 executed in Unicorn; no real Windows boot or wall-clock benchmark',vm_modified=False,live_boot_tested=False)
    (R/'reports/iteration35-user-tests.json').write_text(json.dumps(result,indent=2)+'\n');print(cases,'USER CASES PASS',flush=True)
if __name__=='__main__':main()
