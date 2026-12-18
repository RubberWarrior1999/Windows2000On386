"""Offline W2K prototype tests; MM/dispatcher integration is explicitly modeled."""
import collections, json, random, struct
import inspect
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
import test_interlocked_v34 as prior
from test_user_native_atomics_v33 import ring3, STACK, TEB, PEB
from unicorn import *
from unicorn.x86_const import *

R=d.R; O=R/'cas-syscall-lab-v36'; M=json.loads((O/'manifest.json').read_text())
MAGIC=int(M['private_class'],16); S=0x72008000; F=0x7200a000; END=0x61000000; THREAD=0x7200c000

# The inherited selector fixture mapped a separate KERNEL32 for guards against
# KERNEL32 imports. These new guards refer to NTDLL; mapping KERNEL32 over the
# image under test would erase its selector. Keep the independent expectations.
selector_source=inspect.getsource(prior.selector)
old="    if any(x.get('import_guards') for x in row['selected']):\n        kr=t.loaded((R/'expanded/kernel32.dll').read_bytes(),0x7c570000);mapping(0x7c570000,len(kr));u.mem_write(0x7c570000,kr)\n"
assert old in selector_source
selector_source=selector_source.replace(old,'')
selector_scope=dict(prior.__dict__);exec(compile(selector_source,'<CAS NTDLL guard selector fixture>','exec'),selector_scope)
selector_test=selector_scope['selector']


def machine(k,base):
    raw=Path(k['path']).read_bytes();assert d.sha(raw)==k['sha256']
    image=t.loaded(raw,base);u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    mapping(base,len(image));u.mem_write(base,image)
    for a,n in ((0,4096),(S-4096,0x6000),(END,4096)):mapping(a,n)
    return u,mapping


def helper(k,base,case,seed):
    u,mapping=machine(k,base);rng=random.Random(seed)
    a=0x21003fff if case in ('cross','cross_cow','mm_changes_first') else 0x21003040
    if case=='unaligned':a+=1
    if case=='low':a=16
    if case=='overflow':a=0xfffffffe
    if case=='probe':a=0x7fff0000
    pages=sorted({a&~4095,(a+3)&0xfffff000}) if a<0xfffffffc else [a&~4095]
    table=[]
    for n,pg in enumerate(pages):
        mapping(pg,4096);pd=0xc0300000+(pg>>22)*4;pt=0xc0000000+((pg>>10)&0x3ffffc)
        mapping(pd,4);mapping(pt,4);t.put(u,pd,0x1100007);bits=7
        if case in ('cow','cross_cow','mm_failure','mm_positive','mm_no_rights'):bits=0x205
        if case=='mm_changes_first' and n==1:bits=0x205
        if case=='absent':bits=0
        if case=='absent_pde':t.put(u,pd,0)
        if case=='supervisor':bits=3
        if case=='supervisor_pde':t.put(u,pd,0x1100003)
        if case=='large':t.put(u,pd,0x1100087)
        if case=='cache_pde':t.put(u,pd,0x1100017)
        if case=='cache_pte':bits=0x17
        if case=='prototype':bits=0x407
        physical=0xa0000 if case=='mmio' else 0x2000000 if case=='above_ram' else 0x1100000+n*4096
        t.put(u,pt,physical|bits);table.append((pd,pt,physical))
    old=(0,0xffffffff,0x80000000,0xc0000005,0x7fffffff,rng.getrandbits(32))[seed%6]
    expected=old if seed%2 else old^0x101;desired=rng.getrandbits(32)
    if a<0xfffffffc:t.put(u,a,old)
    for n,v in enumerate((END,MAGIC,a,desired,expected)):t.put(u,S+4*n,v)
    savedflags=2 if case=='if_clear' else (0xed7 if seed%2 else 0x202)
    t.put(u,F+0x70,0x646|(seed&1));t.put(u,base+k['exports']['MmUserProbeAddress'],0x7fff0000)
    u.reg_write(UC_X86_REG_EBP,F);u.reg_write(UC_X86_REG_ESP,S);u.reg_write(UC_X86_REG_EFLAGS,savedflags)
    saved={r:rng.getrandbits(32) for r in (UC_X86_REG_EBX,UC_X86_REG_ESI,UC_X86_REG_EDI)}
    for r,v in saved.items():u.reg_write(r,v)
    if case=='irql':u.mem_write(0x24,b'\x02')
    calls=[];writes=[];steps=[0]
    def hook(cpu,pc,size,_):
        if pc==END:cpu.emu_stop();return
        steps[0]+=1
        if pc!=base+k['memory_manager_rva']:return
        sp=cpu.reg_read(UC_X86_REG_ESP);args=[t.get(cpu,sp+4+4*j) for j in range(4)];calls.append(args)
        assert args[0]==1 and args[2:]==[1,F] and args[1] in (a,a+3)
        assert cpu.reg_read(UC_X86_REG_EFLAGS)&0x200
        status=0xc0000017 if case=='mm_failure' else 0x100 if case=='mm_positive' else 0
        if status<0x80000000 and case!='mm_no_rights':
            for pd,pt,physical in table:
                if pt==0xc0000000+((args[1]>>10)&0x3ffffc):t.put(cpu,pd,0x1100007);t.put(cpu,pt,physical|7)
            if case=='mm_changes_first' and len(calls)==1:t.put(cpu,table[0][1],table[0][2]|0x205)
        cpu.reg_write(UC_X86_REG_EAX,status);cpu.reg_write(UC_X86_REG_ECX,0xeeeeeeee);cpu.reg_write(UC_X86_REG_EDX,0xdddddddd)
        cpu.reg_write(UC_X86_REG_ESP,sp+20);cpu.reg_write(UC_X86_REG_EIP,t.get(cpu,sp))
    def write(cpu,access,address,size,value,_):
        if any(pg<=address<pg+4096 for pg in pages):
            assert not cpu.reg_read(UC_X86_REG_EFLAGS)&0x200
            writes.extend(range(address,address+size))
    u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_WRITE,write)
    u.emu_start(base+k['helper_rva'],END+1,count=4000)
    bad=case in ('mm_failure','mm_no_rights','low','overflow','probe','supervisor','supervisor_pde','large','cache_pde','cache_pte','prototype','mmio','above_ram','irql','if_clear')
    assert u.reg_read(UC_X86_REG_EIP)==END,(case,hex(u.reg_read(UC_X86_REG_EIP)))
    assert bool(t.get(u,F+0x70)&1)==bad,(case,calls)
    assert (t.get(u,F+0x70)&~1)==0x646
    assert u.reg_read(UC_X86_REG_ESP)==S+20 and u.reg_read(UC_X86_REG_EBP)==F
    assert u.reg_read(UC_X86_REG_EFLAGS)==savedflags
    for r,v in saved.items():assert u.reg_read(r)==v
    if bad:
        assert not writes
        assert u.reg_read(UC_X86_REG_EAX)==(0xc0000017 if case=='mm_failure' else 0xc0000005)
    else:
        assert u.reg_read(UC_X86_REG_EAX)==old and t.get(u,a)==(desired if old==expected else old)
        assert writes==list(range(a,a+4)),('One failed-or-successful operand write cycle',case,writes)
    if case=='mm_no_rights':assert len(calls)==6
    if case=='mm_changes_first':assert len(calls)==2
    return steps[0]


def gate(k,base,kind,tag=MAGIC):
    u,mapping=machine(k,base);t.put(u,0x124,THREAD);u.mem_write(0x138,b'\x03')
    t.put(u,THREAD+0x128,F);u.mem_write(THREAD+0x134,b'\x01')
    t.put(u,F+0x6c,0x1b);t.put(u,F+0x70,0x202);t.put(u,F+0x68,M['query_return'])
    u.mem_write(base+k['exports']['KeNumberProcessors'],b'\x01')
    if kind=='cpu4':u.mem_write(0x138,b'\x04')
    if kind=='cpu5':u.mem_write(0x138,b'\x05')
    if kind=='smp':u.mem_write(base+k['exports']['KeNumberProcessors'],b'\x02')
    if kind=='kernel':u.mem_write(THREAD+0x134,b'\x00')
    if kind=='wrong_frame':t.put(u,THREAD+0x128,F+16)
    if kind=='wrong_cs':t.put(u,F+0x6c,8)
    if kind=='vm86':t.put(u,F+0x70,0x20202)
    if kind=='wrong_stub':t.put(u,F+0x68,M['query_return']+16)
    for j,v in enumerate((END,tag,0x21003000,0x11223344,0)):t.put(u,S+4*j,v)
    initial={n:0x11111111*(j+1)&0xffffffff for j,n in enumerate(t.REGS)};initial.update(esp=S,ebp=F)
    for n,v in initial.items():u.reg_write(t.REGS[n],v)
    flags=0xed7;u.reg_write(UC_X86_REG_EFLAGS,flags)
    ends=(base+k['helper_rva'],base+k['qsi_native_rva']);steps=[0]
    def hook(cpu,pc,size,_):
        if pc in ends:cpu.emu_stop()
        else:steps[0]+=1
    u.hook_add(UC_HOOK_CODE,hook);u.emu_start(base+k['qsi_entry_rva'],END,count=500)
    admitted=kind=='private' and tag==MAGIC
    assert u.reg_read(UC_X86_REG_EIP)==ends[0 if admitted else 1],(kind,hex(tag))
    expected=dict(initial)
    if not admitted:
        expected.update(esp=S-8,ebp=S-4)
        assert t.get(u,S-4)==F and t.get(u,S-8)==0xffffffff
    assert {n:u.reg_read(r) for n,r in t.REGS.items()}==expected
    assert u.reg_read(UC_X86_REG_EFLAGS)==flags
    assert [t.get(u,S+4*j) for j in range(5)]==[END,tag,0x21003000,0x11223344,0]
    return steps[0]


def function(row,base,seed,patched,status_error=False):
    raw=Path(row['path']).read_bytes();image=t.loaded(raw,base);u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    mapping(base,len(image));u.mem_write(base,image);mapping(STACK-8192,16384);mapping(TEB,4096);mapping(PEB,4096)
    nr=Path(M['ntdll_selection']['path']).read_bytes();nb=M['ntdll_selection']['original_base'];ni=t.loaded(nr,nb)
    mapping(nb,len(ni));u.mem_write(nb,ni);t.put(u,base+row['query_iat'],M['query_stub'])
    rng=random.Random(seed);edge=(0,1,0xffffffff,0x80000000,0xc0000005,0x7fffffff,0x12345678,0xff)
    old=edge[seed%8];expected=old if seed&1 else old^0x80000000;desired=edge[(seed//8)%8]
    target=0x45000140;mapping(target,4);t.put(u,target,old)
    initial={n:rng.getrandbits(32) for n in t.REGS};initial.update(esp=STACK,ebp=STACK+0x100)
    sentinel=0x46000000;mapping(sentinel,4096)
    for n,v in enumerate((sentinel,target,desired,expected)):t.put(u,STACK+4*n,v)
    flags=(0x202,0xed7,0x602,0x647)[seed%4];calls=[];end=[]
    if patched:
        for patch in row['selected'][0]['patches']:u.mem_write(base+patch['rva'],bytes.fromhex(patch['after']))
    def hook(cpu,pc,size,_):
        if pc==sentinel:end.append(pc);cpu.emu_stop();return
        if pc==M['query_return']-2:
            assert cpu.reg_read(UC_X86_REG_CS)==0x1b
            sp=cpu.reg_read(UC_X86_REG_ESP);args=[t.get(cpu,sp+4+4*j) for j in range(4)]
            assert args==[MAGIC,target,desired,expected];calls.append(args)
            # Dispatcher/MM boundary is modeled; the actual private helper is
            # independently executed above with permissions and page changes.
            if not status_error:t.put(cpu,target,desired if expected==old else old)
            cpu.reg_write(UC_X86_REG_EAX,0xc0000005 if status_error else old)
            f=cpu.reg_read(UC_X86_REG_EFLAGS);cpu.reg_write(UC_X86_REG_EFLAGS,(f|1) if status_error else (f&~1))
            cpu.reg_write(UC_X86_REG_EIP,M['query_return'])
    u.hook_add(UC_HOOK_CODE,hook)
    start=ring3(u,mapping,base+row['original_cas_rva'],initial,flags)
    u.emu_start(start,sentinel+1,count=1000)
    assert end and bool(calls)==patched
    result=({n:u.reg_read(r) for n,r in t.REGS.items()},u.reg_read(UC_X86_REG_EFLAGS),t.get(u,target))
    assert u.reg_read(UC_X86_REG_CS)==0x1b
    return result


def main():
    cases=collections.Counter();costs=[]
    conditions=('normal','unaligned','cross','absent','absent_pde','cow','cross_cow','mm_failure','mm_positive','mm_no_rights','mm_changes_first','low','overflow','probe','supervisor','supervisor_pde','large','cache_pde','cache_pte','prototype','mmio','above_ram','irql','if_clear')
    for k in M['kernels']:
        for base in (0x80400000,0x81400000):
            for case in conditions:
                for seed in range(12):
                    steps=helper(k,base,case,seed);cases['kernel_helper']+=1
                    if case=='normal' and seed<2:costs.append(dict(kernel=k['name'],base=hex(base),comparison='success' if seed&1 else 'failure',helper_instructions=steps))
            for kind in ('private','cpu4','cpu5','smp','kernel','wrong_frame','wrong_cs','vm86','wrong_stub'):
                gate(k,base,kind);cases['gate']+=1
            for tag in list(range(256))+[0xffffffff,MAGIC-1,MAGIC+1]:
                gate(k,base,'public',tag);cases['public_gate_equivalence']+=1
        print(k['name'],'kernel helper / public gate PASS',flush=True)
    for row in M['modules']:
        for base in (row['original_base'],row['original_base']+0x200000):
            scenarios=[{},dict(family=4),dict(cpus=2),dict(failure='initial'),dict(failure='restore'),dict(bad_identity=True),dict(corrupt='opcode'),dict(corrupt='import'),dict(corrupt='implementation',implementation_pointer=M['query_stub'])]
            for args in scenarios:selector_test(row,base,**args);cases['process_selector']+=1
            for seed in range(64):
                normal=function(row,base,seed,False)
                assert function(row,base,seed,True)==normal,(row['path'],seed,'success-channel')
                assert function(row,base,seed,True,True)==normal,(row['path'],seed,'error-fallback')
                cases['ring3_native_oracle']+=2
        print(Path(row['path']).name,'CPL3/selector/oracle PASS',flush=True)
    report=dict(status='PASS',prototype_only=True,cases=sum(cases.values()),by_category=dict(cases),
        kernel_hashes=[dict(name=k['name'],sha256=k['sha256']) for k in M['kernels']],
        user_hashes=[dict(path=r['path'],sha256=r['sha256']) for r in M['modules']],
        helper_counts_only=costs,mm_and_syscall_boundary_modeled=True,
        observed_old_values_include_ntstatus_bit_patterns=True,ordinary_qsi_gate_state_preserved=True,
        errors_fall_back_to_original_cmpxchg=True,vm_modified=False,live_boot_tested=False,
        limitations=M['not_claimed'])
    (O/'tests.json').write_text(json.dumps(report,indent=2)+'\n')
    M['status']='OFFLINE_TESTED_NOT_INSTALLED';M['tests']=str(O/'tests.json')
    (O/'manifest.json').write_text(json.dumps(M,indent=2)+'\n')
    print('PASS',report['cases'],dict(cases),flush=True)


if __name__=='__main__':main()
