"""Final-PE selector, all-register loop equivalence and exact cold fault states.

Paging structures and loader imports are explicit fixtures. These checks do
not replace a live 386 boot/paging test or promise debugger/NMI transparency.
"""
import json,random,struct,collections
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
from unicorn import *
from unicorn.x86_const import *

R=d.R;O=R/'installer-v38';M=json.loads((O/'fltmgr-bts.json').read_text());PLAN=M['plan']
RAW=Path(M['path']).read_bytes();ORIG=Path(M['source']).read_bytes()
assert d.sha(RAW)==M['sha256'] and d.sha(ORIG)==M['source_sha256']
S=0x93008100;END=0x61000000


def machine(base,kernel,kbase):
    u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    for va,raw in ((base,RAW),(kbase,Path(kernel['path']).read_bytes())):
        image=t.loaded(raw,va);mapping(va,len(image));u.mem_write(va,image)
    mapping(0,4096);u.mem_write(0x138,b'\x03');mapping(S-8192,16384);mapping(END,4096)
    t.put(u,base+M['cpu_iat_rva'],kbase+kernel['cpu_rva']);u.mem_write(kbase+kernel['cpu_rva'],b'\x01')
    t.put(u,base+M['cas_iat_rva'],kbase+kernel['cas_rva'])
    return u,mapping


def select(base,kernel,kbase,family=3,cpus=1,variant=0,corrupt=None):
    u,mapping=machine(base,kernel,kbase);u.mem_write(0x138,bytes([family]));u.mem_write(kbase+kernel['cpu_rva'],bytes([cpus]))
    u.mem_write(kbase+kernel['cas_rva'],bytes.fromhex(kernel['cas_variants'][variant]))
    if corrupt=='kernel_checksum':t.put(u,kbase+kernel['nt_offset']+0x58,kernel['checksum']^1)
    if corrupt=='kernel_opcode':u.mem_write(kbase+kernel['cas_rva'],b'\xcc')
    if corrupt=='cas_iat':t.put(u,base+M['cas_iat_rva'],kbase+kernel['cas_rva']+1)
    if corrupt=='cpu_null':t.put(u,base+M['cpu_iat_rva'],0)
    if corrupt=='driver_prefix':u.mem_write(base+PLAN['patch_rva'],b'\xcc')
    if corrupt=='driver_read':u.mem_write(base+PLAN['original_read_rva'],b'\xcc')
    if corrupt=='driver_call':u.mem_write(base+PLAN['original_call_rva'],b'\xcc')
    if corrupt=='driver_tail':u.mem_write(base+PLAN['success_rva'],b'\xcc')
    if corrupt=='driver_relocation':t.put(u,base+0x19553,t.get(u,base+0x19553)+4)
    p=d.pefile.PE(data=RAW);before=bytes(u.mem_read(base,p.OPTIONAL_HEADER.SizeOfImage))
    values={n:(j+1)*0x12345678&0xffffffff for j,n in enumerate(t.REGS)};values.update(esp=S,ebp=S+0x100)
    for n,v in values.items():u.reg_write(t.REGS[n],v)
    flags=0xed7;u.reg_write(UC_X86_REG_EFLAGS,flags)
    u.emu_start(base+M['entry_rva'],base+M['original_entry_rva'],count=2000)
    assert u.reg_read(UC_X86_REG_EIP)==base+M['original_entry_rva']
    assert {n:u.reg_read(r) for n,r in t.REGS.items()}==values
    assert u.reg_read(UC_X86_REG_EFLAGS)==flags
    enabled=family==3 and cpus==1 and corrupt is None
    expected=bytearray(before)
    if enabled:
        at=PLAN['patch_rva'];expected[at:at+5]=d.jump(at,PLAN['helper_rva'])
        struct.pack_into('<I',expected,M['flag_rva'],1)
    assert bytes(u.mem_read(base,len(expected)))==bytes(expected),(hex(base),kernel['name'],variant,corrupt,family,cpus)
    assert bytes(u.mem_read(base+0x19551,6))==before[0x19551:0x19557], 'Original indirect CALL and its relocation stay intact'


def tables(u,mapping,va,pte=0x01000003,pde=0x01000003):
    pd=0xc0300000+(va>>22)*4;pt=0xc0000000+((va>>10)&0x3ffffc)
    mapping(pd,4);mapping(pt,4);t.put(u,pd,pde);t.put(u,pt,pte)


def function(base,kernel,kbase,seed,patched,case='normal',race=False,stop_loop=False,runtime_kernel=False,operand_override=None):
    u,mapping=machine(base,kernel,kbase);rng=random.Random(seed)
    edges=(0,1,2,3,0xffffffff,0xfffffffe,0x80000000,0x80000001,0x12345678,0x12345679)
    old=edges[seed%len(edges)];changed=edges[(seed+3)%len(edges)]^0x23456000
    if operand_override is not None:old=operand_override&0xffffffff
    stack=S if case!='stack_edge' else (S&~4095)+0x34
    if case=='stack_guard_push':stack=(S&~4095)+0xc
    target=0x81000140
    if case=='user':target=0x11000140
    if case=='unaligned':target+=1
    if case in ('cross_missing','cross_readonly','cross'):target=0x81000fff
    if case=='stack_overlap':target=stack-24
    if case=='selfmap':target=0xc0010040
    if case=='own_image':target=base+0x1000
    if case=='low':target=0x40
    if case!='unmapped':
        if case=='cross_missing':mapping(target&~4095,4096);u.mem_write(target,b'\x11')
        else:
            mapping(target,4);t.put(u,target,old)
    pte=0x01000003;pde=0x01000003
    if case=='pde_missing':pde=0
    if case=='pte_missing':pte=0
    if case=='pde_readonly':pde&=~2
    if case=='readonly':pte&=~2
    if case=='cow':pte=0x01000201
    if case=='prototype':pte=0x01000403
    if case=='large':pde|=0x80
    if case=='pde_cache':pde|=0x10
    if case=='pte_cache':pte|=0x10
    if case=='pde_user':pde|=4
    if case=='pte_user':pte|=4
    if case=='mmio':pte=0x000b8003
    if case=='above_ram':pte=0x02000003
    tables(u,mapping,target,pte,pde)
    if case=='readonly':u.mem_protect(target&~4095,4096,UC_PROT_READ)
    if case=='cross_readonly':u.mem_protect((target+3)&~4095,4096,UC_PROT_READ)
    # Existing boot-selected kernel CAS helper also validates its argument-stack
    # reads. Model all current stack pages if that exact runtime form is used.
    for va in range((stack-4096)&~4095,(stack+4096)&~4095,4096):tables(u,mapping,va)
    if runtime_kernel:u.mem_write(kbase+kernel['cas_rva'],bytes.fromhex(kernel['cas_variants'][1]))
    if patched:u.mem_write(base+PLAN['patch_rva'],d.jump(PLAN['patch_rva'],PLAN['helper_rva']))
    t.put(u,stack,END);t.put(u,stack+4,target)
    values={n:rng.getrandbits(32) for n in t.REGS};values.update(esp=stack,ebp=stack+0x100)
    for n,v in values.items():u.reg_write(t.REGS[n],v)
    flags=(0x202,0x647,0xed7,0x602,2,0x447,0xcd7,0x402)[seed%8]
    u.reg_write(UC_X86_REG_EFLAGS,flags)
    if case=='stack_guard_push':u.mem_unmap((stack&~4095)-4096,4096)
    invalid=[];finished=[];injected=[];atomic=[];loopstates=[];cold=[];steps=[0];reads=[]
    helper_lo=base+PLAN['helper_rva'];helper_hi=helper_lo+M['helper_size']
    bts=next(i.address for i in d.MD.disasm(bytes.fromhex(M['helper_bytes']),helper_lo) if i.mnemonic=='lock bts')
    def state(cpu):
        sp=cpu.reg_read(UC_X86_REG_ESP)
        try:live=bytes(cpu.mem_read(sp,24)).hex()
        except UcError:live=None
        return dict(regs={n:cpu.reg_read(r) for n,r in t.REGS.items()},flags=cpu.reg_read(UC_X86_REG_EFLAGS),
                    eip=cpu.reg_read(UC_X86_REG_EIP),live_stack=live)
    def code(cpu,pc,size,_):
        if pc==END:finished.append(state(cpu));cpu.emu_stop();return
        steps[0]+=1
        if race and pc==base+PLAN['patch_rva'] and not injected and cpu.reg_read(UC_X86_REG_EFLAGS)&0x200:
            t.put(cpu,target,changed);injected.append(pc)
        if pc==bts:
            assert not cpu.reg_read(UC_X86_REG_EFLAGS)&0x200
            atomic.append(pc)
        if pc==base+PLAN['original_call_rva'] and patched:cold.append(pc)
        if pc==base+PLAN['success_rva']:
            loopstates.append(state(cpu))
            if stop_loop:cpu.emu_stop()
    def bad(cpu,access,address,size,value,_):
        invalid.append(dict(access=access,address=address,size=size,**state(cpu)))
        return False
    def read(cpu,access,address,size,value,_):
        if helper_lo<=cpu.reg_read(UC_X86_REG_EIP)<helper_hi and target<=address<target+4:
            assert not cpu.reg_read(UC_X86_REG_EFLAGS)&0x200
            reads.append((address,size))
    u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_INVALID,bad);u.hook_add(UC_HOOK_MEM_READ,read)
    try:u.emu_start(base+START,END+1,count=5000)
    except UcError:assert invalid
    if case in ('unmapped','readonly','cross_missing','cross_readonly','stack_guard_push'):
        assert invalid and not finished,(case,patched)
    else:assert loopstates and (stop_loop or finished),(case,patched,hex(u.reg_read(UC_X86_REG_EIP)))
    if case=='normal' and patched:assert len(atomic)==1 and not cold
    if case!='normal' and patched:assert not atomic and not reads,(case,atomic,reads)
    value=None if case in ('unmapped','cross_missing') else t.get(u,target)
    return dict(finished=finished,loop=loopstates,faults=invalid,memory=value,fast=bool(atomic),
                cold=bool(cold),injected=bool(injected),steps=steps[0],helper_operand_reads=reads)


START=0x1953c


def main():
    counts=collections.Counter();costs=[];fault_examples=[]
    for kernel in M['accepted_kernels']:
        for base in (M['original_base'],0xfc400000,0xfef00000):
            for kb in (0x80400000,0x81400000):
                for variant in range(len(kernel['cas_variants'])):
                    for family,cpus in ((3,1),(4,1),(5,1),(6,1),(3,2),(3,0)):
                        select(base,kernel,kb,family,cpus,variant);counts['selector']+=1
                for bad in ('kernel_checksum','kernel_opcode','cas_iat','cpu_null','driver_prefix','driver_read','driver_call','driver_tail','driver_relocation'):
                    select(base,kernel,kb,corrupt=bad);counts['selector_rejection']+=1
    print('Selector, exact kernel/import guards and relocation cases PASS',flush=True)
    guards=('user','unaligned','cross','stack_overlap','stack_edge','selfmap','own_image','low','pde_missing','pte_missing','pde_readonly',
            'cow','prototype','large','pde_cache','pte_cache','pde_user','pte_user','mmio','above_ram')
    for kernel in M['accepted_kernels']:
        for base in (M['original_base'],0xfc400000):
            kb=0x80400000
            for race in (False,True):
                for seed in range(40):
                    old=function(base,kernel,kb,seed,False,race=race)
                    new=function(base,kernel,kb,seed,True,race=race)
                    assert old['loop']==new['loop'],('loop full context including EDX/EFLAGS/SP',kernel['name'],seed,race)
                    assert old['finished']==new['finished'],('return full context',kernel['name'],seed,race)
                    assert old['memory']==new['memory']
                    if seed<2:costs.append(dict(kernel=kernel['name'],base=hex(base),race=race,seed=seed,reference=old['steps'],guarded_bts=new['steps']))
                    counts['full_register_success']+=1
            for case in guards:
                for seed in (0,1,6,7):
                    old=function(base,kernel,kb,seed,False,case)
                    new=function(base,kernel,kb,seed,True,case)
                    assert old['loop']==new['loop'] and old['finished']==new['finished'],(case,kernel['name'],seed)
                    assert old['memory']==new['memory'],(case,'memory')
                    counts['cold_exact_context']+=1
            for case in ('unmapped','readonly','cross_missing','cross_readonly'):
                for seed in (0,1,6,7):
                    for runtime in (False,True):
                        old=function(base,kernel,kb,seed,False,case,runtime_kernel=runtime)
                        new=function(base,kernel,kb,seed,True,case,runtime_kernel=runtime)
                        assert old['faults']==new['faults'],('exact original memory-fault context',case,kernel['name'],seed,runtime,old['faults'],new['faults'])
                        assert old['memory']==new['memory']
                        if seed==0 and base==M['original_base'] and not runtime:fault_examples.append(dict(kernel=kernel['name'],case=case,original=old['faults'],guarded_bts=new['faults']))
                        counts['exact_fault_context']+=1
        print(kernel['name'],'all-GPR/EDX, flags, return and fault cases PASS',flush=True)
    report=dict(status='PASS',cases=sum(counts.values()),by_category=dict(counts),sha256=M['sha256'],
        driver_source_sha256=M['source_sha256'],all_GPRs_including_EDX_equal=True,full_flags_at_original_loop_exit_equal=True,
        original_memory_fault_eip_registers_flags_sp_live_stack_equal=True,original_IAT_relocation_and_call_return_retained=True,
        native_486_plus_and_smp_body_retained=True,no_operand_access_on_cold_helper_paths=True,
        fault_examples=fault_examples,instruction_counts_not_cycle_benchmark=costs,
        limits=M['limits'],paging_and_loader_imports_explicitly_modeled=True,live_boot_tested=False,vm_modified=False)
    (R/'reports/iteration38-fltmgr-bts-tests.json').write_text(json.dumps(report,indent=2)+'\n')
    M['status']='OFFLINE_TESTED';M['tests']=str(R/'reports/iteration38-fltmgr-bts-tests.json')
    (O/'fltmgr-bts.json').write_text(json.dumps(M,indent=2)+'\n')
    print('PASS',report['cases'],dict(counts),flush=True)


if __name__=='__main__':main()
