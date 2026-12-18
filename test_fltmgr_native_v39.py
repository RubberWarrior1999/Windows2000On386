"""Differential execution of every new exact loop and original fault contexts."""
import json,random,struct,collections
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
import test_fltmgr_bts_v38 as v38
from unicorn import *
from unicorn.x86_const import *

R=d.R;O=R/'installer-v39';M=json.loads((O/'fltmgr-native.json').read_text())
RAW=Path(M['path']).read_bytes();assert d.sha(RAW)==M['sha256']
v38.RAW=RAW;v38.M['helper_bytes']=M['retained_v38_helper_bytes']
S=0x93008100;END=0x61000000


def machine(base,kernel,kbase):
    return v38.machine(base,kernel,kbase)


def select(base,kernel,kbase,family=3,cpus=1,variant=0,corrupt=None,site_index=0):
    u,mapping=machine(base,kernel,kbase);u.mem_write(0x138,bytes([family]));u.mem_write(kbase+kernel['cpu_rva'],bytes([cpus]))
    u.mem_write(kbase+kernel['cas_rva'],bytes.fromhex(kernel['cas_variants'][variant]))
    site=M['plans'][site_index]
    if corrupt=='kernel_checksum':t.put(u,kbase+kernel['nt_offset']+0x58,kernel['checksum']^1)
    if corrupt=='kernel_opcode':u.mem_write(kbase+kernel['cas_rva'],b'\xcc')
    if corrupt=='cas_iat':t.put(u,base+M['cas_iat_rva'],kbase+kernel['cas_rva']+1)
    if corrupt=='cpu_null':t.put(u,base+M['cpu_iat_rva'],0)
    if corrupt=='site_prefix':u.mem_write(base+site['patch_rva'],b'\xcc')
    if corrupt=='site_call_relocation':t.put(u,base+site['original_call_rva']+2,t.get(u,base+site['original_call_rva']+2)+4)
    p=d.pefile.PE(data=RAW);before=bytes(u.mem_read(base,p.OPTIONAL_HEADER.SizeOfImage))
    values={n:(j+1)*0x12345678&0xffffffff for j,n in enumerate(t.REGS)};values.update(esp=S,ebp=S+0x100)
    for n,v in values.items():u.reg_write(t.REGS[n],v)
    flags=0xed7;u.reg_write(UC_X86_REG_EFLAGS,flags)
    u.emu_start(base+M['entry_rva'],base+M['retained_v38_original_entry_rva'],count=10000)
    assert u.reg_read(UC_X86_REG_EIP)==base+M['retained_v38_original_entry_rva']
    assert {n:u.reg_read(r) for n,r in t.REGS.items()}==values
    assert u.reg_read(UC_X86_REG_EFLAGS)==flags
    enabled=family==3 and cpus==1 and corrupt not in ('kernel_checksum','kernel_opcode','cas_iat','cpu_null')
    expected=bytearray(before)
    if enabled:
        for n,plan in enumerate(M['plans']):
            if n==site_index and corrupt in ('site_prefix','site_call_relocation'):continue
            at=plan['patch_rva'];size=plan['patch_size'];expected[at:at+size]=d.jump(at,plan['helper_rva'],size)
            struct.pack_into('<I',expected,plan['flag_rva'],1)
        old=v38.PLAN;at=old['patch_rva'];expected[at:at+5]=d.jump(at,old['helper_rva']);struct.pack_into('<I',expected,v38.M['flag_rva'],1)
    assert bytes(u.mem_read(base,len(expected)))==bytes(expected),(hex(base),kernel['name'],variant,corrupt,site_index)


def loop(plan,base,kernel,kbase,seed,patched,case='normal',race=False,runtime=False):
    u,mapping=machine(base,kernel,kbase);rng=random.Random(seed)
    edges=(0,1,2,3,0xffffffff,0xfffffffe,0x80000000,0x12345678,0x10200,0x80000001)
    old=edges[seed%len(edges)] if seed<20 else rng.getrandbits(32);changed=rng.getrandbits(32)
    stack=S if case!='stack_edge' else (S&~4095)+0x34
    if case=='stack_guard_push':stack=S&~4095
    target=0x81000140
    if case=='user':target=0x11000140
    if case=='unaligned':target+=1
    if case in ('cross','cross_missing','cross_readonly'):target=0x81000fff
    if case=='stack_overlap':target=stack-24
    if case=='selfmap':target=0xc0010040
    if case=='own_image':target=base+0x1000
    if case=='low':target=0x40
    if case!='unmapped':
        if case=='cross_missing':mapping(target&~4095,4096);u.mem_write(target,b'\x11')
        else:mapping(target,4);t.put(u,target,old)
    pte=0x01000003;pde=0x01000003
    pde_changes={'pde_missing':0,'pde_readonly':0x01000001,'large':pde|0x80,'pde_cache':pde|0x10,'pde_user':pde|4}
    # The operand mapping and synthetic PTE must agree. A UC-unmapped address
    # advertised as resident by a valid PTE models a corrupt/stale MM fixture,
    # not a guest page fault which the admission can safely classify.
    pte_changes={'unmapped':0,'pte_missing':0,'readonly':pte&~2,'cow':0x01000201,'prototype':0x01000403,'pte_cache':pte|0x10,'pte_user':pte|4,'mmio':0xb8003,'above_ram':0x02000003}
    pde=pde_changes.get(case,pde);pte=pte_changes.get(case,pte);v38.tables(u,mapping,target,pte,pde)
    for va in range((stack-4096)&~4095,(stack+4096)&~4095,4096):v38.tables(u,mapping,va)
    if case=='readonly':u.mem_protect(target&~4095,4096,UC_PROT_READ)
    if case=='cross_readonly':u.mem_protect((target+3)&~4095,4096,UC_PROT_READ)
    if runtime:u.mem_write(kbase+kernel['cas_rva'],bytes.fromhex(kernel['cas_variants'][1]))
    if patched:u.mem_write(base+plan['patch_rva'],d.jump(plan['patch_rva'],plan['helper_rva'],plan['patch_size']))
    values={n:rng.getrandbits(32) for n in t.REGS};values.update(esp=stack,ebp=stack+0x100,eax=old)
    values[plan['pointer']]=target
    if plan['operation']=='or_register':values[plan['argument']]=edges[(seed+4)%len(edges)] if seed<20 else rng.getrandbits(32)
    for n,v in values.items():u.reg_write(t.REGS[n],v)
    flags=(0x202,0x647,0xed7,0x602,2,0x447,0xcd7,0x402)[seed%8];u.reg_write(UC_X86_REG_EFLAGS,flags)
    if case=='stack_guard_push':u.mem_unmap((stack&~4095)-4096,4096)
    invalid=[];finished=[];injected=[];atomic=[];cold=[];reads=[];steps=[0]
    lo=base+plan['helper_rva'];hi=lo+plan['helper_size']
    native=next(i.address for i in d.MD.disasm(bytes.fromhex(plan['helper_bytes']),lo) if i.mnemonic.startswith('lock '))
    def state(cpu):
        sp=cpu.reg_read(UC_X86_REG_ESP)
        try:live=bytes(cpu.mem_read(sp,24)).hex()
        except UcError:live=None
        return dict(regs={n:cpu.reg_read(r) for n,r in t.REGS.items()},flags=cpu.reg_read(UC_X86_REG_EFLAGS),eip=cpu.reg_read(UC_X86_REG_EIP),live_stack=live)
    def code(cpu,pc,size,_):
        steps[0]+=1
        if pc==base+plan['success_rva']:finished.append(state(cpu));cpu.emu_stop();return
        if race and pc==base+plan['patch_rva'] and not injected and cpu.reg_read(UC_X86_REG_EFLAGS)&0x200:
            t.put(cpu,target,changed);injected.append(pc)
        if pc==native:assert not cpu.reg_read(UC_X86_REG_EFLAGS)&0x200;atomic.append(pc)
        if pc==base+plan['original_call_rva'] and patched:cold.append(pc)
    def bad(cpu,access,address,size,value,_):invalid.append(dict(access=access,address=address,size=size,**state(cpu)));return False
    def read(cpu,access,address,size,value,_):
        if lo<=cpu.reg_read(UC_X86_REG_EIP)<hi and target<=address<target+4:
            assert not cpu.reg_read(UC_X86_REG_EFLAGS)&0x200;reads.append((address,size))
    u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_INVALID,bad);u.hook_add(UC_HOOK_MEM_READ,read)
    try:u.emu_start(base+plan['loop_rva'],END,count=5000)
    except UcError:assert invalid
    if case in ('unmapped','readonly','cross_missing','cross_readonly','stack_guard_push'):assert invalid and not finished,(plan['original_call_rva'],case,patched)
    else:assert finished,(plan['original_call_rva'],case,patched,hex(u.reg_read(UC_X86_REG_EIP)))
    if patched and case=='normal':assert len(atomic)==1 and not cold
    if patched and case!='normal':assert not atomic and not reads,(case,plan['original_call_rva'])
    value=None if case in ('unmapped','cross_missing') else t.get(u,target)
    return dict(finished=finished,faults=invalid,memory=value,fast=bool(atomic),steps=steps[0])


def main():
    counts=collections.Counter();examples=[]
    for k in M['accepted_kernels']:
        for base in (M['original_base'],0xfc400000,0xfef00000):
            for kb in (0x80400000,0x81400000):
                for variant in range(len(k['cas_variants'])):
                    for family,cpus in ((3,1),(4,1),(5,1),(6,1),(3,2),(3,0)):
                        select(base,k,kb,family,cpus,variant);counts['selector']+=1
                for bad in ('kernel_checksum','kernel_opcode','cas_iat','cpu_null'):
                    select(base,k,kb,corrupt=bad);counts['kernel_guard_rejection']+=1
                for site in range(len(M['plans'])):
                    for bad in ('site_prefix','site_call_relocation'):
                        select(base,k,kb,corrupt=bad,site_index=site);counts['per_site_guard_rejection']+=1
    print('Shared selector, per-site guards and relocation tests PASS',flush=True)
    guards=('user','unaligned','cross','stack_overlap','stack_edge','selfmap','own_image','low','pde_missing','pte_missing','pde_readonly',
            'cow','prototype','large','pde_cache','pte_cache','pde_user','pte_user','mmio','above_ram')
    for plan in M['plans']:
        for k in M['accepted_kernels']:
            for base in (M['original_base'],0xfc400000):
                kb=0x80400000
                for runtime in (False,True):
                    for race in (False,True):
                        for seed in range(32):
                            old=loop(plan,base,k,kb,seed,False,race=race,runtime=runtime)
                            new=loop(plan,base,k,kb,seed,True,race=race,runtime=runtime)
                            assert old['finished']==new['finished'] and old['memory']==new['memory'],('full success context',hex(plan['original_call_rva']),seed,race,runtime,old,new)
                            counts['all_register_flags_success']+=1
                for case in guards:
                    for seed in (0,7):
                        old=loop(plan,base,k,kb,seed,False,case);new=loop(plan,base,k,kb,seed,True,case)
                        assert old['finished']==new['finished'] and old['memory']==new['memory'],('cold',hex(plan['original_call_rva']),case,seed)
                        counts['cold_exact_context']+=1
                for case in ('unmapped','readonly','cross_missing','cross_readonly','stack_guard_push'):
                    for runtime in (False,True):
                        for seed in (0,7):
                            old=loop(plan,base,k,kb,seed,False,case,runtime=runtime);new=loop(plan,base,k,kb,seed,True,case,runtime=runtime)
                            assert old['faults']==new['faults'] and old['memory']==new['memory'],('original fault',hex(plan['original_call_rva']),case,seed,runtime,old,new)
                            counts['original_fault_context']+=1
        print(hex(plan['original_call_rva']),plan['operation'],'all contexts PASS',flush=True)
    # Retained v38 whole-function regression on the actual enlarged PE.
    for k in M['accepted_kernels']:
        for seed in range(32):
            for runtime in (False,True):
                old=v38.function(0xfc400000,k,0x80400000,seed,False,race=True,runtime_kernel=runtime)
                new=v38.function(0xfc400000,k,0x80400000,seed,True,race=True,runtime_kernel=runtime)
                assert old['loop']==new['loop'] and old['finished']==new['finished'] and old['memory']==new['memory']
                counts['retained_v38_full_function']+=1
    report=dict(status='PASS',cases=sum(counts.values()),by_category=dict(counts),sha256=M['sha256'],
        sites=len(M['plans']),all_GPRs_including_EDX_equal=True,full_flags_equal=True,original_fault_PC_and_context_equal=True,
        exact_highlow_relocations_retained=True,known_native_and_boot_detoured_kernel_CAS_tested=True,
        original_486_plus_and_smp_paths_retained=True,paging_and_loader_explicitly_modeled=True,
        live_boot_tested=False,vm_modified=False,limits=M['limits'])
    path=R/'reports/iteration39-fltmgr-native-tests.json';path.write_text(json.dumps(report,indent=2)+'\n')
    M.update(status='OFFLINE_TESTED',tests=str(path));(O/'fltmgr-native.json').write_text(json.dumps(M,indent=2)+'\n')
    print('PASS',report['cases'],dict(counts),flush=True)


if __name__=='__main__':main()
