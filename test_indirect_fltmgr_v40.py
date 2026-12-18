"""Final-PE BTR + stack-store differential, binding checks and preserved faults."""
import json,random,collections
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
import test_fltmgr_native_v39 as previous
from unicorn import *
from unicorn.x86_const import *

R=d.R;O=R/'installer-v40';M=json.loads((O/'fltmgr-indirect.json').read_text());PLAN=M['plan'];RAW=Path(M['path']).read_bytes()
assert d.sha(RAW)==M['sha256'];previous.RAW=RAW;previous.M=M;previous.v38.RAW=RAW;previous.v38.M['helper_bytes']=M['retained_v38_helper_bytes']
S=0x93008100;END=0x61000000;STUB=0x62000000


def run(base,kernel,kbase,seed,patched,case='normal',race=False,runtime=False):
    u,mapping=previous.machine(base,kernel,kbase);rng=random.Random(seed)
    vals=(0,1,2,3,0xffffffff,0xfffffffd,0x80000000,0x80000002,0x12345678,0x1234567a)
    old=vals[seed%len(vals)] if seed<20 else rng.getrandbits(32);changed=rng.getrandbits(32)
    stack=S if case!='stack_edge' else (S&~4095)+0x34
    if case=='stack_guard_push':stack=S&~4095
    target=0x81000140
    if case=='user':target=0x11000140
    if case=='unaligned':target+=1
    if case in ('cross','cross_missing','cross_readonly'):target=0x81000fff
    if case=='stack_overlap':target=stack-24
    if case=='selfmap':target=0xc0010040
    if case=='own_image':target=base+0x1000
    if case=='own_image_tail':target=base+M['image_size']-4
    if case=='low':target=0x40
    slot=stack+0x108
    if case in ('slot_nextpage','slot_unmapped','slot_readonly'):slot=(stack&~4095)+0x1100
    if case in ('slot_cross_missing','slot_cross_readonly'):slot=(stack&~4095)+0x1fff
    if case=='slot_below_stack':slot=stack-24
    if case=='slot_comparand':slot=stack-4
    if case=='slot_unaligned':slot+=1
    if case=='slot_alias_target':slot=target
    if case=='target_alias_slot':target=slot
    if case not in ('unmapped',):
        if case=='cross_missing':mapping(target&~4095,4096);u.mem_write(target,b'\x11')
        else:mapping(target,4);t.put(u,target,old)
    if case!='slot_unmapped':
        if case=='slot_cross_missing':mapping(slot&~4095,4096);u.mem_write(slot,b'\x22')
        elif case not in ('slot_alias_target','target_alias_slot'):
            mapping(slot,4);t.put(u,slot,0xabcdef01)
    pte=0x01000003;pde=0x01000003
    pdes={'pde_missing':0,'pde_readonly':0x01000001,'large':pde|0x80,'pde_cache':pte|0x10,'pde_user':pte|4}
    ptes={'unmapped':0,'pte_missing':0,'readonly':pte&~2,'cow':0x01000201,'prototype':0x01000403,'pte_cache':pte|0x10,'pte_user':pte|4,'mmio':0xb8003,'above_ram':0x02000003}
    previous.v38.tables(u,mapping,target,ptes.get(case,pte),pdes.get(case,pde))
    # Distinct real frames for stack and ordinary object RAM. Setting the same
    # PFN explicitly exercises the new conservative physical-alias rejection.
    for va in range((stack-4096)&~4095,(stack+4096)&~4095,4096):previous.v38.tables(u,mapping,va,pte=0x01100003)
    if case=='physical_stack_alias':previous.v38.tables(u,mapping,target,pte=0x01100003)
    if case=='readonly':u.mem_protect(target&~4095,4096,UC_PROT_READ)
    if case=='cross_readonly':u.mem_protect((target+3)&~4095,4096,UC_PROT_READ)
    if case=='slot_readonly':u.mem_protect(slot&~4095,4096,UC_PROT_READ)
    if case=='slot_cross_readonly':u.mem_protect((slot+3)&~4095,4096,UC_PROT_READ)
    if runtime:u.mem_write(kbase+kernel['cas_rva'],bytes.fromhex(kernel['cas_variants'][1]))
    call_target=kbase+kernel['cas_rva']
    if case=='different_binding':
        mapping(STUB,4096);u.mem_write(STUB,bytes.fromhex(kernel['cas_variants'][0]));call_target=STUB
    if patched:u.mem_write(base+PLAN['patch_rva'],d.jump(PLAN['patch_rva'],PLAN['helper_rva'],5))
    values={n:rng.getrandbits(32) for n in t.REGS};values.update(esp=stack,ebp=(slot-8)&0xffffffff,eax=old,edi=target,esi=call_target)
    for n,v in values.items():u.reg_write(t.REGS[n],v)
    flags=(0x202,0x647,0xed7,0x602,2,0x447,0xcd7,0x402)[seed%8];u.reg_write(UC_X86_REG_EFLAGS,flags)
    if case=='stack_guard_push':u.mem_unmap((stack&~4095)-4096,4096)
    # The reusable machine pre-maps a generous kernel-stack window. Remove
    # the exact comparator page explicitly for missing-page fault fixtures.
    if case=='slot_unmapped':u.mem_unmap(slot&~4095,4096)
    if case=='slot_cross_missing':u.mem_unmap((slot+3)&~4095,4096)
    finished=[];faults=[];injected=[];atomic=[];cold=[];reads=[];steps=[0];visits=[0]
    lo=base+PLAN['helper_rva'];hi=lo+PLAN['helper_size']
    native=next(i.address for i in d.MD.disasm(bytes.fromhex(PLAN['helper_bytes']),lo) if i.mnemonic=='lock btr')
    def state(cpu):
        sp=cpu.reg_read(UC_X86_REG_ESP)
        try:live=bytes(cpu.mem_read(sp,24)).hex()
        except UcError:live=None
        return dict(regs={n:cpu.reg_read(r) for n,r in t.REGS.items()},flags=cpu.reg_read(UC_X86_REG_EFLAGS),eip=cpu.reg_read(UC_X86_REG_EIP),live_stack=live)
    def code(cpu,pc,size,_):
        steps[0]+=1
        if pc==base+PLAN['loop_rva'] and case in ('slot_alias_target','target_alias_slot'):
            visits[0]+=1
            # Aliasing makes the original store/CMP retry forever when bit 1
            # is set. Compare both cold executions at the same original loop
            # boundary, rather than incorrectly requiring them to terminate.
            if visits[0]==8:finished.append(state(cpu));cpu.emu_stop();return
        if pc==base+PLAN['success_rva']:finished.append(state(cpu));cpu.emu_stop();return
        if race and pc==base+PLAN['patch_rva'] and not injected and cpu.reg_read(UC_X86_REG_EFLAGS)&0x200:
            t.put(cpu,target,changed);injected.append(pc)
        if pc==native:assert not cpu.reg_read(UC_X86_REG_EFLAGS)&0x200;atomic.append(pc)
        if patched and pc==base+PLAN['original_call_rva']:cold.append(pc)
    def bad(cpu,access,address,size,value,_):faults.append(dict(access=access,address=address,size=size,**state(cpu)));return False
    def read(cpu,access,address,size,value,_):
        if lo<=cpu.reg_read(UC_X86_REG_EIP)<hi and target<=address<target+4:
            assert not cpu.reg_read(UC_X86_REG_EFLAGS)&0x200;reads.append((address,size))
    u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_INVALID,bad);u.hook_add(UC_HOOK_MEM_READ,read)
    try:u.emu_start(base+PLAN['loop_rva'],END,count=8000)
    except UcError:assert faults
    fault_cases=('unmapped','readonly','cross_missing','cross_readonly','stack_guard_push','slot_unmapped','slot_readonly','slot_cross_missing','slot_cross_readonly')
    if case in fault_cases:assert faults and not finished,(case,patched)
    else:assert finished,(case,patched,hex(u.reg_read(UC_X86_REG_EIP)))
    if patched and case=='normal':assert len(atomic)==1 and not cold
    if patched and case!='normal':assert not atomic and not reads,(case,'admission',reads)
    def word(at):
        try:return t.get(u,at)
        except UcError:return None
    return dict(finished=finished,faults=faults,memory=word(target),comparator_slot=word(slot),steps=steps[0],fast=bool(atomic))


def main():
    counts=collections.Counter();costs=[];fault_examples=[]
    for k in M['accepted_kernels']:
        for base in (M['original_base'],0xfc400000,0xfef00000):
            for kb in (0x80400000,0x81400000):
                for variant in range(len(k['cas_variants'])):
                    for family,cpus in ((3,1),(4,1),(5,1),(6,1),(3,2),(3,0)):
                        previous.select(base,k,kb,family,cpus,variant);counts['selector_and_full_chain']+=1
                for bad in ('kernel_checksum','kernel_opcode','cas_iat','cpu_null'):
                    previous.select(base,k,kb,corrupt=bad);counts['kernel_identity_rejection']+=1
                previous.select(base,k,kb,corrupt='site_prefix',site_index=len(M['plans'])-1);counts['new_site_guard_rejection']+=1
    print('One-time selector and retained chains PASS',flush=True)
    cold_cases=('user','unaligned','cross','stack_overlap','stack_edge','selfmap','own_image','own_image_tail','low','pde_missing','pte_missing','pde_readonly',
        'cow','prototype','large','pde_cache','pte_cache','pde_user','pte_user','mmio','above_ram','slot_nextpage','slot_below_stack',
        'slot_comparand','slot_unaligned','slot_alias_target','target_alias_slot','different_binding','physical_stack_alias')
    faults=('unmapped','readonly','cross_missing','cross_readonly','stack_guard_push','slot_unmapped','slot_readonly','slot_cross_missing','slot_cross_readonly')
    for k in M['accepted_kernels']:
        for base in (M['original_base'],0xfc400000):
            kb=0x80400000
            for runtime in (False,True):
                for race in (False,True):
                    for seed in range(32):
                        a=run(base,k,kb,seed,False,race=race,runtime=runtime);z=run(base,k,kb,seed,True,race=race,runtime=runtime)
                        assert all(a[key]==z[key] for key in ('finished','memory','comparator_slot')),('success',k['name'],seed,race,runtime,a,z)
                        counts['full_GPR_flags_stack_store_success']+=1
                        if base==M['original_base'] and seed in (0,1,7):costs.append(dict(kernel=k['name'],runtime=runtime,race=race,seed=seed,original_instructions=a['steps'],guarded_BTR_instructions=z['steps']))
            for case in cold_cases:
                for seed in (0,7):
                    a=run(base,k,kb,seed,False,case);z=run(base,k,kb,seed,True,case)
                    assert all(a[key]==z[key] for key in ('finished','memory','comparator_slot')),('cold',case,k['name'],seed,a,z)
                    counts['cold_exact_context']+=1
            for case in faults:
                for runtime in (False,True):
                    for seed in (0,7):
                        a=run(base,k,kb,seed,False,case,runtime=runtime);z=run(base,k,kb,seed,True,case,runtime=runtime)
                        assert all(a[key]==z[key] for key in ('faults','memory','comparator_slot')),('fault',case,k['name'],seed,runtime,a,z)
                        counts['original_store_CALL_PUSH_fault_context']+=1
                        if seed==0 and base==M['original_base'] and not runtime:fault_examples.append(dict(kernel=k['name'],case=case,original=a['faults'],candidate=z['faults']))
        print(k['name'],'new indirect BTR full states/faults PASS',flush=True)
    for plan in M['plans'][:-1]:
        for k in M['accepted_kernels']:
            for seed in range(8):
                for runtime in (False,True):
                    a=previous.loop(plan,0xfc400000,k,0x80400000,seed,False,race=True,runtime=runtime)
                    z=previous.loop(plan,0xfc400000,k,0x80400000,seed,True,race=True,runtime=runtime)
                    assert a['finished']==z['finished'] and a['memory']==z['memory'];counts['retained_v39_sites']+=1
    for k in M['accepted_kernels']:
        for seed in range(16):
            a=previous.v38.function(0xfc400000,k,0x80400000,seed,False,race=True,runtime_kernel=True)
            z=previous.v38.function(0xfc400000,k,0x80400000,seed,True,race=True,runtime_kernel=True)
            assert a['finished']==z['finished'] and a['memory']==z['memory'];counts['retained_v38_function']+=1
    report=dict(status='PASS',cases=sum(counts.values()),by_category=dict(counts),sha256=M['sha256'],
        original_fault_eip_register_flags_live_stack_equal=True,complete_old_DWORD_EDX_and_stack_store_preserved=True,
        exact_loop_and_pointer_load_guards=True,native_and_current_boot_selected_kernel_CAS_tested=True,
        nonterminating_alias_cases_compared_at_same_original_loop_iteration=True,
        instruction_counts_are_not_386_cycle_benchmarks=costs,fault_examples=fault_examples,
        stack_page_and_loader_imports_explicitly_modeled=True,vm_modified=False,live_boot_tested=False,limits=M['limits'])
    path=R/'reports/indirect-cas-v40/fltmgr-tests.json';path.write_text(json.dumps(report,indent=2)+'\n')
    M.update(status='OFFLINE_TESTED',tests=str(path));(O/'fltmgr-indirect.json').write_text(json.dumps(M,indent=2)+'\n')
    print('PASS',report['cases'],dict(counts),flush=True)


if __name__=='__main__':main()
