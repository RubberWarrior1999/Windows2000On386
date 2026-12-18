"""Final emitted graphics PEs: registers/flags, cold faults, selectors and CAS."""
import json,copy,random,struct,collections
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
import test_fltmgr_bts_v38 as pt
from unicorn import *
from unicorn.x86_const import *

R=d.R;O=R/'installer-v41';REPORT=R/'reports/graphics-v41';M=json.loads((O/'graphics.json').read_text())
S=0x93008100;END=0x61000000;EDGE=(0,1,2,0x7fffffff,0x80000000,0xffffffff,0x12345678,0xff00ff00)
ROWS={x['module']:x for x in M['modules']}
for row in M['modules']:assert d.sha(Path(row['path']).read_bytes())==row['sha256']


def state(u):
    sp=u.reg_read(UC_X86_REG_ESP)
    try:live=bytes(u.mem_read(sp,24)).hex()
    except UcError:live=None
    return dict(regs={name:u.reg_read(r) for name,r in t.REGS.items()},flags=u.reg_read(UC_X86_REG_EFLAGS),eip=u.reg_read(UC_X86_REG_EIP),live_stack=live)


def load(raw,base,stack=True):
    u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u);image=t.loaded(raw,base);mapping(base,len(image));u.mem_write(base,image)
    if stack:mapping(S-8192,16384)
    return u,mapping


def bswap(row,update,base,seed,patched,stack):
    raw=Path(row['path']).read_bytes();u,mapping=load(raw,base,stack);x=update['plan'];rng=random.Random(seed)
    values={name:rng.getrandbits(32) for name in t.REGS};values.update(esp=S,eax=EDGE[seed%8] if seed<16 else rng.getrandbits(32),
        edx=EDGE[(seed+3)%8] if seed<16 else rng.getrandbits(32),esi=EDGE[(seed+1)%8] if seed<16 else rng.getrandbits(32))
    for name,v in values.items():u.reg_write(t.REGS[name],v)
    flags=(0x202,0xed7,2,0x447,0x647,0xcd7,0x402,0x8d7)[seed%8];u.reg_write(UC_X86_REG_EFLAGS,flags)
    if patched:u.mem_write(base+x['rva'],d.jump(x['rva'],x['thunk_rva'],x['window_size']))
    steps=[0];u.hook_add(UC_HOOK_CODE,lambda *args:steps.__setitem__(0,steps[0]+1))
    u.emu_start(base+x['rva'],base+x['rva']+x['window_size'],count=80)
    return state(u),steps[0]


def counter(row,update,base,seed,patched,case='normal',addend=None):
    x=update['plan'];raw=Path(row['path']).read_bytes();u,mapping=load(raw,base);rng=random.Random(seed)
    target=0x81000140
    if case=='cross':target=0x81000fff
    if case=='low':target=0x40
    if case=='user':target=0x11000140
    if case!='unmapped':mapping(target,4);t.put(u,target,EDGE[seed%8] if seed<16 else rng.getrandbits(32))
    pte=0x01000003;pde=0x01000003
    ptes={'unmapped':0,'pte_missing':0,'readonly':0x01000001,'cow':0x01000201,'prototype':0x01000403,'cache':0x01000013,'mmio':0xb8003,'outside':0x02000003}
    pdes={'pde_missing':0,'large':0x01000083}
    pt.tables(u,mapping,target,ptes.get(case,pte),pdes.get(case,pde))
    if case=='readonly':u.mem_protect(target&~4095,4096,UC_PROT_READ)
    values={name:rng.getrandbits(32) for name in t.REGS};values.update(esp=S,ecx=target,eax=(0xffffffff if x['suffix_bytes']=='48' else 1) if addend is None else addend)
    for name,v in values.items():u.reg_write(t.REGS[name],v)
    flags=(0x202,0xed7,2,0x447,0x647,0xcd7,0x402,0x8d7)[seed%8];u.reg_write(UC_X86_REG_EFLAGS,flags)
    if patched:u.mem_write(base+x['rva'],d.jump(x['rva'],x['thunk_rva'],x['window_size']))
    done=[];fault=[];steps=[0];native=[]
    hot=[i.address+base for i in d.MD.disasm(bytes.fromhex(update['code']),x['thunk_rva']) if i.mnemonic in ('lock add','lock sub')]
    def hook(cpu,at,size,_):
        steps[0]+=1
        if at in hot:native.append(at);assert not cpu.reg_read(UC_X86_REG_EFLAGS)&0x200
        if at==base+x['rva']+x['window_size']:done.append(state(cpu));cpu.emu_stop()
    def bad(cpu,access,address,size,value,_):fault.append(dict(access=access,address=address,size=size,**state(cpu)));return False
    u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_INVALID,bad)
    try:u.emu_start(base+x['rva'],END,count=3000)
    except UcError:assert fault
    if case in ('unmapped','readonly'):assert fault and not done
    else:assert done
    if patched and case=='normal' and addend is None:assert len(native)==1
    if patched and (case!='normal' or addend is not None):assert not native
    try:word=t.get(u,target)
    except UcError:word=None
    return dict(done=done,fault=fault,memory=word,steps=steps[0])


def win_selector(row,kernel,base,kbase,family=3,cpus=1,corrupt=None):
    raw=Path(row['path']).read_bytes();u,mapping=load(raw,base);image=t.loaded(Path(kernel['path']).read_bytes(),kbase);mapping(kbase,len(image));u.mem_write(kbase,image)
    mapping(0,4096);u.mem_write(0x138,bytes([family]));u.mem_write(kbase+kernel['cpu_rva'],bytes([cpus]))
    t.put(u,base+row['cpu_count_iat'],kbase+kernel['cpu_rva']);t.put(u,base+row['cas_extension']['cas_iat_rva'],kbase+kernel['cas_rva'])
    ext=row['cas_extension']
    if corrupt=='kernel_checksum':t.put(u,kbase+kernel['nt_offset']+0x58,kernel['checksum']^1)
    if corrupt=='call':u.mem_write(base+ext['plans'][0]['rva'],b'\xcc')
    values={name:(n+1)*0x12345678&0xffffffff for n,name in enumerate(t.REGS)};values.update(esp=S)
    for name,v in values.items():u.reg_write(t.REGS[name],v)
    flags=0xed7;u.reg_write(UC_X86_REG_EFLAGS,flags)
    u.emu_start(base+ext['entry_rva'],base+row['original_entry_rva'],count=10000)
    assert {name:u.reg_read(r) for name,r in t.REGS.items()}==values and u.reg_read(UC_X86_REG_EFLAGS)==flags
    for n,plan in enumerate(ext['plans']):
        enabled=family==3 and cpus==1 and corrupt!='kernel_checksum' and not(corrupt=='call' and n==0)
        expected=(b'\xe8'+struct.pack('<I',(plan['helper_rva']-plan['rva']-5)&0xffffffff)+b'\x90') if enabled else (b'\xcc'+b'\x15'+struct.pack('<I',base+ext['cas_iat_rva'])) if corrupt=='call' and n==0 else b'\xff\x15'+struct.pack('<I',base+ext['cas_iat_rva'])
        assert bytes(u.mem_read(base+plan['rva'],6))==expected


def cas(row,plan,kernel,base,kbase,seed,patched,case='normal',race=False,runtime=False):
    raw=Path(row['path']).read_bytes();u,mapping=load(raw,base);image=t.loaded(Path(kernel['path']).read_bytes(),kbase);mapping(kbase,len(image));u.mem_write(kbase,image)
    mapping(0,4096);u.mem_write(0x138,b'\x03');t.put(u,base+row['cas_extension']['cas_iat_rva'],kbase+kernel['cas_rva'])
    if runtime:u.mem_write(kbase+kernel['cas_rva'],bytes.fromhex(kernel['cas_variants'][1]))
    rng=random.Random(seed);expected=EDGE[seed%8];old=expected if seed%2==0 else EDGE[(seed+2)%8];target=0x81000140;stack=S
    if case=='stack_edge':stack=(S&~4095)+0x24
    if case=='call_stack_missing':stack=(S&~4095)+4
    if case=='user':target=0x11000140
    if case=='unaligned':target+=1
    if case=='cross':target=0x81000fff
    if case=='selfmap':target=0xc0010040
    if case=='scratch_page_offset':target=0x810000e0
    if case=='target_arg':target=stack-4
    if case=='target_return':target=stack-8
    if case!='unmapped':mapping(target,4);t.put(u,target,old)
    ptes={'unmapped':0,'readonly':0x01000001,'pte_missing':0,'cow':0x01000201,'prototype':0x01000403,'cache':0x01000013,'mmio':0xb8003,'outside':0x02000003}
    pdes={'pde_missing':0,'large':0x01000083}
    pt.tables(u,mapping,target,ptes.get(case,0x01000003),pdes.get(case,0x01000003))
    for at in range((stack-4096)&~4095,(stack+4096)&~4095,4096):pt.tables(u,mapping,at,pte=0x01100003)
    obj=0x82000100;mapping(obj,4096);t.put(u,obj,(target-4)&0xffffffff);t.put(u,obj+8,expected);t.put(u,obj+12,0x98765432)
    if case=='readonly':u.mem_protect(target&~4095,4096,UC_PROT_READ)
    if case=='aux_readonly' and plan['mode']=='or_bit0':u.mem_protect(obj&~4095,4096,UC_PROT_READ)
    if case=='call_stack_missing':u.mem_unmap((stack&~4095)-4096,4096)
    values={name:rng.getrandbits(32) for name in t.REGS};values.update(esp=stack,ebp=stack+0x200,esi=obj if plan['mode']=='or_bit0' else target,ebx=expected)
    for name,v in values.items():u.reg_write(t.REGS[name],v)
    flags=(0x202,0xed7,2,0x447,0x647,0xcd7,0x402,0x8d7)[seed%8];u.reg_write(UC_X86_REG_EFLAGS,flags)
    if patched:u.mem_write(base+plan['rva'],b'\xe8'+struct.pack('<I',(plan['helper_rva']-plan['rva']-5)&0xffffffff)+b'\x90')
    start=0xa738 if plan['mode']=='or_bit0' else 0xb2591
    done=[];fault=[];native=[];injected=[];steps=[0]
    nativepc=[base+i.address for i in d.MD.disasm(bytes.fromhex(plan['helper_bytes']),plan['helper_rva']) if i.mnemonic in ('lock bts','lock or','xchg') and '[edi]' in i.op_str]
    def hook(cpu,at,size,_):
        steps[0]+=1
        if race and at==base+plan['rva'] and not injected:
            t.put(cpu,target,old^0x12345678);injected.append(at)
        if at in nativepc:native.append(at);assert not cpu.reg_read(UC_X86_REG_EFLAGS)&0x200
        if at==base+plan['return_rva']:done.append(state(cpu));cpu.emu_stop()
    def bad(cpu,access,address,size,value,_):fault.append(dict(access=access,address=address,size=size,**state(cpu)));return False
    u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_INVALID,bad)
    try:u.emu_start(base+start,END,count=12000)
    except UcError:assert fault
    should_fault=case in ('readonly','unmapped','call_stack_missing') or case=='aux_readonly' and plan['mode']=='or_bit0'
    if should_fault:assert fault and not done,(case,patched)
    else:assert done,(case,patched,hex(u.reg_read(UC_X86_REG_EIP)))
    if patched and case=='normal':assert native
    if patched and case!='normal':assert not native,(case,'admission')
    try:word=t.get(u,target)
    except UcError:word=None
    return dict(done=done,fault=fault,memory=word,aux=t.get(u,obj+12),steps=steps[0])


def identities():
    count=0
    for k in M['kernels']:
        raw=Path(k['path']).read_bytes();p=d.pefile.PE(data=raw);old=d.pefile.PE(k['source'])
        for patch in k['identity_updates']:
            ins=list(d.MD.disasm(bytes.fromhex(patch['before']),patch['rva']));bad=ins[1].operands[0].imm
            good=patch['rva']+patch['size'];success=next(i.operands[0].imm for i in d.MD.disasm(old.get_data(good,48),good) if i.mnemonic=='je')
            for base in (0x80400000,0x81400000):
                for checksum,size,accepted in ((patch['retained_checksum'],patch['old_image_size'],True),
                    (patch['additional_checksum'],patch['image_size'],True),(patch['additional_checksum'],d.align(patch['image_size'],4096),True),
                    (patch['additional_checksum']^1,patch['image_size'],False),(patch['additional_checksum'],patch['image_size']+0x2000,False)):
                    u,map=load(raw,base);ldr=0x95000100;map(ldr,4096);t.put(u,ldr+0x40,checksum);t.put(u,ldr+0x20,size);u.reg_write(UC_X86_REG_EDI,ldr)
                    stop=[]
                    def hook(cpu,at,n,_):
                        if at in (base+success,base+bad):stop.append(at);cpu.emu_stop()
                    u.hook_add(UC_HOOK_CODE,hook);u.emu_start(base+patch['rva'],END,count=100)
                    assert stop==[base+(success if accepted else bad)],(k['name'],patch['module'],checksum,size,accepted,stop)
                    count+=1
    return count


def main():
    REPORT.mkdir(exist_ok=True);counts=collections.Counter();costs=[]
    for row in M['modules']:
        raw=Path(row['path']).read_bytes()
        if row['module']!='win32k.sys':
            for base in (0x10000,0xf7400000):
                for family,cpus in ((3,1),(4,1),(6,1),(3,2),(3,0)):
                    t.select_test(raw,row,base,family,cpus);counts['retained_driver_selectors']+=1
        for update in row['v41_updates']:
            for base in (0xa0000000 if row['module']=='win32k.sys' else 0x10000,0xf7400000):
                if update['kind']=='register_only_bswap':
                    for stack in (False,True):
                        for seed in range(96):
                            a,n=bswap(row,update,base,seed,False,stack);z,q=bswap(row,update,base,seed,True,stack)
                            assert a==z,('BSWAP all registers/full observed flags, even without any mapped stack',row['module'],hex(update['rva']),seed,a,z)
                            counts['stackless_BSWAP_full_register_flags']+=1
                else:
                    for seed in range(64):
                        a=counter(row,update,base,seed,False);z=counter(row,update,base,seed,True)
                        assert all(a[key]==z[key] for key in ('done','fault','memory')),('counter',hex(update['rva']),seed,a,z)
                        counts['counter_full_GPR_flags_carry']+=1
                    for case in ('pde_missing','pte_missing','cow','prototype','large','mmio','outside','cache','cross','low','user','unmapped','readonly'):
                        for seed in (0,7):
                            a=counter(row,update,base,seed,False,case);z=counter(row,update,base,seed,True,case)
                            assert all(a[key]==z[key] for key in ('done','fault','memory')),('cold counter',case,hex(update['rva']),seed,a,z)
                            counts['counter_cold_original_fault_context']+=1
                    for seed in range(8):
                        addend=0x12345678;a=counter(row,update,base,seed,False,addend=addend);z=counter(row,update,base,seed,True,addend=addend)
                        assert all(a[key]==z[key] for key in ('done','fault','memory'));counts['counter_unexpected_addend_fallback']+=1
            print(row['module'],hex(update['rva']),update['kind'],'PASS',flush=True)
    counts['exact_kernel_identity_branches']=identities()
    fm=json.loads((O/'fltmgr-indirect.json').read_text());kernels=fm['accepted_kernels'];win=ROWS['win32k.sys']
    for k in kernels:
        for base in (0xa0000000,0xf7400000):
            for family,cpus in ((3,1),(4,1),(6,1),(3,2),(3,0)):
                win_selector(win,k,base,0x80400000,family,cpus);counts['Win32k_CAS_selector_chain']+=1
            for bad in ('kernel_checksum','call'):
                win_selector(win,k,base,0x80400000,corrupt=bad);counts['Win32k_CAS_selector_guards']+=1
    print('Win32k selector and kernel identities PASS',flush=True)
    for plan in win['cas_extension']['plans']:
        for k in kernels:
            for base in (0xa0000000,0xf7400000):
                for runtime in (False,True):
                    for race in (False,True):
                        for seed in range(24):
                            a=cas(win,plan,k,base,0x80400000,seed,False,race=race,runtime=runtime)
                            z=cas(win,plan,k,base,0x80400000,seed,True,race=race,runtime=runtime)
                            assert all(a[key]==z[key] for key in ('done','fault','memory','aux')),('CAS',hex(plan['rva']),seed,runtime,race,a,z)
                            counts['CAS_full_word_match_mismatch_race']+=1
                            if seed==0 and base==0xa0000000:costs.append(dict(site=hex(plan['rva']),kernel=k['name'],runtime=runtime,race=race,old=a['steps'],new=z['steps']))
                for case in ('stack_edge','user','unaligned','cross','selfmap','scratch_page_offset','target_arg','target_return',
                    'pde_missing','pte_missing','cow','prototype','large','cache','mmio','outside','readonly','unmapped','aux_readonly','call_stack_missing'):
                    if case=='aux_readonly' and plan['mode']!='or_bit0':continue
                    for runtime in (False,True):
                        for seed in (0,7):
                            a=cas(win,plan,k,base,0x80400000,seed,False,case,runtime=runtime)
                            z=cas(win,plan,k,base,0x80400000,seed,True,case,runtime=runtime)
                            assert all(a[key]==z[key] for key in ('done','fault','memory','aux')),('CAS cold fault',hex(plan['rva']),case,seed,runtime,a,z)
                            counts['CAS_cold_original_faults_stack_return_aux']+=1
        print('Win32k',hex(plan['rva']),'full CAS semantics and original faults PASS',flush=True)
    report=dict(status='PASS',cases=sum(counts.values()),by_category=dict(counts),modules={x['module']:x['sha256'] for x in M['modules']},
        kernels={k['name']:k['sha256'] for k in M['kernels']},BSWAP_no_stack_access_or_privileged_instructions=True,
        counter_result_flags_including_carry_preserved=True,CAS_owner_wait_retry_protocols_unchanged=True,
        original_caller_store_PUSH_CALL_and_data_fault_contexts_preserved=True,
        instruction_counts_not_386_cycle_benchmarks=costs,loader_imports_and_PTEs_explicitly_modeled=True,
        limits=['No live 386 boot, complete MMU or timing proof','Normal-entry ABI with valid previously-pushed stack comparands; corrupt call frames and debug single-step excluded'],vm_modified=False,live_boot_tested=False)
    (REPORT/'tests.json').write_text(json.dumps(report,indent=2)+'\n');M.update(status='OFFLINE_TESTED',tests=str(REPORT/'tests.json'))
    (O/'graphics.json').write_text(json.dumps(M,indent=2)+'\n');print('PASS',report['cases'],dict(counts),flush=True)


if __name__=='__main__':main()
