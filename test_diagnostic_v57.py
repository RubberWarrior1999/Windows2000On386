"""Execute the complete routines and permanently record lost MUL coverage."""
import random,struct
import performance_v57 as p
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn import x86_const as ux
REGS=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];IDS=[getattr(ux,'UC_X86_REG_'+r.upper()) for r in REGS]
def run(raw,values,flags,inject=None,count_mul=False):
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x10000,0x10000);u.mem_map(0x80000,0x20000);u.mem_write(0x10000,raw)
    u.mem_write(values[4],struct.pack('<I',0x18000));u.mem_write(values[4]+4,b'LIVE-CALLER-STACK')
    for reg,value in zip(IDS,values):u.reg_write(reg,value)
    u.reg_write(ux.UC_X86_REG_EFLAGS,flags);observations=[];counter=[0]
    if inject is not None or count_mul:
        mul=[i for i in p.d.MD.disasm(raw,0x10000) if i.mnemonic=='mul']
        for ins in mul:
            def hook(uc,pc,size,data):
                counter[0]+=1
                if inject==counter[0]:uc.reg_write(ux.UC_X86_REG_EDX,uc.reg_read(ux.UC_X86_REG_EDX)^1);observations.append(counter[0])
            u.hook_add(UC_HOOK_CODE,hook,begin=ins.address+ins.size,end=ins.address+ins.size)
    u.emu_start(0x10000,0x18000,count=3000000);assert u.reg_read(ux.UC_X86_REG_EIP)==0x18000
    assert u.mem_read(values[4]+4,len(b'LIVE-CALLER-STACK'))==b'LIVE-CALLER-STACK'
    return dict(registers=[u.reg_read(r) for r in IDS],EFLAGS=u.reg_read(ux.UC_X86_REG_EFLAGS),MULs=counter[0],injected=observations)
def main():
    variants=p.read(p.O/'diagnostic-variants.json')['variants'];rng=random.Random(57);contexts=[]
    for ecx in [0,1,0x81,0xffff0000,0x80000081,0xffffffff]:
        for flags in [2,0x202,0xed7,0x40ed7]:
            regs=[rng.getrandbits(32) for _ in REGS];regs[1]=ecx;regs[4]=0x81000;contexts.append((regs,flags))
    for regs,flags in contexts:
        outputs=[run(bytes.fromhex(v['raw']),regs,flags) for v in variants]
        assert all((r['registers'],r['EFLAGS'])==(outputs[0]['registers'],outputs[0]['EFLAGS']) for r in outputs)
        assert outputs[0]['registers'][:3]==[0x0fe7a000,0,2] and outputs[0]['registers'][4]==regs[4]+4
    values=[0x12345678,0xffff1234,0xabcdef01,0xdeadbeef,0x81000,0x13579bdf,0x87654321,0x10203040]
    counts={v['name']:run(bytes.fromhex(v['raw']),values,0x202,count_mul=True)['MULs'] for v in variants}
    assert counts==dict(original=65536,**{'single-MUL':1,'precomputed':0,'skip-test':0})
    injected=[]
    for step in [1,2,65536]:
        for variant in variants:
            result=run(bytes.fromhex(variant['raw']),values,0x202,inject=step)
            failure=bool(result['EFLAGS']&1);expected=variant['name']=='original' or variant['name']=='single-MUL' and step==1
            assert failure==expected
            injected.append(dict(variant=variant['name'],failure_attempt=step,reported_failure=failure,actual_injections=result['injected']))
    p.dump(p.O/'diagnostic-tests.json',dict(status='PASS',normal_contexts=len(contexts),whole_routine_executions=len(contexts)*len(variants),
        full_GPR_and_raw_EFLAGS_equal=True,caller_live_stack_preserved=True,actual_MUL_counts=counts,synthetic_failure_regressions=injected,
        failure_model='Explicit corruption of a MUL result after the selected attempt; not claimed to reproduce a particular transistor-level386 defect.',
        specialized_profiles_lose_coverage=True,unknown_hardware_original_required=True,ISO_changes=0))
    print('V57 DIAGNOSTIC TESTS PASS',len(contexts)*4,'whole routines; observed65536/1/0/0 MULs;12 coverage regressions')
if __name__=='__main__':main()
