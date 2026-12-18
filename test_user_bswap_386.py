"""User-mode loader selector with mocked NtProtectVirtualMemory outcomes."""
import sys,json,struct
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
OUT=d.R/'installer-v30'

def test(raw,m,base,family,failure=None,corrupt=False):
    image=t.loaded(raw,base);u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    mapping(base,len(image));u.mem_write(base,image);stack=0x93008000;mapping(stack-8192,16384)
    values={n:(j+1)*0x12345678&0xffffffff for j,n in enumerate(t.REGS)};values['esp']=stack
    flags=0xed7
    for n,r in t.REGS.items():u.reg_write(r,values[n])
    u.reg_write(UC_X86_REG_EFLAGS,flags);calls=[];count=[0]
    changed=m['selected'][0]
    if corrupt:u.mem_write(base+changed['rva'],b'\xcc')
    before={x['rva']:bytes(u.mem_read(base+x['rva'],x['window_size'])) for x in m['selected']}
    def code(cpu,at,size,_):
        if family==3 and at==base+m['probe_after_popfd_rva']:
            cpu.reg_write(UC_X86_REG_EFLAGS,cpu.reg_read(UC_X86_REG_EFLAGS)&~0x40000)
        if at==base+m['ntprotect_rva']:
            sp=cpu.reg_read(UC_X86_REG_ESP);args=[t.get(cpu,sp+4+4*j) for j in range(5)]
            proc,ptr,sizeptr,prot,oldptr=args
            assert proc==0xffffffff and t.get(cpu,ptr)==base+(m['selected'][0]['rva']&~4095) and t.get(cpu,sizeptr)==4096
            assert prot==(0x40 if not calls else 0x20)
            result=0xc000000d if failure=='initial' and len(calls)==0 or failure=='restore' and len(calls)==1 else 0
            t.put(cpu,oldptr,0x20 if not calls else 0x40);calls.append(dict(protection=prot,status=result))
            cpu.reg_write(UC_X86_REG_EAX,result);cpu.reg_write(UC_X86_REG_EIP,t.get(cpu,sp));cpu.reg_write(UC_X86_REG_ESP,sp+24)
    u.hook_add(UC_HOOK_CODE,code)
    end=base+m['hook_rva']+len(bytes.fromhex(m['original_prefix']))
    u.emu_start(base+m['hook_rva'],end,count=10000)
    assert u.reg_read(UC_X86_REG_EIP)==end
    # Replay the original loader prologue independently: it modifies EAX and
    # the stack argument at [ESP+4], while preserving all other registers/flags.
    expected=dict(values,eax=stack+0x10)
    assert {n:u.reg_read(r) for n,r in t.REGS.items()}==expected
    assert t.get(u,stack+4)==stack+0x10 and u.reg_read(UC_X86_REG_EFLAGS)==flags
    assert t.get(u,base+m['state_rva'])==1 and t.get(u,base+m['mode_rva'])==(3 if family==3 else 4)
    assert len(calls)==(0 if family>=4 else 1 if failure=='initial' else 3 if failure=='restore' else 2)
    for x in m['selected']:
        changed_ok=family==3 and failure is None and not(corrupt and x is changed)
        want=d.jump(x['rva'],x['thunk_rva'],x['window_size']) if changed_ok else before[x['rva']]
        assert bytes(u.mem_read(base+x['rva'],len(want)))==want,(family,failure,corrupt,x['rva'])
    # Re-entering for another thread does not repeat detection/protection.
    prior=len(calls)
    for n,r in t.REGS.items():u.reg_write(r,values[n])
    u.reg_write(UC_X86_REG_EFLAGS,flags);u.emu_start(base+m['hook_rva'],end,count=10000)
    assert len(calls)==prior

def main():
    from user_bswap_386 import build_ntdll
    m=build_ntdll(OUT);raw=Path(m['path']).read_bytes();cases=0
    for base in (m['original_base'],0x70000000):
        for family in (3,4,5,6):
            for fail in (None,'initial','restore'):
                for corrupt in (False,True):test(raw,m,base,family,fail,corrupt);cases+=1
    for x in m['selected']:
        for base in (m['original_base'],0x70000000):
            for seed in range(128):t.function_trial(raw,x,base,seed);cases+=1
    for x in m['selected']:
        assert not any(i.mnemonic.removeprefix('lock ') in ('bswap','cpuid','xadd','cmpxchg','cli') for i in d.MD.disasm(bytes.fromhex(x['thunk_bytes']),x['thunk_rva']))
    report=dict(status='PASS',cases=cases,sha256=d.sha(raw),selector_cases=48,
                cpu_probe_model='AC reserved-bit behavior modeled; protection syscalls mocked including failures',
                usermode_forbidden_operations='No CLI, CRx, FS KPCR or direct PTE accesses in user helpers',live_windows_tested=False)
    (d.R/'reports/iteration30-user-bswap-tests.json').write_text(json.dumps(report,indent=2)+'\n');print(report,flush=True)

if __name__=='__main__':main()
