"""Concrete complete-state controls for exact14; no Windows certificate."""
import random
from v66_common import *
import arithmetic365_v66 as A

def main():
    storage();uc=dependency('unicorn');from unicorn import x86_const as X
    names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];ids=[getattr(X,'UC_X86_REG_'+n.upper()) for n in names];rng=random.Random(0x66365)
    boundaries=[0,1,69,70,73,127,128,138,139,0xffff,0x10000,0x7fffffff,0x80000000,0xffffffff]
    cases=[]
    for value in boundaries:
        for flags in (2,0x8d7,0x202,0x600,0x3002,0x40002):cases.append(([rng.getrandbits(32) for _ in names],value,flags))
    cases.extend(([rng.getrandbits(32) for _ in names],rng.getrandbits(32),2|(rng.getrandbits(1)<<9)|(rng.getrandbits(1)<<10)|(rng.getrandbits(6)&0x35)) for _ in range(256))
    rows=[]
    for index,(regs,esi,flags) in enumerate(cases):
        regs[6]=esi;outputs=[]
        for raw in (A.OLD,A.NEW):
            em=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32);em.mem_map(0x10000,4096);em.mem_write(0x10108,raw)
            for reg,value in zip(ids,regs):em.reg_write(reg,value)
            em.reg_write(X.UC_X86_REG_EFLAGS,flags);em.emu_start(0x10108,0x10108+len(raw))
            outputs.append(dict(GPR=[em.reg_read(reg) for reg in ids],EFLAGS=em.reg_read(X.UC_X86_REG_EFLAGS),EIP=em.reg_read(X.UC_X86_REG_EIP)))
        assert outputs[0]==outputs[1],(index,regs,flags,outputs)
        rows.append(dict(index=index,ESI=hex(esi),input_flags=hex(flags),state_SHA256=hashlib.sha256(json.dumps(outputs[0],sort_keys=True).encode()).hexdigest()))
    save('arithmetic/365-differential.json',dict(source_sha256=A.SOURCE_SHA,old=A.OLD.hex(),new=A.NEW.hex(),comparisons=len(rows),seed=0x66365,rows=rows,all_complete_GPR_and_EFLAGS_equal=True,engine='Unicorn '+uc.__version__,scope='Concrete encoding cross-check. Modern Unicorn is not the 386/486 architectural authority; no TF event equivalence asserted; no Windows qualification.',production_promoted=False))
    print(len(rows),'complete-state comparisons passed',flush=True)

if __name__=='__main__':main()
