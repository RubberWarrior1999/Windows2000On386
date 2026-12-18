"""CPL3 counterexamples: conditional CAS is not an unconditional bit/write op."""
import json
import direct_386_backend as d
import test_direct_386_backend as t
from test_user_native_atomics_v33 import ring3,STACK,TEB,PEB
from unicorn import *
from unicorn.x86_const import *

CODE=0x42000000;DATA=0x45000140;END=0x61000000


def execute(asm,old,flags):
    u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    for at,n in ((CODE,4096),(DATA,4096),(END,4096),(STACK-4096,8192),(TEB,4096),(PEB,4096)):mapping(at,n)
    binary=d.asm(asm+'; jmp '+str(END),CODE);u.mem_write(CODE,binary);t.put(u,DATA,old)
    values={name:0x12345678 for name in t.REGS};values.update(esp=STACK,edi=DATA,ebp=STACK+0x100)
    seen=[]
    def stop(cpu,pc,size,_):
        if pc==END:seen.append(pc);cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,stop);begin=ring3(u,mapping,CODE,values,flags);u.emu_start(begin,END+1,count=80)
    assert seen and u.reg_read(UC_X86_REG_CS)==0x1b
    return dict(memory=t.get(u,DATA),eax=u.reg_read(UC_X86_REG_EAX))


def main():
    patterns=[('usbcamd.sys 0x3d1c',0,2,'lock bts dword ptr [edi],1'),
        ('usbcamd.sys 0x3d6f',2,0,'lock btr dword ptr [edi],1'),
        ('srv.sys 0x6d57/0x6d75',1,0,'lock btr dword ptr [edi],0'),
        ('mrxsmb.sys 0xbd1f',0,1,'lock bts dword ptr [edi],0'),
        ('ole32.dll 0xbcb94',0,0x12345000,'mov eax,0x12345000; xchg dword ptr [edi],eax')]
    rows=[];count=0
    for label,expected,desired,candidate in patterns:
        examples=[]
        for old in (expected,3,0x80000003,0x22345000):
            for flags in (0x202,0xed7):
                reference=execute(f'mov eax,{expected}; mov edx,{desired}; lock cmpxchg dword ptr [edi],edx',old,flags)
                replacement=execute(candidate,old,flags);count+=1
                if reference['memory']!=replacement['memory']:examples.append(dict(old=old,reference=reference,rejected_replacement=replacement))
        assert examples,label
        rows.append(dict(pattern=label,expected=expected,desired=desired,rejected_candidate=candidate,
            memory_counterexamples=examples,scope='CAS state transitions inferred from exact decoded context; other runtime invariants not assumed'))
    report=dict(status='PASS_UNSAFE_REPLACEMENTS_REJECTED',cases=count,examples=rows,actual_CPL3=True,
        reason='Without a proved retry/invariant, a third value must remain untouched by CAS',vm_modified=False,iso_modified=False)
    (d.R/'reports/cas-expanded-v39/exclusion-counterexamples.json').write_text(json.dumps(report,indent=2)+'\n')
    print('PASS',count,'conditional-CAS rejection comparisons',flush=True)


if __name__=='__main__':main()
