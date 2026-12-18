"""Execute RPCRT4's clear-bit loops through their real user-mode RET.

They return a full old DWORD, so CF alone cannot replace that return contract.
The prologue's two saved registers are fixture stack values. No PE is emitted.
"""
import json
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
from test_user_native_atomics_v33 import ring3,STACK,TEB,PEB
from unicorn import *
from unicorn.x86_const import *

R=d.R;O=R/'reports/bit-cas-v37';DATA=0x45000140;END=0x61000000
A=json.loads((O/'audit.json').read_text())
ROW=next(x for x in A['candidates'] if x['module']=='rpcrt4.dll');RAW=Path(ROW['source']).read_bytes()
assert d.sha(RAW)==ROW['sha256'];P=d.pefile.PE(data=RAW);BASE=P.OPTIONAL_HEADER.ImageBase
KR=(R/'installer-v34/user/kernel32.dll').read_bytes();KB=0x7c570000


def run(start,bit,old,flags):
    u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    for base,raw in ((BASE,RAW),(KB,KR)):
        image=t.loaded(raw,base);mapping(base,len(image));u.mem_write(base,image)
    for at,n in ((STACK-4096,8192),(DATA,4096),(END,4096),(TEB,4096),(PEB,4096)):mapping(at,n)
    t.put(u,DATA,old);t.put(u,BASE+0x10a0,KB+0xb5fc)
    t.put(u,STACK,0x11223344);t.put(u,STACK+4,0x55667788);t.put(u,STACK+8,END)
    values={n:0x12345678 for n in t.REGS};values.update(edi=DATA,esp=STACK,ebp=STACK+0x100)
    seen=[]
    def hook(cpu,pc,size,_):
        if pc==END:seen.append(pc);cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,hook);begin=ring3(u,mapping,BASE+start,values,flags)
    u.emu_start(begin,END+1,count=100)
    assert seen and u.reg_read(UC_X86_REG_CS)==0x1b
    assert u.reg_read(UC_X86_REG_EAX)==old
    assert t.get(u,DATA)==old&~(1<<bit)&0xffffffff
    assert u.reg_read(UC_X86_REG_EDI)==0x11223344 and u.reg_read(UC_X86_REG_ESI)==0x55667788
    assert u.reg_read(UC_X86_REG_ESP)==STACK+12
    return dict(old=old,returned_eax=u.reg_read(UC_X86_REG_EAX),old_bit=(old>>bit)&1,memory=t.get(u,DATA))


def main():
    rows=[];cases=0
    for start,cas,bit in ((0x15fd2,0x15fdb,2),(0x1973b,0x19744,1)):
        values=[]
        for old in (0,1,2,4,0x100,0x200,0x80000000,0xffffffff):
            for flags in (0x202,0xed7):values.append(run(start,bit,old,flags));cases+=1
        a=next(x for x in values if x['old']==0x100);b=next(x for x in values if x['old']==0x200)
        assert a['old_bit']==b['old_bit']==0 and a['returned_eax']!=b['returned_eax']
        rows.append(dict(module='rpcrt4.dll',sha256=ROW['sha256'],loop_start=start,cas_rva=cas,bit=bit,
                         equal_CF_distinct_required_returns=[a,b],conclusion='No generic helper replacement with only BTR/CF; a narrower caller-specific proof may still be possible'))
    report=dict(status='PASS_FULL_OLD_WORD_REQUIREMENT_CONFIRMED',cases=cases,examples=rows,
                native_x86_reference_in_cpl3=True,vm_modified=False,iso_modified=False,new_sites_applied=0)
    (O/'btr-oldword-tests.json').write_text(json.dumps(report,indent=2)+'\n')
    print('PASS',cases,'actual-RPCRT4 return cases',flush=True)


if __name__=='__main__':main()
