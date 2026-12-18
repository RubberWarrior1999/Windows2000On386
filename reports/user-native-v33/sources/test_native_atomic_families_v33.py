"""Check requested native families in CPL3 and a rejected CAS/BTS rewrite."""
import json,struct
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
from test_user_native_atomics_v33 import ring3,STACK,TEB,PEB,NT_RAW,NT
from unicorn import *
from unicorn.x86_const import *
R=d.R;CODE=0x54000000;DATA=0x45000140

def operation(op,old,flags,index=3):
    u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    for va,n in ((CODE,4096),(DATA,4096),(STACK-4096,8192),(TEB,4096),(PEB,4096)):mapping(va,n)
    t.put(u,DATA,old);t.put(u,DATA+4,0)
    if op=='xchg':asm='xchg dword ptr [esi],eax'
    elif op in ('bts','btr','btc'):asm=f'lock {op} dword ptr [esi],{index}'
    elif op in ('inc','dec','not','neg'):asm=f'lock {op} dword ptr [esi]'
    else:asm=f'lock {op} dword ptr [esi],eax'
    code=d.asm(asm,CODE);u.mem_write(CODE,code)
    values={n:0x12345678*(j+1)&0xffffffff for j,n in enumerate(t.REGS)};values.update(esi=DATA,eax=3,esp=STACK,ebp=STACK+0x100)
    start=ring3(u,mapping,CODE,values,flags);u.emu_start(start,CODE+len(code),count=100)
    result=t.get(u,DATA);after=u.reg_read(UC_X86_REG_EFLAGS);assert u.reg_read(UC_X86_REG_CS)==0x1b
    expected={'inc':old+1,'dec':old-1,'add':old+3,'sub':old-3,'and':old&3,'or':old|3,'xor':old^3,'not':~old,'neg':-old,'xchg':3,
              'bts':old|(1<<index),'btr':old&~(1<<index),'btc':old^(1<<index)}[op]&0xffffffff
    assert result==expected,(op,hex(old),hex(result),hex(expected))
    if op in ('bts','btr','btc'):assert after&1==(old>>index)&1
    if op in ('not','xchg'):assert after==flags
    if op in ('inc','dec'):assert after&1==flags&1
    if op=='neg':assert bool(after&1)==bool(old)
    if op=='xchg':assert u.reg_read(UC_X86_REG_EAX)==old

def bts_counterexample(original):
    u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u);nb=NT['original_base'];image=t.loaded(NT_RAW,nb)
    mapping(nb,len(image));u.mem_write(nb,image)
    for va,n in ((CODE,4096),(DATA,4096),(STACK-4096,8192),(TEB,4096),(PEB,4096)):mapping(va,n)
    t.put(u,DATA,0x100)
    values={n:0 for n in t.REGS};values.update(esi=DATA,esp=STACK,ebp=STACK+0x100)
    if original:
        begin=nb+0x3385c;atomic=nb+0x3387d;stops={nb+0x33885:'success',nb+0x33889:'failure'}
    else:
        code=d.asm('mov ebx,[esi]; test ebx,ebx; jz failed; test bl,2; jnz failed; lock bts dword ptr [esi],1; jc failed; mov eax,1; jmp done; failed: xor eax,eax; done: nop',CODE)
        u.mem_write(CODE,code);begin=CODE;atomic=next(i.address for i in d.MD.disasm(code,CODE) if i.mnemonic=='lock bts');stops={CODE+len(code)-1:'done'}
    injected=[False];result=[]
    def hook(cpu,at,size,unused):
        if at==atomic and not injected[0]:t.put(cpu,DATA,0);injected[0]=True
        if at in stops:result.append(stops[at]);cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,hook);start=ring3(u,mapping,begin,values,0x202);u.emu_start(start,0,count=1000)
    assert injected[0] and result
    return dict(memory=t.get(u,DATA),exit=result[0],eax=u.reg_read(UC_X86_REG_EAX))

def main():
    ops=('inc','dec','add','sub','and','or','xor','not','neg','bts','btr','btc','xchg');cases=0
    for op in ops:
        for old in (0,1,8,0x7fffffff,0x80000000,0xffffffff):
            for flags in (0x202,0xed7):operation(op,old,flags);cases+=1
    original=bts_counterexample(True);naive=bts_counterexample(False)
    assert original['memory']==0 and original['exit']=='failure' and naive['memory']==2 and naive['eax']==1
    report=dict(status='PASS',cases=cases+2,native_cpl3_families=list(ops),
        counterexample=dict(module='ntdll.dll',rva='0x3387d',initial_value='0x100',interleaving='Another actor clears the word between the nonzero check and the atomic update',
            original=original,naive_lock_bts=naive,conclusion='BTS would turn a null word into 2 and report success; original CAS retries and preserves zero'),
        limits='Modeled interleaving, not a real SMP stress test; ISA instructions execute in CPL3')
    (R/'reports/iteration33-native-family-tests.json').write_text(json.dumps(report,indent=2)+'\n');print(cases+2,'CPL3 instruction / counterexample tests PASS',flush=True)
if __name__=='__main__':main()
