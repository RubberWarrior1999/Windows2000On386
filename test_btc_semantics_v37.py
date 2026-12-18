"""CPL3 native bit operations and a register-index addressing counterexample.

These are ISA fixtures, not discoveries of an additional Windows module site.
No claim that arbitrary XOR or conditional CAS can be rewritten as BTC.
"""
import json
import direct_386_backend as d
import test_direct_386_backend as t
from test_native_atomic_families_v33 import operation,bts_counterexample
from test_user_native_atomics_v33 import ring3,STACK,TEB,PEB
from unicorn import *
from unicorn.x86_const import *

R=d.R;O=R/'reports/bit-cas-v37';CODE=0x54000000;DATA=0x45000140


def indexed(kind,index):
    u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    for at,n in ((CODE,4096),(DATA&~4095,4096),(STACK-4096,8192),(TEB,4096),(PEB,4096)):mapping(at,n)
    original=(0x11223344,0x55667788,0x99aabbcc,0xddeeff00)
    for n,v in enumerate(original):t.put(u,DATA-4+4*n,v)
    forms={'mask_xor':'mov edx,1; shl edx,cl; lock xor dword ptr [esi],edx',
           'unmasked_btc':'lock btc dword ptr [esi],ecx',
           'normalized_btc':'push ecx; and ecx,31; lock btc dword ptr [esi],ecx; pop ecx'}
    code=d.asm(forms[kind],CODE);u.mem_write(CODE,code)
    values={n:0x12345678 for n in t.REGS};values.update(ecx=index,esi=DATA,esp=STACK,ebp=STACK+0x100)
    begin=ring3(u,mapping,CODE,values,0x202);u.emu_start(begin,CODE+len(code),count=100)
    assert u.reg_read(UC_X86_REG_CS)==0x1b and u.reg_read(UC_X86_REG_ECX)==index
    got=tuple(t.get(u,DATA-4+4*n) for n in range(4))
    if kind=='normalized_btc':assert u.reg_read(UC_X86_REG_EFLAGS)&1==(original[1]>>(index&31))&1
    return dict(words=list(got),carry=u.reg_read(UC_X86_REG_EFLAGS)&1,code=code.hex())


def main():
    cases=0
    for op in ('bts','btr','btc'):
        for bit in (0,1,2,3,15,16,31):
            for old in (0,1,8,0x7fffffff,0x80000000,0xffffffff):
                for flags in (0x202,0xed7):operation(op,old,flags,bit);cases+=1
    examples=[]
    for index in (0,1,3,15,31,32,33,63,0xffffffff):
        expected=indexed('mask_xor',index);unmasked=indexed('unmasked_btc',index);normalized=indexed('normalized_btc',index)
        assert expected['words']==normalized['words']
        assert (expected['words']==unmasked['words'])==(index<32)
        examples.append(dict(index=hex(index),shift_mask_xor=expected,unmasked_btc=unmasked,normalized_btc=normalized,
                             unmasked_equivalent=index<32));cases+=3
    old=bts_counterexample(True);blind=bts_counterexample(False)
    assert old['memory']==0 and old['exit']=='failure' and blind['memory']==2 and blind['eax']==1
    cases+=2
    report=dict(status='PASS',cases=cases,native_bit_operations_run_in_cpl3=True,old_bit_cf_verified=True,
        register_index_examples=examples,
        conditional_ntdll_counterexample=dict(module='ntdll.dll',rva=0x3387d,original=old,blind_bts=blind),
        conclusion='BTC with a register index is not automatically equivalent to XOR with a 386 masked shift; normalize/prove the index and preserve its register/flag contract',
        source_manual='https://pdos.csail.mit.edu/6.828/2018/readings/i386.pdf',
        limits=['Unicorn execution, not a real 386 timing or paging test','Only CF is defined as the old-bit result of bit-modify instructions',
                'Indexed XOR fixture is an ISA example, not an identified Windows CAS site'],
        vm_modified=False,iso_modified=False,new_sites_applied=0)
    (O/'btc-and-bit-isa-tests.json').write_text(json.dumps(report,indent=2)+'\n')
    print('PASS',cases,'CPL3 bit / indexed-address / conditional-BTS cases',flush=True)


if __name__=='__main__':main()
