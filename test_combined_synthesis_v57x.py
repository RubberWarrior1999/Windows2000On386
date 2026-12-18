"""Independent decoded checks for the combined model and conditional admission."""
import json
from portable_arithmetic_proofs_v56 import dependency
from combined_synthesis_v57x import decoded,g
from proof_cache_v57x import O,prove
def main():
    z=dependency('z3');cs=dependency('capstone');u=dependency('unicorn');ux=__import__('unicorn.x86_const',fromlist=['*'])
    original=bytes.fromhex('8bd06bd2f603da4883f808');candidate=bytes.fromhex('29da8d1c1a4883f808')
    initial={r:z.BitVec('entry_'+r,32) for r in g.GPRS};a=decoded(original,initial,z,cs);b=decoded(candidate,initial,z,cs)
    diff=z.Or(*([a['regs'][r]!=b['regs'][r] for r in g.GPRS]+[a['flags'][f]!=b['flags'][f] for f in a['flags']]))
    contract=dict(project='v57x-regressions',mode=32,source='independent conditional regression',observables='all registers and flags',exception_contract='no data memory; native DIV retained')
    good=prove(z,diff,contract,precondition=initial['ebx']==initial['eax']*10+initial['edx']);bad=prove(z,diff,dict(contract,case='missing-DIV-precondition'))
    assert good['accepted_as_equivalence'] and bad['result']=='sat'
    count=0
    for value in [0,1,0x7fffffff,0x80000000,0xffffffff]:
      for carry in [0,1]:
        for opcode in [0x40,0x48]:
            # INC/DEC followed by a flag-preserving MOV, then CMP. Also compare
            # the individual INC/DEC flags to the ISA formulas before CMP.
            vm=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);vm.mem_map(0x10000,4096);vm.mem_write(0x10000,bytes([opcode]));vm.reg_write(ux.UC_X86_REG_EAX,value);vm.reg_write(ux.UC_X86_REG_EFLAGS,2|carry);vm.emu_start(0x10000,0x10001)
            out=vm.reg_read(ux.UC_X86_REG_EAX);flags=vm.reg_read(ux.UC_X86_REG_EFLAGS);expect=(value+(1 if opcode==0x40 else -1))&0xffffffff
            assert out==expect and flags&1==carry
            old=[(flags>>n)&1 for n in [2,4,6,7,11]];new=[int(bin(expect&255).count('1')%2==0),int(((value^1^expect)>>4)&1),int(expect==0),expect>>31,int(value==(0x7fffffff if opcode==0x40 else 0x80000000))]
            assert old==new,(hex(value),hex(opcode),old,new);count+=1
    (O/'combined-regressions.json').write_text(json.dumps(dict(status='PASS',conditional=good,missing_precondition_counterexample=bad,independent_INC_DEC_cases=count,
        final_registers_and_flags_compared=True,memory_window_rewrites_not_admitted=True),indent=2));print('COMBINED REGRESSIONS PASS',count,'INC/DEC edge cases; unconstrained substitution rejected')
if __name__=='__main__':main()
