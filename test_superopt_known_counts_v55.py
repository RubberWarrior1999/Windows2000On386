"""Known bits justify CL counts, including unknown upper count bits."""
import json,random
import superopt_ssa_v55 as s
from test_lea_mov_v52 import execute as oracle
def main():
    fixtures=['mov ecx,4;shld eax,edx,cl;cmp edi,esi','mov cl,1;shl ax,cl;cmp edi,esi',
        'and ecx,224;or ecx,4;shrd eax,edx,cl;cmp edi,esi']
    rng=random.Random(5523);rows=[];checks=0
    for code in fixtures:
        raw=s.d.asm(code,0);state=s.execute(raw);assert state['known_CL_normalization']['count_low5_proved_from_code']
        for n in range(64):
            values=[rng.getrandbits(32) for r in s.R];flags=0x202;actual=oracle(raw,32,values,flags)
            predicted=[s.prior.number(state['regs'][r],values) for r in s.R]
            assert actual[0]==predicted,(code,values,actual,predicted);checks+=1
        rows.append(dict(assembly=code,original=raw.hex(),SSA=s.ssa(raw),normalization=state['known_CL_normalization'],
            rule='Only low5 bits determine the masked count; upper CL/ECX bits need not be zero.',production_approved=False))
    try:s.execute(s.d.asm('shld eax,edx,cl',0));raise AssertionError('Unproved CL accepted')
    except ValueError as e:rejected=str(e)
    s.v.dump(s.O/'known-count-tests.json',dict(status='PASS',independent_comparisons=checks,windows=rows,
        unknown_CL_rejection=rejected,actual_byte_layout_not_changed=True,experimental_promotion=False))
    print('KNOWN CL COUNT PASS',checks,flush=True)
if __name__=='__main__':main()
