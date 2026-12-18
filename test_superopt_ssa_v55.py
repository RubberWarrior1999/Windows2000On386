"""Independent typed arithmetic/flag model checks and permanent regressions."""
import json,random
import superopt_ssa_v55 as s
from test_lea_mov_v52 import execute as oracle
z=s.z;O=s.O;BITS=dict(CF=0,PF=2,AF=4,ZF=6,SF=7,OF=11)
def main():
    O.mkdir(exist_ok=True);(O/'proofs').mkdir(exist_ok=True);rng=random.Random(5502);checks=0
    codes=['mul bl','mul ah','mul cx','mul ecx','imul bl','imul cx','imul ecx','imul eax,ebx,3',
        'imul ax,bx,-7','shld eax,edx,0','shld eax,edx,1','shld eax,edx,17','shrd eax,edx,1','shrd eax,edx,31',
        'shld ax,dx,15','shrd ax,dx,7','sar al,7','rol ax,17','ror eax,9']
    for code in codes:
        raw=s.d.asm(code,0);model=s.execute(raw)
        for n in range(64):
            values=[rng.getrandbits(32) for r in s.R] if n>=5 else [[0,0xffffffff,1,0x80000000,0x7fffffff][n]]*8
            flags=2|(rng.getrandbits(12)&0xcd5);actual=oracle(raw,32,values,flags)
            substitutions=[(z.BitVec(r,32),s.prior.lm.q.BV(x,32)) for r,x in zip(s.R,values)]+[(z.Bool(f),z.BoolVal(bool(flags&(1<<b)))) for f,b in BITS.items()]
            predicted=[z.simplify(z.substitute(model['regs'][r],*substitutions)).as_long() for r in s.R]
            assert actual[0]==predicted,(code,values,actual[0],predicted)
            for f,b in BITS.items():
                if f not in model['undefined']:
                    expected=z.is_true(z.simplify(z.substitute(model['flags'][f],*substitutions)))
                    assert expected==bool(actual[1]&(1<<b)),(code,f,expected,actual[1])
            checks+=1
    rejects=[]
    for name,old,new in [
      ('MUL64-high-half','mov ecx,2;mul ecx;cmp edi,esi','mov ecx,2;imul eax,eax,2;cmp edi,esi'),
      ('MUL16-preserve-partials','mov cx,2;mul cx;cmp edi,esi','mov cx,2;shl ax,1;cmp edi,esi'),
      ('sign-versus-zero','movsx eax,ax;cmp edi,esi','movzx eax,ax;cmp edi,esi'),
      ('double-shift-lost-source','shld eax,edx,4;cmp edi,esi','shl eax,4;cmp edi,esi')]:
        a=s.d.asm(old,0);b=s.d.asm(new,0);proof=s.verify(a,b,save=O/'proofs'/('regression-'+name+'.smt2'))
        assert not proof['proved'] and proof.get('result')=='sat',(name,proof)
        rejects.append(dict(name=name,old=a.hex(),new=b.hex(),**proof))
    a=s.d.asm('mov eax,ebx;cmp ecx,edx',0);b=s.d.asm('mov eax,0;cmp ecx,edx',0)
    vacuous=s.verify(a,b,z.BoolVal(False));assert not vacuous['proved']
    unsupported=[]
    for code in ['shld ax,dx,16','shrd eax,edx,cl']:
        try:s.execute(s.d.asm(code,0));raise AssertionError('Unsupported count accepted')
        except ValueError as e:unsupported.append(dict(assembly=code,reason=str(e)))
    s.v.dump(O/'model-tests.json',dict(status='PASS',independent_model_comparisons=checks,
        instructions=codes,full_eight_GPRs=True,defined_flags_checked=True,MUL_result_widths=[16,32,64],
        regressions=rejects,vacuous_precondition_rejected=vacuous,unsupported_count_rejections=unsupported,
        SHLD_SHRD_OF='Conservative80386 contract: OF not assumed defined for nonzero count; final observers must kill/prove its liveness.',
        scope='Unicorn endpoint oracle; no claim about Windows, physical CPU clocks, memory or concurrency.'))
    print('SSA MODEL PASS',checks,'SAT regressions',len(rejects),flush=True)
if __name__=='__main__':main()
