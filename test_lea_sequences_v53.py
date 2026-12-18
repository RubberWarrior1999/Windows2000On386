"""Independent execution validates the expanded model and discovered blocks."""
import json,random
import lea_sequences_v53 as s
from test_lea_mov_v52 import execute
z=s.z;O=s.O;BITS=dict(CF=0,PF=2,AF=4,ZF=6,SF=7,OF=11)
def check_model(raw,inputs,flags):
    actual=execute(raw,32,inputs,flags);state=s.execute(raw)
    substitutions=[(z.BitVec(r,32),s.lm.q.BV(n,32)) for r,n in zip(s.R,inputs)]+[(z.Bool(f),z.BoolVal(bool(flags&(1<<bit)))) for f,bit in BITS.items()]
    predicted=[z.simplify(z.substitute(state['regs'][r],*substitutions)).as_long() for r in s.R]
    assert actual[0]==predicted,(raw.hex(),actual,predicted)
    for f,bit in BITS.items():
        if f in state['undefined']:continue
        expected=z.is_true(z.simplify(z.substitute(state['flags'][f],*substitutions)))
        assert expected==bool(actual[1]&(1<<bit)),(raw.hex(),f,expected,actual[1])
    return actual,state
def main():
    report=json.loads((O/'synthesis.json').read_text());rng=random.Random(5311);model_checks=0;endpoint_checks=0;strict_checks=0
    for family in report['families']:
        old=bytes.fromhex(family['old'])
        for n in range(16):
            inputs=[rng.getrandbits(32) for _ in s.R];flags=2|(rng.getrandbits(12)&0xcd5)
            a,sa=check_model(old,inputs,flags);model_checks+=1
            for alt in family['alternatives']:
                new=bytes.fromhex(alt['new']);b,sb=check_model(new,inputs,flags);model_checks+=1
                assert a[0]==b[0]
                for f,bit in BITS.items():
                    if f not in sa['undefined']:assert bool(a[1]&(1<<bit))==bool(b[1]&(1<<bit))
                endpoint_checks+=1
                if alt['strict_proved']:
                    assert a==b,(family['family'],alt['new'],a,b);strict_checks+=1
    # Re-run saved SAT witnesses as formal regressions, including every named
    # flag/auxiliary/partial-register counterexample. Layout-only rejections
    # must remain endpoint-equivalent and strictly rejected.
    regressions=[]
    for r in report['regressions']:
        proof=s.compare(bytes.fromhex(r['old']),bytes.fromhex(r['new']))
        assert not proof['strict_proved']
        assert proof['endpoint_proved']==r['endpoint_proved']
        regressions.append(dict(name=r['name'],endpoint_proved=proof['endpoint_proved'],strict_proved=False))
    s.v.dump(O/'model-tests.json',dict(status='PASS',independent_Unicorn_model_checks=model_checks,
        endpoint_differentials=endpoint_checks,full_EFLAGS_and_EIP_strict_endpoint_checks=strict_checks,
        regressions=regressions,IMUL_signed_CF_OF_and_partial_width_verified=True,
        undefined_flags='Compared only where defined for model endpoint tests. Full actual EFLAGS compared for boundary-preserving candidates.',
        RF_TF_DRx='Separate actual protected-mode ROM, not simulated in this endpoint test.'))
    print('SEQUENCE MODEL PASS',model_checks,endpoint_checks,strict_checks,flush=True)
if __name__=='__main__':main()
