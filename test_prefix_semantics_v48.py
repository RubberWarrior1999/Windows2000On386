"""Cross-check the extended arithmetic/LEA symbolic model against execution."""
import json
import random
import prefix_semantic_catalog_v48 as catalog
import boolean_algebra_v43 as q
from test_boolean_v43 import native,REGS,BITS


def main():
    model=catalog.semantics();rng=random.Random(4800386);count=0
    for name,prefix,old,new in catalog.CASES:
        for body in [old,new]:
            raw=q.d.asm((prefix+';' if prefix else '')+body,0)
            regs,flags,undefined=model(raw)
            for trial in range(64):
                inputs={r:rng.getrandbits(32) for r in REGS};initial=0x202|sum(1<<bit for n,bit in enumerate(BITS.values()) if trial&(1<<n))
                values,eflags,events=native(raw,inputs,initial)
                subs=[(q.z.BitVec(r,32),q.BV(value,32)) for r,value in inputs.items()]+[(q.z.Bool(f),q.z.BoolVal(bool(initial&(1<<bit)))) for f,bit in BITS.items()]
                assert not events
                for r,value in regs.items():assert values[r]==q.z.simplify(q.z.substitute(value,*subs)).as_long(),(name,body,trial,r)
                for f,value in flags.items():
                    if f in undefined:continue
                    assert bool(eflags&(1<<BITS[f]))==q.z.is_true(q.z.simplify(q.z.substitute(value,*subs))),(name,body,trial,f)
                count+=1
    result=dict(status='PASS',instruction_sequences=len(catalog.CASES)*2,contexts_per_sequence=64,
                comparisons=count,all_eight_GPRs=True,all_defined_arithmetic_flags=True,
                emulator='Unicorn 2.1.4',CPU_timing_or_guest_stability_not_claimed=True)
    (catalog.O/'semantic-catalog/model-tests.json').write_text(json.dumps(result,indent=2)+'\n')
    print('SEMANTIC MODEL PASS',count,flush=True)


if __name__=='__main__':main()
