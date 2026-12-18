"""Mask-parametric modular lemmas and rejected arbitrary-mask generalizations."""
import hashlib,json
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency
z=dependency('z3');OUT=R/'reports/performance-v62/lemmas'
def main():
    OUT.mkdir(exist_ok=False);rows=[]
    for width in [8,16,32]:
        x,y,m=z.BitVecs('x y mask',width);low=(m&(m+1))==0
        cases=[('neg-mask',z.BoolVal(True),(-(x&m))&m,(-x)&m),('add-masked',z.BoolVal(True),((x&m)+(y&m))&m,(x+y)&m),('sub-masked',z.BoolVal(True),((x&m)-(y&m))&m,(x-y)&m),('xor-mask',z.BoolVal(True),((x&m)^(y&m))&m,(x^y)&m),('and-idempotent',z.BoolVal(True),(x&m)&m,x&m)]
        for name,_,a,b in cases:
            for label,pre in [('low_prefix',low),('arbitrary',z.BoolVal(True))]:
                solver=z.Solver();solver.set(timeout=10000);solver.add(pre,a!=b);answer=str(solver.check());assert answer!='unknown';text=solver.to_smt2().encode();digest=hashlib.sha256(text).hexdigest();p=OUT/(digest+'.smt2');p.write_bytes(text);rows.append(dict(family=name,width=width,domain=label,result=answer,query_SHA256=digest,counterexample=str(solver.model()) if answer=='sat' else None,scope='Value relation only; flags, register liveness, memory/faults and all source entries separate.'))
        for name in ['neg-mask','add-masked','sub-masked']:assert next(r['result'] for r in rows if r['width']==width and r['family']==name and r['domain']=='low_prefix')=='unsat'
    (OUT/'result.json').write_text(json.dumps(dict(status='MASK_PARAMETRIC_VALUE_LEMMAS',queries=rows,mask_precondition='m & (m + 1) == 0 in the corresponding bit width; includes zero and all-one mask',arbitrary_masks_not_assumed_valid=True,integration=False),indent=2));print('LEMMAS',len(rows),'queries',sum(r['result']=='sat' for r in rows),'counterexamples')
if __name__=='__main__':main()
