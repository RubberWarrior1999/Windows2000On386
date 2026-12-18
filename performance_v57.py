"""Independent Performance Edition research; never writes v56 or active media."""
import hashlib,json,struct
from pathlib import Path
import constant_fold_v56 as previous
R=previous.R;O=R/'reports/performance-v57';V56=previous.O
s=previous.s;d=previous.d;z=previous.z
O.mkdir(exist_ok=True);(O/'proofs').mkdir(exist_ok=True)
s.O=O;s.PROOF_CONTEXT={'revision':57,'profile':'explicit-Performance-Edition'};s.BUDGET['SMT_timeout_ms']=10000
def read(path):return json.loads(Path(path).read_text(encoding='utf-8'))
def dump(path,value):s.v.dump(Path(path),value)
def sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda:stream.read(4<<20),b''):h.update(chunk)
    return h.hexdigest()
def asm(text,address=0):return d.asm(text,address)
def prove(old,new,name,precondition=None):return s.verify(old,new,precondition=precondition,save=O/'proofs'/(name+'.smt2'))
def prove_substitution(old,new,name,definitions):
    a,b=s.execute(old),s.execute(new);assert not a['events'] and not b['events'] and not a['undefined'] and not b['undefined']
    pairs=[(z.BitVec(reg,32),value) for reg,value in definitions]
    condition=z.And(*[left==right for left,right in pairs]);feasible=z.Solver();feasible.add(condition);assert feasible.check()==z.sat
    differences=[]
    for kind,names in [('regs',s.R),('flags',s.m.FLAGS)]:
        for reg in names:
            left=z.simplify(z.substitute(a[kind][reg],*pairs),som=True);right=z.simplify(z.substitute(b[kind][reg],*pairs),som=True)
            differences.append(z.simplify(left!=right,som=True))
    solver=z.Solver();solver.set(timeout=10000);solver.add(z.Or(*differences));record=query(solver,name,'unsat')
    return dict(record,proved=True,precondition=condition.sexpr(),precondition_satisfiable=True,all_256_GPR_bits=True,
        all_six_arithmetic_flags_defined_and_equal=True,strategy='Exact substitution of a definitional equality; no observable dropped',memory_events=0)
def query(solver,name,expected):
    result=str(solver.check());assert result==expected,(name,result)
    data=solver.to_smt2().encode();path=O/'proofs'/(name+'-'+hashlib.sha256(data).hexdigest()+'.smt2');path.write_bytes(data)
    return dict(result=result,query=str(path),sha256=sha(path))
def baseline():
    paths=[R/'optimization_policy_v55.json',R/'reports/superopt-v55/catalog-final.json',V56/'catalog-final.json',V56/'verification.json',
        R/'reports/maxperf-v54/component.json',R/'reports/movzx-v47/component.json']
    records=[dict(path=str(p),sha256=sha(p)) for p in paths if p.exists()]
    for site in read(V56/'target-proofs.json')['kernel_fold']:
        assert sha(site['source'])==site['source_sha256']
    dump(O/'baseline.json',dict(strict_and_previous_records=records,preserved_media=read(R/'documentation/maintenance-20261203/cleanup-plan.json')['preserved']))

if __name__=='__main__':baseline()
