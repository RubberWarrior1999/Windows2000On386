"""CMP flag-input elimination pilot, including DF and dead-stack observers."""
import hashlib,json,sys
from perf_storage_v59 import R,OUT,sha
from portable_arithmetic_proofs_v56 import dependency
sys.path.insert(0,str(R.parent/'superopt-shared-ssa-v61'))
from stack_liveness import analyze

def main():
    z=dependency('z3');folder=OUT/'atomics/flag-elision-r2';folder.mkdir(exist_ok=False)
    inventory=json.loads((OUT/'atomics/flags-role-audit.json').read_text());source=R/'reports/performance-v57/extension/windows-recovery/kernel-source.exe';assert sha(source)==inventory['image_SHA256'];pe=dependency('pefile').PE(str(source));rows=[]
    f=z.BitVec('saved_EFLAGS',32);arithmetic=z.BitVec('CMP_defined_arithmetic_flags',32);mask=0x8d5
    original=((f&0xfffffcff)&~mask)|(arithmetic&mask)
    alternative=((f&0xfffff9ff)&~mask)|(arithmetic&mask) # CLI + CLD; TF is not cleared by either.
    conditions=[('full_flags',f&0x100==0,original!=alternative),('arithmetic_only',z.BoolVal(True),(original&mask)!=(alternative&mask)),('full_flags_TF_DF_zero',f&0x500==0,original!=alternative)]
    proofs={}
    for name,pre,difference in conditions:
        feasible=z.Solver();feasible.add(pre);assert feasible.check()==z.sat
        solver=z.Solver();solver.add(pre,difference);status=str(solver.check());path=folder/(name+'.smt2');path.write_text(solver.to_smt2())
        proofs[name]=dict(status=status,precondition_feasible=True,query=str(path),SHA256=sha(path),witness=str(solver.model()) if status=='sat' else None)
    assert [proofs[n]['status'] for n,_,_ in conditions]==['sat','unsat','unsat']
    for c in inventory['local_CMP_candidates']:
        start=c['RVA']-10;raw=pe.get_data(start,11);assert raw.hex()=='ff75fc812424fffcffff9d';assert pe.get_data(c['RVA']+1,3).hex()=='39c89c'
        identity=dict(project='windows2000',image_sha256=inventory['image_SHA256'],CPU='am386-dx40',contract='Performance')
        evidence=dict(verified=True,identity=identity,artifact_sha256=proofs['full_flags_TF_DF_zero']['SHA256'],verifier_sha256=sha(__file__))
        # Conditional pilot only: do not claim actual callers establish DF=0.
        common=dict(kind='overwrite',address={'add':['SP',-4]},width=4,same_value_evidence=evidence)
        problem=dict(identity=identity,precondition=None,residual_writes=[dict(address={'add':['SP',-4]},width=4)],paths=[dict(condition=None,events=[common])],CFG_closed=False,observer_evidence={})
        normal=analyze(problem,z);problem['paths'][0]['events']=[dict(kind='exception'),common];fault=analyze(problem,z)
        assert normal['paths'][0]['residual_at_boundary']=='unsat' and fault['hazards'];assert not normal['functional_contract_ready'] and not fault['functional_contract_ready']
        rows.append(dict(site_RVA=c['site_RVA'],window_RVA=start,original=raw.hex(),potential_bytes=11,source_has_CLD=True,DF_zero_at_all_entries_proved=False,conditional_normal_dead_stack=normal,possible_exception_observer=fault,architecture_counterexample_is_not_a_Windows_reachability_trace=True,certified_bytes=0,production_promoted=False))
    report=dict(status='TWO_CONDITIONAL_ELISIONS_DF_AND_STACK_OBLIGATIONS_OPEN',proofs=proofs,rows=rows,arithmetic_overwrite_does_not_imply_full_flags_equivalence=True,total_potential_bytes=sum(r['potential_bytes'] for r in rows),certified_bytes=0,reused_bytes=0,shared_stack_model_SHA256=sha(R.parent/'superopt-shared-ssa-v61/stack_liveness.py'),foreign_offsets_or_certificates_imported=False,scope='DF counterexample at the intermediate CMP/PUSHFD, not a proof of a different normal helper return. Common overwrite is conditional; no memory-fault or asynchronous-observer proof is inferred.')
    (folder/'result.json').write_text(json.dumps(report,indent=2));print('FLAG ELISION: DF counterexample; two conditional 11-byte opportunities; 0 certified',flush=True)

if __name__=='__main__':main()
