"""Independent stack-slot regressions and an explicitly unclosed DXT contract."""
import copy,json,sys
from pathlib import Path
from contracts_v61 import OUT,put
from active_helpers_v58 import R,read,sha,dependency
from dxt_shared_v61 import candidate
sys.path.insert(0,str(R.parent/'superopt-shared-ssa-v61'))
import stack_liveness as S

def regression_problems():
    identity=dict(project='synthetic-regression-only',image_sha256='0'*64,CPU='fixture',contract='Performance')
    cert=dict(identity=identity,verified=True,artifact_sha256='1'*64,verifier_sha256='2'*64)
    overwrite=dict(kind='overwrite',address={'add':['esp',-4]},width=4,same_value_evidence=cert)
    base=dict(identity=identity,CFG_closed=True,residual_writes=[dict(address={'add':['esp',-4]},width=4)],paths=[dict(events=[overwrite])],observer_evidence={k:cert for k in S.OBSERVER_OBLIGATIONS},replacement_kind='register_permutation')
    rows=[]
    def add(name,problem,ready,reason):rows.append((name,problem,ready,reason))
    add('full-kill-before-read',copy.deepcopy(base),True,'A proved overwrite makes the residual dead')
    p=copy.deepcopy(base);p['paths'][0]['events'].append(dict(kind='read',address={'add':['esp',-4]},width=4));add('read-after-full-kill',p,True,'Later read observes identical overwrite')
    p=copy.deepcopy(base);p['paths'][0]['events'].insert(0,dict(kind='read',address={'add':['esp',-4]},width=4));add('read-before-kill',p,False,'Residual is observed')
    p=copy.deepcopy(base);p['paths'][0]['events'][0]['width']=2;p['paths'][0]['events'].append(dict(kind='read',address={'add':['esp',-2]},width=2));add('partial-kill-upper-half-live',p,False,'Partial definition does not kill four bytes')
    p=copy.deepcopy(base);p['paths'][0]['events'].insert(0,dict(kind='read',address='alias',width=4));add('unknown-alias',p,False,'An unknown address may alias below ESP')
    p=copy.deepcopy(base);p['precondition']=['eq','alias',{'add':['esp',8]}];p['paths'][0]['events'].insert(0,dict(kind='read',address='alias',width=4));add('proved-disjoint-alias',p,True,'Modular addresses proved disjoint')
    for kind in ['escape','reentry','exception','asynchronous','call']:
        p=copy.deepcopy(base);p['paths'][0]['events'].insert(0,dict(kind=kind));add(kind+'-before-kill',p,False,'Unknown observer is not silently excluded')
    p=copy.deepcopy(base);p['CFG_closed']=False;add('indirect-path-pending',p,False,'Finite source paths do not close indirect entries')
    p=copy.deepcopy(base);p['paths'][0]['condition']=['eq','branch',0];add('one-conditional-path-only',p,False,'Uncovered paths block proof')
    p=copy.deepcopy(base);p['observer_evidence']={};add('no-asynchronous-domain-certificate',p,False,'Local liveness is not global observer closure')
    p=copy.deepcopy(base);p['replacement_kind']='memory_XCHG';add('memory-XCHG-needs-stronger-contract',p,False,'Register permutation certificate does not cover implicit locking and memory faults')
    p=copy.deepcopy(base);p['precondition']=['eq','esp',0];add('modular-stack-wrap',p,True,'The byte address model wraps at 32 bits')
    return rows

def main():
    z=dependency('z3');results=[]
    for name,p,expected,reason in regression_problems():
        result=S.analyze(p,z);assert result['functional_contract_ready']==expected,(name,result)
        results.append(dict(name=name,expected_ready=expected,reason=reason,result=result))
    inv,h,im,iat,identity,old,new=candidate();domain=dict(project='Windows2000',image_sha256=h['image_sha256'],CPU='am386-dx40',contract='Performance')
    # At the relay entry, ESP addresses saved EAX. PUSH ECX writes ESP-4.
    proof=next(p for p in read(OUT/'DXTMSFT/permanent-seed.json')['proofs'] if p['name']=='DXT-complete-fallback-memory-and-state')
    raw=Path(proof['query']).read_bytes();assert sha(raw)==proof['sha256'];solver=z.Solver();solver.add(z.parse_smt2_string(raw.decode()));assert solver.check()==z.unsat
    overwrite=dict(identity=domain,verified=True,artifact_sha256=proof['sha256'],verifier_sha256=sha(Path(__file__).read_bytes()))
    # Local straight-line tail is closed; global entries/observers still are not.
    problem=dict(identity=domain,CFG_closed=True,residual_writes=[dict(address={'add':['relay_esp',-4]},width=4)],paths=[dict(events=[dict(kind='overwrite',address={'add':['relay_esp',-4]},width=4,same_value_evidence=overwrite),dict(kind='call')])],observer_evidence={},replacement_kind='memory_XCHG',memory_evidence={})
    actual=S.analyze(problem,z);assert not actual['functional_contract_ready']
    put('DXTMSFT/stack-liveness-v62.json',dict(regressions=results,regressions_passed=len(results),actual_DXT=actual,actual_problem=problem,source_model_sha256=sha(Path(S.__file__).read_bytes()),accepted_policy='Performance may remove proved-dead residual writes; no blanket requirement to preserve discarded scratch',remaining='Establish per-context stack ownership, pointer escape/alias/reentry/observer closure and real Windows MM A/B; no evidence is invented'))
    print('Stack liveness',len(results),'regressions PASS; DXT contract remains unclosed',flush=True)

if __name__=='__main__':main()
