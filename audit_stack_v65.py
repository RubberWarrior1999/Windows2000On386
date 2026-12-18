"""Exercise archived/copied stack models without modifying historical files."""
import copy,collections
from dxt_v65 import *
from stack_contracts_v62 import regression_problems
def main():
    z=dependency('z3');paths=[Path(p) for p in (R/'v65-stack-copies.txt').read_text().splitlines() if p];rows=[]
    for p in paths:
        ns={'__file__':str(p),'__name__':'isolated_stack_copy'};exec(compile(p.read_text(encoding='utf-8-sig'),str(p),'exec'),ns)
        cases=[]
        for name,problem,expected,reason in regression_problems():
            r=ns['analyze'](copy.deepcopy(problem),z);cases.append(dict(name=name,expected=expected,actual=r['functional_contract_ready'],matches=r['functional_contract_ready']==expected,domain=r.get('entry_domain_status','NOT_RECORDED')))
        bad=copy.deepcopy(regression_problems()[0][1]);bad['precondition']=['and',['eq','esp',0],['ne','esp',0]];result=ns['analyze'](bad,z)
        rows.append(dict(path=str(p),sha256=sha(p),regressions=cases,vacuous_approval_reproduced=result['functional_contract_ready'],contradictory_domain=result.get('entry_domain_status','NOT_RECORDED'),status='HISTORICAL_MODEL_REQUIRES_REVALIDATION' if result['functional_contract_ready'] else 'NONVACUITY_REGRESSION_PASSED',integration_certificate=None))
    save('audit/stack-copies.json',dict(rows=rows,copies=len(rows),affected_copies=sum(r['vacuous_approval_reproduced'] for r in rows),scope='Exact-name recursive file inventory plus fresh fixture execution; indirect renamed/dynamic copies may remain',historical_files_changed=False))
    update('extended-audit','partial',dict(copies=len(rows),affected_copies=sum(r['vacuous_approval_reproduced'] for r in rows)),['No blanket inference from an affected historical model to every historical theorem'])
    print('Stack copies checked',len(rows),flush=True)
if __name__=='__main__':main()
