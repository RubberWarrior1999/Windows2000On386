"""Historical proof replay and direct impact audit, without blanket invalidation."""
import collections,json,subprocess,time
from pathlib import Path
from dxt_v64_common import R,OUT,SHARED,dependency,read,put,sha
from contract_library_v64 import ProofCache
import stack_liveness as S


def walk(value,trail=''):
    if isinstance(value,dict):
        yield trail,value
        for k,v in value.items():yield from walk(v,trail+'/'+str(k))
    elif isinstance(value,list):
        for n,v in enumerate(value):yield from walk(v,trail+'/'+str(n))


def main():
    z=dependency('z3');cache=ProofCache(OUT/'proof-cache',z);base=R/'reports/atomic-contracts-v61'
    selected=[base/'DXTMSFT/permanent-seed.json',base/'DXTMSFT/context-guard-v62/proofs.json',base/'DXTMSFT/permutations.json',base/'formal-contracts.json',base/'DXTMSFT/stack-liveness-v62.json',base/'DXTMSFT/lane-research-v63/stack-review.json',R/'reports/performance-v59/atomics/flag-elision-r2/result.json']
    selected+=sorted((base/'DXTMSFT/lane-research-v63/corpus-groups').glob('*.json'))
    records=[];stack=[];artifacts=[];replay_count=0
    for p in selected:
        if not p.exists():continue
        doc=read(p);artifacts.append(dict(path=str(p),sha256=sha(p)))
        for trail,row in walk(doc):
            if 'functional_contract_ready' in row and 'checks' in row:
                checks=[]
                for q in row['checks']:
                    text=q['query'];formula=z.And(*z.parse_smt2_string(text));answer=cache.query(formula,dict(model='historical-stack-query',identity=row['identity'],query_name=q['name']),3000)
                    checks.append(dict(name=q['name'],historical=q['status'],now=answer['status'],matches=q['status']==answer['status'],cache_key=answer['key']))
                reachable=[c['now'] for c in checks if c['name'].endswith('-reachable')]
                domain=next((c['now'] for c in checks if c['name']=='entry-domain-satisfiable'),None)
                if domain is None:domain='sat' if 'sat' in reachable else 'UNRECORDED_OR_UNREACHABLE'
                coverage=next((c['now'] for c in checks if c['name']=='path-domain-coverage'),'UNRECORDED')
                stack.append(dict(artifact=str(p),json_path=trail,identity=row['identity'],entry_domain=domain,
                    path_reachability=reachable,coverage=coverage,historical_ready=row['functional_contract_ready'],
                    preserved_rejection=not row['functional_contract_ready'],
                    vacuity_review_required=bool(row['functional_contract_ready'] and domain!='sat'),
                    exceptional_obligations=row.get('missing_observer_contracts',[])+row.get('missing_memory_XCHG_contracts',[]),checks=checks))
            query=row.get('query');expected=row.get('result',row.get('status'))
            if not isinstance(query,str) or expected not in ('sat','unsat','unknown') or not query.endswith('.smt2'):continue
            q=Path(query)
            if not q.exists():records.append(dict(artifact=str(p),json_path=trail,status='MISSING_QUERY',query=query));continue
            expected_hash=row.get('sha256',row.get('SHA256'));actual_hash=sha(q)
            if expected_hash and actual_hash!=expected_hash:
                records.append(dict(artifact=str(p),json_path=trail,status='HASH_MISMATCH',query=query,actual_sha256=actual_hash));continue
            formula=z.And(*z.parse_smt2_string(q.read_text()))
            result=cache.query(formula,dict(model='historical-query-replay',query_sha256=actual_hash),3000);replay_count+=1
            # Do not infer the antecedent from a negated theorem's UNSAT result.
            contract=row.get('contract',{});explicit=row.get('precondition_feasible') is True
            records.append(dict(artifact=str(p),json_path=trail,name=row.get('name'),historical=expected,status=result['status'],
                matches=expected==result['status'],query=query,sha256=actual_hash,cache_key=result['key'],
                entry_domain='SAT_RECORDED_SEPARATELY' if explicit else 'NOT_SEPARATELY_RECORDED_IN_THIS_PROOF',
                path_coverage='NOT_INFERRED_FROM_UNSAT',endpoint_equivalence='THEOREM_REPLAY_ONLY' if result['status']=='unsat' else 'COUNTEREXAMPLE' if result['status']=='sat' else 'PENDING',
                scope=contract,exceptional_obligations='REQUIRE_SEPARATE_CONTEXT_CERTIFICATE',integration_certificate=row.get('integration_certificate')))
    # Reconstruct and test the entry of the actual saved DXT stack problem.
    actual=read(base/'DXTMSFT/stack-liveness-v62.json')['actual_problem'];review=S.analyze(actual,z)
    assert review['entry_domain_status']=='sat' and not review['functional_contract_ready']
    # Permanent non-vacuity regression uses the same previous synthetic problem.
    from stack_contracts_v62 import regression_problems
    p=regression_problems()[0][1];p['precondition']=['and',['eq','esp',0],['ne','esp',0]]
    regression=S.analyze(p,z);assert regression['entry_domain_status']=='unsat' and not regression['functional_contract_ready']
    args=['rg','-l','from stack_liveness|import stack_liveness','--glob','*.py','--glob','!**/reports/**','--glob','!**/documentation/**','--glob','!**/sources/**','--glob','!**/site-packages/**','--glob','!**/Lib/**',str(R.parent)]
    scan=subprocess.run(args,capture_output=True,text=True,creationflags=0x08000000);assert scan.returncode in (0,1)
    imports=[dict(path=x,sha256=sha(x),project=Path(x).relative_to(R.parent).parts[0]) for x in scan.stdout.splitlines()]
    put('audit/certificates.json',dict(artifacts=artifacts,proof_records=records,stack_records=stack,
        actual_DXT=review,contradictory_antecedent_regression=regression,consumer_imports=imports,
        query_replays=replay_count,cache_metrics=cache.metrics,
        query_status_counts=dict(collections.Counter(r['status'] for r in records)),
        historical_ready_needing_vacuity_review=sum(r['vacuity_review_required'] for r in stack),
        scope='Direct shared-stack consumers and selected DXT integration/space evidence plus v63 real-window proofs. This is not an audit of every historical proof in every project.',
        conclusion='No blanket invalidation or blanket approval. Normal-state proofs remain scoped; missing premise records need explicit reconstruction before integration.'))
    print('Audit:',len(records),'proof records;',len(stack),'stack contexts;',cache.metrics,flush=True)


if __name__=='__main__':main()
