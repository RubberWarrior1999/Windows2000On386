"""Hash-bound generation checkpoint and independent warm SMT-cache replay."""
import argparse,time
from dxt_v64_common import R,OUT,SHARED,dependency,read,put,sha
from contract_library_v64 import ProofCache

MODELS=[SHARED/n for n in ('lane_ssa_v64.py','lane_permutation_search.py','permutation_grammar.py','flag_grammar.py','contract_library_v64.py')]+[R/'dxt_ssa_corpus_v64.py',R/'research_dxt_lanes_v63.py']

def seal():
    summary=read(OUT/'SSA/summary.json');groups=sorted((OUT/'SSA/groups').glob('*.json'));assert len(groups)==summary['groups']==124
    manifest=dict(models=[dict(path=str(p),sha256=sha(p)) for p in MODELS],groups=[],scope='Exact saved generator/model/source/budget only; not migration across changed models or an integration certificate')
    for p in groups:
        d=read(p);source=d['summary']['source'];assert sha(source)==d['identity']['source_group_sha256']
        manifest['groups'].append(dict(path=str(p),sha256=sha(p),source=source,source_sha256=sha(source),budgets=d['budgets']))
    destination=OUT/'SSA/checkpoint-manifest.json'
    if destination.exists():assert read(destination)==manifest
    else:put('SSA/checkpoint-manifest.json',manifest)
    print('Checkpoint sealed',len(groups),'groups')

def resume():
    started=time.perf_counter();manifest=read(OUT/'SSA/checkpoint-manifest.json');z=dependency('z3');cache=ProofCache(OUT/'SSA/cache',z);alternatives=0;verified=0;groups=0
    for row in manifest['models']:assert sha(row['path'])==row['sha256'],'Model changed: fresh synthesis/revalidation required'
    for row in manifest['groups']:
        assert sha(row['path'])==row['sha256'] and sha(row['source'])==row['source_sha256']
        d=read(row['path']);assert d['budgets']==row['budgets']
        old=read(row['source']);assert {c['hex'] for c in old['candidates']}<={c['hex'] for c in d['candidates']}
        alternatives+=len(d['candidates']);groups+=1
        # A bounded independent warm-cache check covers all 35 Windows2000 groups.
        # The other 89 saved groups are content/model/contract bound, not re-solved.
        if d['identity']['OS']!='Windows2000':continue
        for candidate in d['candidates']:
            proof=candidate['v64_proof'];assert proof['normal_state_proved']
            for q in [proof['domain'],proof['equivalence'],proof['coverage'],*proof['paths']]:
                request=q['request'];formula=z.And(*z.parse_smt2_string(request['smt']))
                r=cache.query(formula,request['contract'],q['timeout_ms'])
                assert r['key']==q['key'] and r['status']==q['status'] and r['reused']
                verified+=1
    assert cache.metrics['solved']==0
    put('SSA/resume-validation.json',dict(groups_reused=groups,alternatives_retained=alternatives,transitions_repeated=0,proof_queries_reused=verified,SMT_checks_repeated=0,cache_metrics=cache.metrics,seconds=time.perf_counter()-started,checkpoint_sha256=sha(OUT/'SSA/checkpoint-manifest.json'),models_unchanged=True,source_groups_unchanged=True,integration_certificates_transferred=0))
    print('Resume',groups,'groups;',alternatives,'alternatives;',verified,'queries reused; zero new SMT checks')

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['seal','resume']);a=p.parse_args();seal() if a.action=='seal' else resume()
