import collections,pstats,sqlite3
from dxt_v65 import *
def main():
    a=read(O/'baseline/SSA/summary.json');b=read(O/'optimized/SSA/summary.json');checks=[]
    for p in sorted((O/'baseline/SSA/groups').glob('*.json')):
        x=read(p);y=read(O/'optimized/SSA/groups'/p.name)
        assert x['metrics']==y['metrics'] and x['budgets']==y['budgets']
        xc={c['hex']:c for c in x['candidates']};yc={c['hex']:c for c in y['candidates']};assert xc.keys()==yc.keys()
        for code,c in xc.items():
            for side in (c,yc[code]):
                proof=side['v64_proof'];assert proof['normal_state_proved'] and proof['domain']['status']=='sat' and proof['equivalence']['status']=='unsat' and proof['coverage']['status']=='unsat'
            assert c['v64_proof']['equivalence']['key']==yc[code]['v64_proof']['equivalence']['key']
        checks.append(dict(group=p.name,alternatives=len(xc),identical_candidates=True,identical_budgets=True,identical_transitions=True,identical_proof_keys=True))
    profiles={}
    for label in ('baseline','optimized'):
        stat=pstats.Stats(str(O/label/'profile.pstats'));totals=collections.Counter()
        for (file,line,fn),(cc,nc,selftime,cumulative,callers) in stat.stats.items():
            if fn in ('fsync','rename','replace','mkdir','write','read','open') or any(t in fn for t in ('WriteFile','FlushFile','fsync')):category='IO_publication'
            elif 'json' in file or fn in ('dumps','loads','canonical','digest'):category='JSON_canonicalization_hashes'
            elif 'to_smt2' in fn or 'sexpr' in fn or 'ToString' in fn:category='SMT_serialization'
            elif 'Z3_solver_check' in fn:category='SMT_check'
            elif 'z3' in file.lower():category='Z3_expression_and_API'
            elif 'capstone' in file.lower():category='decoding'
            elif 'lane_' in file or fn=='search':category='generation_SSA'
            elif 'contract_' in file:category='cache_contracts'
            else:category='other'
            totals[category]+=selftime
        profiles[label]=dict(wall_seconds=read(O/label/'profile.json')['elapsed'],self_time_categories=dict(totals),cache_metrics=read(O/label/'SSA/summary.json')['cache_metrics'],top=read(O/label/'profile.json')['top'][:25],storage_bytes=sum(p.stat().st_size for p in (O/label/'SSA/cache').rglob('*') if p.is_file()))
    assert a['transitions']==b['transitions'] and a['proofs']==b['proofs']
    db=sqlite3.connect(O/'optimized/SSA/cache/proofs.sqlite');integrity=db.execute('PRAGMA integrity_check').fetchone()[0];count=db.execute('SELECT COUNT(*) FROM proof').fetchone()[0];db.close();assert integrity=='ok'
    save('profile-comparison.json',dict(groups=checks,identical_results=True,transitions=a['transitions'],alternatives=a['proofs'],profiles=profiles,speed_ratio=profiles['baseline']['wall_seconds']/profiles['optimized']['wall_seconds'],SQLite_integrity=integrity,SQLite_results=count,caveat='Single cProfile-instrumented cold-cache run per implementation on same input corpus/budget. Shared host load varied; ratio is an observed run, not a statistically qualified speedup. v64 514.941s was not instrumented identically.'))
    update('optimize-and-compare','done',dict(identical_groups=len(checks),profile='profile-comparison.json',ratio=profiles['baseline']['wall_seconds']/profiles['optimized']['wall_seconds']))
    print('Identical full corpus; ratio',profiles['baseline']['wall_seconds']/profiles['optimized']['wall_seconds'])
if __name__=='__main__':main()
