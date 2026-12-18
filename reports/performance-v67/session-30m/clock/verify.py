"""Cross-study controls and independent read-back of the SMT2 files."""
from clock_common import *
import statistics
from collections import Counter
def main():
    n=ROOT.parent/'nt4-386-audit'/'session-30min-20261212'
    x=ROOT.parent/'xp386-port'/'session-20261212-233441'
    nt_report=read(n/'SESSION-30MIN-FINAL.md').decode('utf-8')
    assert 'gap19' in nt_report and 'gap5' in nt_report
    xp_cpu=load(x/'checkpoints/cpu.json')
    xp_mdl=read(x/'mdl/RESULT.md').decode('utf-8')
    assert '0x530' in xp_mdl and '0x534' in xp_mdl
    counts=[]
    for kind in ('CMP','XADD'):
        path=x/'bench'/kind/'results.json'
        r=load(path)
        assert any(e['sha256']==sha(path.read_bytes()) for e in xp_cpu['evidence'])
        counts.append(dict(kind=kind,groups=len(r['groups']),functional=r['header'][2],AA=sum(bool(g['AA_ok']) for g in r['groups'])))
    empirical=[]
    for trial in load(OUT.parent/'timing.json'):
        q={k:r for k,r in trial['rows'].items() if k.startswith('Q-')}
        medians={};bounds={}
        for k,row in q.items():
            assert len(row['ticks'])==16
            a=[(a-b-c+d)/2*trial['clock']/trial['timer']/trial['n']for a,b,c,d in zip(*(iter(row['ticks']),)*4)]
            assert all(abs(abs(v)-abs(w))<1e-8 for v,w in zip(a,row['cycles']))
            medians[k]=statistics.median(row['cycles'])
            assert abs(medians[k]-row['median_cycles_saved'])<1e-8
            bounds[k]=[min(row['cycles']),max(row['cycles'])]
        noise=max(abs(v)for k in ['Q-AA','Q-MOV-BB','Q-PUSH-BB'] for v in bounds[k])
        empirical.append(dict(profile=trial['profile'],median=medians,bounds=bounds,control_envelope=noise,
                        worst_push_minus_noise=min(bounds['Q-PUSH'][0],bounds['Q-PUSH-reverse'][0])-noise))
    print(counts,empirical,flush=True)
    z=dependency('z3')
    results=Counter();reported=Counter()
    for target in ('candidate','hal_model','mdl','timing','hot'):
        obj=load(OUT/(target+'.json'))
        for row in obj.get('proofs',[]):
            q=read(OUT/row['query'])
            assert sha(q)==row['SHA256']
            s=z.Solver();s.set(timeout=12000)
            s.from_string(q.decode())
            assert str(s.check())==row['status']
            results[row['status']]+=1
            reported[target]+=1
    assert sum(results.values())==23
    print(results,save('verification.json',dict(sources=SOURCES,NT4='alias, cpu-specific PIT only',XP=counts,paired_PIT=empirical,
                      independent_check='Raw chronological quartet magnitudes, labels and signs from coordinator. Min/max are empirical, not confidence intervals.',
                      z3_version=z.get_version_string(),SMT2_readback=results,SMT_by_experiment=reported)))
if __name__=='__main__':main()
