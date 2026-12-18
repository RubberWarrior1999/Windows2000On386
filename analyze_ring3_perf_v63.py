"""Balanced local timing analysis; API impact and exclusive CPU costs stay separate."""
import argparse,json,math,statistics
from pathlib import Path

SIZES=[64,256,1024,4096,16384,65536]
ORDERS=[[0,1,1,0],[0,2,2,0],[2,0,0,2]]

def fields(line,prefix):
    assert line.startswith(prefix)
    t=line[len(prefix):].split();assert len(t)%2==0
    result={}
    for k,v in zip(t[::2],t[1::2]):
        assert k not in result;result[k]=int(v,16)
    return result

def parse(text):
    lines=text.splitlines();assert lines[0]=='V63 RING3 BEGIN'
    assert lines[-1]=='V63 RING3 PASS' and 'FAIL' not in text
    clocks=[fields(x,'CLOCK ') for x in lines if x.startswith('CLOCK ')]
    assert len(clocks)==1;clock=clocks[0]
    assert clock['hz']>0 and clock['cs']&3==3 and clock['locked']==1 and clock['unroll']==16
    assert 0<clock['empty_min']<=clock['empty_max']
    rows=[fields(x,'ROW ') for x in lines if x.startswith('ROW ')]
    assert [fields(x,'DONE ') for x in lines if x.startswith('DONE ')]==[dict(rows=216,failures=0)]
    assert len(rows)==216
    groups={};metrics=[]
    for r in rows:
        assert r['n']==SIZES[r['level']] and 0<=r['rep']<3 and 0<=r['order']<3
        assert 0<=r['slot']<4 and r['variant']==ORDERS[r['order']][r['slot']]
        assert r['qpc']>0 and r['flags']&0x200 and not r['flags']&0x500
        key=(r['level'],r['rep'],r['order']);g=groups.setdefault(key,{})
        assert r['slot'] not in g;g[r['slot']]=r
    assert len(groups)==54
    for key,g in sorted(groups.items()):
        assert set(g)=={0,1,2,3}
        a=[g[k] for k in range(4)];assert len({r['value'] for r in a})==len({r['seed'] for r in a})==1
        outside=(a[0]['qpc']+a[3]['qpc'])/2;inside=(a[1]['qpc']+a[2]['qpc'])/2
        delta=(outside-inside) if key[2]!=2 else (inside-outside)
        count=a[0]['n']*16
        metrics.append(dict(level=key[0],rep=key[1],order=key[2],fragments=count,
            delta_qpc=delta,delta_qpc_per_fragment=delta/count,
            kind='AA_ADDRESS_CONTROL' if key[2]==0 else 'ABBA' if key[2]==1 else 'BAAB'))
    return dict(clock=clock,rows=rows,paired=metrics,local_functional_checks_pass=True,
        no_disks_allocations_or_reports_in_QPC_interval=True,
        whole_API_speedup_measured=False,exclusive_thread_cycles_measured=False)

def combine(parsed):
    assert parsed and len({x['clock']['hz'] for x in parsed})==1
    freq=parsed[0]['clock']['hz'];levels=[]
    for level,n in enumerate(SIZES):
        controls=[m['delta_qpc_per_fragment'] for p in parsed for m in p['paired'] if m['level']==level and m['kind']=='AA_ADDRESS_CONTROL']
        trials=[m['delta_qpc_per_fragment'] for p in parsed for m in p['paired'] if m['level']==level and m['kind']!='AA_ADDRESS_CONTROL']
        positive=sum(x>0 for x in trials);total=len(trials)
        probability=sum(math.comb(total,k) for k in range(positive,total+1))/2**total
        medians={order:statistics.median([m['delta_qpc_per_fragment'] for p in parsed for m in p['paired'] if m['level']==level and m['kind']==order]) for order in ['ABBA','BAAB']}
        perboot=[statistics.median([m['delta_qpc_per_fragment'] for m in p['paired'] if m['level']==level and m['kind']!='AA_ADDRESS_CONTROL']) for p in parsed]
        boot_controls=[]
        for p in parsed:
            aa=max(abs(m['delta_qpc_per_fragment']) for m in p['paired'] if m['level']==level and m['kind']=='AA_ADDRESS_CONTROL')
            orders={order:statistics.median(m['delta_qpc_per_fragment'] for m in p['paired'] if m['level']==level and m['kind']==order) for order in ['ABBA','BAAB']}
            floor=8*p['clock']['empty_max']/(n*16)
            boot_controls.append(dict(AA_max=aa,order_medians=orders,observer_floor=floor,exceeds_each_control=min(orders.values())>max(aa,floor)))
        median=statistics.median(trials);noise=max(abs(x) for x in controls)
        observer_floor=8*max(p['clock']['empty_max'] for p in parsed)/(n*16)
        admitted=(len(parsed)>=2 and probability<=.05/len(SIZES) and
                  all(x>0 for x in perboot) and min(medians.values())>max(noise,observer_floor) and all(x['exceeds_each_control'] for x in boot_controls))
        levels.append(dict(outer_iterations=n,fragment_executions=n*16,boots=len(parsed),
            median_delta_qpc_per_fragment=median,median_delta_ns_per_fragment=median*1e9/freq,
            AA_max_absolute_delta_qpc_per_fragment=noise,observer_eight_pair_floor_qpc_per_fragment=observer_floor,
            order_medians=medians,boot_medians=perboot,per_boot_controls=boot_controls,positive_paired_trials=positive,total_paired_trials=total,
            one_sided_sign_probability=probability,familywise_alpha_per_level=.05/len(SIZES),
            local_elapsed_benefit_exceeds_prespecified_controls=admitted,
            requested_40MHz_cycle_equivalent=median*40000000/freq,
            cycle_equivalent_is_not_exclusive_instruction_cycles=True))
    matches=[x['fragment_executions'] for x in levels if x['local_elapsed_benefit_exceeds_prespecified_controls']]
    vectors=[[r['qpc'] for r in p['rows']] for p in parsed]
    return dict(status='LOCAL_RING3_BALANCED_MEASUREMENTS',QPC_hz=freq,levels=levels,
        minimum_qualified_fragment_executions=min(matches) if matches else None,
        independent_boots=len(parsed),identical_QPC_vectors=len(parsed)>1 and all(v==vectors[0] for v in vectors[1:]),
        equal_timing_vectors_are_not_instruction_path_determinism=True,
        source_PIT_tick_ns=1e9/freq,whole_API_speedup_measured=False,
        accumulated_benefit_estimated=False,production_promoted=False,
        paired_sign_probability_requires_independent_trials=True,
        within_boot_pairs_may_be_correlated=True,
        population_significance_established=False,
        gate='At least two independent boots; both order medians above the maximum observed AA effect and eight empty-QPC-pair costs; positive boot medians; exact one-sided sign test with six-level correction. Finite controls are not a proof against all future noise.')

def main():
    from perf_storage_v59 import R,OUT as STORE,sha
    p=argparse.ArgumentParser();p.add_argument('trials',type=int,nargs='+');p.add_argument('--name',required=True);p.add_argument('--high',action='store_true');a=p.parse_args()
    assert all(c.isalnum() or c=='-' for c in a.name)
    out=R/'reports/performance-v63/ring3'/a.name;out.mkdir(exist_ok=False)
    parsed=[];refs=[]
    for trial in a.trials:
        case=STORE/'windows'/('v63-ring3-'+('high-' if a.high else '')+'b'+str(trial));record=case/'ring3-result.json';raw=json.loads(record.read_text());assert not raw['binary_drift']
        rt=json.loads((case/'result.json').read_text());assert rt.get('stopped_snapshot') and rt['bugcheck'][0]=='0x0'
        assert 'EXIT 00000000' in raw['logs']['/B62WR.TXT'] and 'V62 LAUNCHER COMPLETE' in raw['logs']['/B62WR.TXT']
        if a.high:assert 'PRIORITY class 00000080 thread 00000002' in raw['logs']['/B62WR.TXT']
        data=parse(raw['logs']['/B63RG.TXT']);parsed.append(data)
        (out/('boot'+str(trial)+'.json')).write_text(json.dumps(data,indent=2))
        refs.append(dict(trial=trial,record_SHA256=sha(record),plan_SHA256=sha(case/'plan.json')))
    result=combine(parsed);result['inputs']=refs;result['priority_profile']='HIGH_CLASS_HIGHEST_THREAD_REQUESTED' if a.high else 'NORMAL_INHERITED'
    (out/'result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2))

if __name__=='__main__':main()
