"""Whole-path paired PIT results; projections are never Windows speedups."""
import csv,json,statistics
from perf_storage_v59 import R,sha
OUT=R/'reports/performance-v64/full-native-PIT-r3'
PROFILES=[('am386-dx40',40000000,0x308),('intel-dx2-66',66666666,0x433),('intel-dx4-100',100000000,0x483),('amd-am5x86-133',133333333,0x4e0),('amd-am5x86-160',160000000,0x4e0)]

def analyze():
    forms=json.loads((OUT/'forms.json').read_text())['forms'];rows=[]
    for name,hz,signature in PROFILES:
        source=R/'reports'/('perf-v64-full-helpers-r3-'+name)/'result.json';data=json.loads(source.read_text());assert data['benchmark_marker']=='0x24b0d00d' and data['completed_records']==192 and int(data['reset_EDX_signature'],16)==signature
        records=data['microbench'];assert len(records)==192
        baseline=statistics.median(r['ticks'] for r in records if r['case']==6)
        for case,form in enumerate(forms):
            samples=[r for r in records if r['case']==case];assert len(samples)==16 and {r['block'] for r in samples}==set(range(16))
            assert len({tuple(r['full_endpoint']) for r in samples})==1
            for s in samples:assert s['variant']==((s['block']^(s['block']>>1))&1) and 0<s['ticks']<65536
            old=statistics.median(s['ticks'] for s in samples if s['variant']==0);new=statistics.median(s['ticks'] for s in samples if s['variant']==1)
            factor=hz/(1193182*1000);paired=[]
            for n in range(0,16,4):
                x=[next(s for s in samples if s['block']==k)['ticks'] for k in range(n,n+4)];paired.append(((x[0]+x[3])-(x[1]+x[2]))/2*factor)
            rows.append(dict(cpu=name,Hz_requested=hz,family=form['family'],site_RVA=form['site_RVA'],native_inline=bool(form.get('native_B')),A_A=form['A_A'],old_ticks=old,new_ticks=new,old_path_plus_harness_cycles=old*factor,new_path_plus_harness_cycles=new*factor,
                baseline_subtracted_old_path_estimate=(old-baseline)*factor,paired_cycles_saved=(old-new)*factor,balanced_group_savings=paired,two_tick_resolution_cycles=2*factor,all_registers_and_EFLAGS_endpoints_match=True,helper_bytes=form['original_helper_bytes'],inline_window_bytes=5 if form.get('native_B') else None,
                baseline_subtraction_does_not_isolate_cache_interactions=True,full_instruction_fetch_and_CALL_RET_in_measured_interval=True,
                Ring=0,IF=0,operand_VA=0x80087000,resident_RAM_only=True,Windows_concurrency_COW_or_speedup_certified=False,result_SHA256=sha(source),production_promoted=False))
    calibration={}
    for name,_,_ in PROFILES:
        controls=[r for r in rows if r['cpu']==name and r['A_A']];calibration[name]=dict(max_AA_absolute_cycles=max(abs(r['paired_cycles_saved']) for r in controls),AA_rows=len(controls))
    a=next(r for r in rows if r['cpu']=='amd-am5x86-133' and r['family']=='matched-empty-gate');b=next(r for r in rows if r['cpu']=='amd-am5x86-160' and r['family']=='matched-empty-gate');ratio=a['old_ticks']/b['old_ticks'];expected=160000000/133333333
    for r in rows:r['gain_exceeds_AA_and_two_ticks']=r['paired_cycles_saved']>max(calibration[r['cpu']]['max_AA_absolute_cycles'],r['two_tick_resolution_cycles']) and all(x>0 for x in r['balanced_group_savings'])
    pareto=[]
    for r in rows:
        if r['A_A']:continue
        points=[dict(form='existing_helper_route',site_bytes=5,helper_live_bytes=r['helper_bytes'],cycles=r['old_path_plus_harness_cycles']),dict(form='native_SIB5' if r['native_inline'] else 'same16_XOR_flags_merge',site_bytes=5,helper_live_bytes=0 if r['native_inline'] else r['helper_bytes'],cycles=r['new_path_plus_harness_cycles'])]
        front=[p for p in points if not any(q!=p and q['helper_live_bytes']<=p['helper_live_bytes'] and q['cycles']<=p['cycles'] and (q['helper_live_bytes']<p['helper_live_bytes'] or q['cycles']<p['cycles']) for q in points)]
        pareto.append(dict(cpu=r['cpu'],family=r['family'],points=points,conditional_Pareto=front,helper_removal_is_potential_not_certified=True,physical_file_or_RAM_bytes_reclaimed=0))
    result=dict(measurements=rows,controls=calibration,Pareto=pareto,profile160=dict(observed_empty_gate_tick_ratio=ratio,expected_speed_ratio=expected,within_3percent=abs(ratio/expected-1)<.03,physical_hardware_certified=False),source_forms_SHA256=sha(OUT/'forms.json'),source_ROM_manifest_SHA256=sha(OUT/'manifest.json'),Windows_global_speedup_measured=False,space_certified=0,space_reused=0,production_promoted=False)
    target=OUT/'results.json';assert not target.exists();target.write_text(json.dumps(result,indent=2))
    fields=['cpu','family','old_ticks','new_ticks','paired_cycles_saved','two_tick_resolution_cycles','gain_exceeds_AA_and_two_ticks']
    with (OUT/'results.csv').open('x',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');writer.writeheader();writer.writerows(rows)
    print('PIT_COMPLETE',len(rows),'measurements',len(pareto),'conditional fronts')
    print([(r['family'],round(r['paired_cycles_saved'],3)) for r in rows if r['cpu']=='am386-dx40'])
if __name__=='__main__':analyze()
