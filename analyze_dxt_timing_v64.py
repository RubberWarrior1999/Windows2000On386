"""Retain all balanced PIT intervals; no favorable-unroll selection."""
import collections,csv,hashlib,statistics
from dxt_v64_common import R,OUT,read,put,sha
from diagnostic_costs_v57 import profiles
from timing_protocol_v64 import balanced_comparison,PROTOCOL

SIGNATURE={'am386-dx40':'0x308','intel-dx2-66':'0x433','intel-dx4-100':'0x483','amd-am5x86-133':'0x4e0','amd-am5x86-160':'0x4e0'}

def main():
    rows=[];runs=[];speeds={p['name']:p['speed'] for p in profiles()}
    for kind in ('am386','modes','calibration'):
        for batch in read(OUT/f'timing/{kind}-batches.json'):
            folder=OUT/'timing'/batch;m=read(folder/'manifest.json')
            for cpu in (['am386-dx40'] if kind=='am386' else speeds):
                for tag in ('r1','r2') if kind=='am386' else ('r1',):
                    p=R/f'reports/dxt-v64-{batch}-{cpu}-{tag}/result.json';r=read(p)
                    assert r['benchmark_marker']=='0x64d00d64' and r['completed_records']==len(m['records'])
                    assert r['cpu']==cpu and r['reset_EDX_signature']==SIGNATURE[cpu]
                    assert r['private_desktop_never_activated'] and r['invisible']
                    rom=next((folder/cpu/'roms/machines').glob('*/*.bin'));romdata=rom.read_bytes()
                    assert hashlib.sha256(romdata[:65536]).hexdigest()==m['rom_sha256']
                    assert len(romdata)==65536 or romdata[:65536]==romdata[65536:]
                    groups=collections.defaultdict(list)
                    for meta,sample in zip(m['records'],r['records']):
                        assert all(sample[k]==v for k,v in meta.items())
                        assert sample['observed_CS']==(24 if sample['mode']==16 else 32)
                        assert sample['state'][7]==0x7f000
                        assert 0<sample['ticks']<60000
                        groups[sample['case']].append(sample)
                    runs.append(dict(path=str(p),sha256=sha(p),manifest_sha256=sha(folder/'manifest.json'),config_sha256=sha(folder/cpu/'86box.cfg'),ROM_sha256=sha(rom),records=len(r['records']),CPU=cpu,tag=tag))
                    for ci,samples in sorted(groups.items()):
                        case=m['cases'][ci];assert len(samples)==16
                        assert len({tuple(s['state']) for s in samples})==1,'A/B endpoints mismatch'
                        factor=speeds[cpu]/(m['PIT_Hz']*samples[0]['operations'])
                        diffs=[];orders=[]
                        for at in range(0,16,4):
                            group=samples[at:at+4];a=[s['ticks'] for s in group if s['variant']==0];b=[s['ticks'] for s in group if s['variant']==1]
                            assert len(a)==len(b)==2
                            diffs.append((statistics.mean(a)-statistics.mean(b))*factor)
                            orders.append(''.join('B' if s['variant'] else 'A' for s in group))
                        assert orders==['ABBA','ABBA','BAAB','BAAB']
                        shared=balanced_comparison(samples,speeds[cpu],samples[0]['operations'],m['PIT_Hz'])
                        assert shared['balanced_cycles_saved']==diffs and shared['orders']==orders
                        # Quantization envelope, not a confidence interval or hardware bound.
                        interval=[min(diffs)-2*factor,max(diffs)+2*factor]
                        row=dict(case,CPU=cpu,batch=batch,case_id=ci,replicate=tag,
                            old_bytes=len(case['old'])//2,new_bytes=len(case['new'])//2,
                            PIT_Hz=m['PIT_Hz'],CPU_Hz=speeds[cpu],operations=samples[0]['operations'],cycles_per_tick_per_operation=factor,
                            ticks=[s['ticks'] for s in samples],orders=orders,balanced_cycles_saved=diffs,
                            mean_cycles_saved=statistics.mean(diffs),quantization_envelope=interval,
                            old_cycles_including_harness=statistics.mean(s['ticks'] for s in samples if s['variant']==0)*factor,
                            new_cycles_including_harness=statistics.mean(s['ticks'] for s in samples if s['variant']==1)*factor,
                            body_PC_A=sorted({s['body_PC'] for s in samples if s['variant']==0}),body_PC_B=sorted({s['body_PC'] for s in samples if s['variant']==1}),
                            all_final_GPR_equal=True,final_flags='Captured after loop DEC; window flag equivalence proved separately with SMT',
                            provenance='86Box5.2 interpreter ROM; not Windows or physical hardware')
                        assert row['body_PC_A']==row['body_PC_B']
                        rows.append(row)
    controls=[r for r in rows if r['control']]
    for row in rows:
        key=lambda r:tuple(r[k] for k in ('CPU','batch','family','unroll','alignment','reset','tail_fixed','capture_iteration','replicate','mode','operations'))
        control=next(c for c in controls if key(c)==key(row))
        row['AA_envelope']=control['quantization_envelope']
        lo,hi=row['quantization_envelope'];alo,ahi=row['AA_envelope']
        row['measured_relation']='faster_beyond_AA_envelope' if lo>max(abs(alo),abs(ahi)) else 'slower_beyond_AA_envelope' if hi< -max(abs(alo),abs(ahi)) else 'unresolved_with_AA_and_quantization'
    # Compare one factor at a time; both signs and all intervals are retained.
    differences=[]
    for row in rows:
        if row['control'] or not row['batch'].startswith('am386'):continue
        base_unroll=row['unroll'] if row['factor']=='observer' else 2
        base=next(r for r in rows if r['CPU']==row['CPU'] and r['family']==row['family'] and r['replicate']==row['replicate'] and not r['control'] and r['factor']=='unroll' and r['unroll']==base_unroll)
        changes=[k for k in ('unroll','alignment','reset','tail_fixed','capture_iteration') if row[k]!=base[k]]
        assert len(changes)<=1
        differences.append(dict(family=row['family'],replicate=row['replicate'],factor=row['factor'],changed_factors=changes,unroll=row['unroll'],alignment=row['alignment'],reset=row['reset'],tail_fixed=row['tail_fixed'],capture_iteration=row['capture_iteration'],baseline_unroll=base_unroll,mean_delta_from_baseline=row['mean_cycles_saved']-base['mean_cycles_saved'],envelopes_overlap=not(row['quantization_envelope'][1]<base['quantization_envelope'][0] or base['quantization_envelope'][1]<row['quantization_envelope'][0])))
    linearity=[]
    for baseline in rows:
        if baseline['factor']!='mode_width' or baseline['control'] or baseline['unroll']!=2:continue
        selected=[r for r in rows if r['CPU']==baseline['CPU'] and r['family']==baseline['family'] and r['mode']==baseline['mode'] and not r['control'] and r['unroll']==2 and r['factor'] in ('mode_width','PIT_linearity')]
        assert sorted(r['operations'] for r in selected)==[256,1024,4096]
        residuals={}
        for variant in ('old','new'):
            y={r['operations']:r[variant+'_cycles_including_harness']*r['operations'] for r in selected}
            slope=(y[4096]-y[256])/(4096-256);intercept=y[256]-slope*256
            residual=y[1024]-(slope*1024+intercept);tolerance=2*speeds[baseline['CPU']]/1193182
            residuals[variant]=dict(cycles_per_operation_slope=slope,common_overhead_intercept_cycles=intercept,middle_residual_cycles=residual,two_tick_tolerance_cycles=tolerance,linearity_within_two_ticks=abs(residual)<=tolerance)
        linearity.append(dict(CPU=baseline['CPU'],family=baseline['family'],mode=baseline['mode'],fits=residuals,
            savings_by_operations={str(r['operations']):r['mean_cycles_saved'] for r in selected},
            caveat='Linearity cross-check of model PIT at configured clocks; not independent oscillator calibration or proof of physical timing'))
    put('timing/analysis.json',dict(rows=rows,runs=runs,comparisons=len(rows),records=sum(r['records'] for r in runs),AA_controls=len(controls),factor_comparisons=differences,linearity=linearity,
        conversion='cycles/operation = ticks * configured_CPU_Hz / (1193182 * operations); signed saving = A minus B',
        calibration='Nominal model clocks + A/A, balanced orders and 256/1024/4096-operation linearity. No independent physical calibration; 16-bit elapsed counter. No hardware wrap epoch is measured.',
        PIT_tick_range=[min(t for r in rows for t in r['ticks']),max(t for r in rows for t in r['ticks'])],
        prefetch_causality='Not isolated from loop encoding, taken branches and model execution. Factor effects are observations, not a physical prefetch explanation.',
        certified_bytes=0,Windows_measurements_added=0,physical_measurements_added=0))
    fronts=[]
    for row in rows:
        if row['control']:continue
        dominates=row['new_bytes']<=row['old_bytes'] and row['measured_relation']=='faster_beyond_AA_envelope'
        fronts.append(dict(identity={k:row[k] for k in ('CPU','family','mode','unroll','alignment','reset','tail_fixed','capture_iteration','operations','replicate')},
            original=dict(hex=row['old'],bytes=row['old_bytes'],permanent=True,outside_candidate_budget=True),
            alternative=dict(hex=row['new'],bytes=row['new_bytes'],permanent=True,outside_candidate_budget=True),
            measured_local_front=['alternative'] if dominates else ['original','alternative'],original_retained_even_if_locally_dominated=True,
            conditions='Exact ROM experiment only; successful GPR/flags endpoints; source entries/fetch and integration obligations remain open',
            cycles_saved=row['mean_cycles_saved'],envelope=row['quantization_envelope'],measurement_provenance='timing/analysis.json',integration_certificate=None))
    put('timing/measured-seeds.json',dict(seeds=fronts,originals_retained=True,previous_v62_v63_seed_files_changed=False,cross_contract_dominance=False))
    put('timing/shared-protocol.json',PROTOCOL)
    fields=['CPU','family','mode','unroll','operations','alignment','reset','tail_fixed','capture_iteration','control','replicate','old_bytes','new_bytes','mean_cycles_saved','quantization_envelope','AA_envelope','measured_relation']
    with (OUT/'timing/comparisons.csv').open('w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=fields);writer.writeheader();writer.writerows({k:r[k] for k in fields} for r in rows)
    print('Validated',len(runs),'runs;',sum(r['records'] for r in runs),'records;',len(rows),'comparisons')

if __name__=='__main__':main()
