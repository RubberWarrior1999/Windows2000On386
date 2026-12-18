import collections,csv,json
from perf_storage_v59 import R,sha
OUT=R/'reports/performance-v61'
def main():
    rows=[];fronts=[];inputs=[]
    for n in range(5):
        path=OUT/('PIT-batch-'+str(n))/'results.json';doc=json.loads(path.read_text());assert doc['status']=='PASS';inputs.append(dict(path=str(path),SHA256=sha(path)));rows+=doc['results'];fronts+=doc['Pareto']
    for r in rows:
        r['batch_control']=r['family']=='CLOCK_CONTROL';saving=r['original_bytes']-r['new_bytes'];fast=r['cycles_saved']>r['two_tick_resolution'];smaller=saving>0
        r['classification']='IDENTITY_CONTROL' if r['batch_control'] else 'BYTES_AND_CYCLES' if fast and smaller else 'CYCLES_ONLY' if fast else 'BYTES_ONLY_OR_SPEED_UNRESOLVED' if smaller and r['cycles_saved']>=-r['two_tick_resolution'] else 'SMALLER_BUT_SLOWER' if smaller else 'NO_DEMONSTRATED_WIN'
    report=dict(status='V61_PAIRED_SYNTHETIC_PIT_NOT_WINDOWS_CERTIFICATION',PIT=rows,Pareto=fronts,comparisons=len(rows),noncontrol_comparisons=sum(not r['batch_control'] for r in rows),contract_Pareto_fronts=len(fronts),measurement_scope='86Box interpreter, CPL0 IF0, complete synthetic register sequences with common timer/preparation/endpoint snapshot. No full helper, RAS, scheduler or Windows gain measured.',classification_by_CPU={cpu:dict(collections.Counter(r['classification'] for r in rows if r['cpu']==cpu and not r['batch_control'])) for cpu in sorted({r['cpu'] for r in rows})},evidence=inputs,production_promoted=False,space=dict(certified=0,assigned=0,reused=0))
    for name in ['synthesis-progress.json','synthesis-r2-progress.json','dynamic-frequency.json','continuity.json','space-producers.json','proof-serialization-audit.json','protected-verification.json','corpus/pipeline-progress.json','corpus/retained-progress.json']:
        if (OUT/name).exists():report['evidence'].append(dict(path=name,SHA256=sha(OUT/name)))
    (OUT/'catalog-final.json').write_text(json.dumps(report,indent=2));cols=['cpu','family','old','new','original_bytes','new_bytes','old_PIT_ticks','new_PIT_ticks','cycles_saved','two_tick_resolution','dead_EFLAGS_mask','classification','contract']
    with (OUT/'PIT.csv').open('w',newline='',encoding='utf-8-sig') as f:w=csv.DictWriter(f,fieldnames=cols,extrasaction='ignore');w.writeheader();w.writerows(rows)
    print(json.dumps(dict(comparisons=report['comparisons'],noncontrol=report['noncontrol_comparisons'],fronts=len(fronts),classification=report['classification_by_CPU']),indent=2))
if __name__=='__main__':main()
