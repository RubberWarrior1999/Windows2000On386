"""Retain independent frontiers for distinct placement/debug/entry contracts."""
import csv,hashlib,json
from pathlib import Path
R=Path(__file__).resolve().parent;O=R/'reports/performance-v57/extension'
def main():
    path=O/'combined-costs/results.json';data=json.loads(path.read_text());assert data['status']=='PASS';rows=[r for r in data['results'] if r['family']!='CLOCK_CONTROL'];frontiers=[];table=[]
    for cpu in dict.fromkeys(r['cpu'] for r in rows):
        measured=[r for r in rows if r['cpu']==cpu];base=measured[0];tolerance=base['two_tick_resolution']
        for placement in ['strict-debug-reference','same-window-functional','whole-function-relayout-functional']:
            eligible=[] if placement=='strict-debug-reference' else [r for r in measured if placement!='same-window-functional' or r['new_bytes']==r['original_bytes']]
            contract=dict(cpu=cpu,source_sha256=base['source_sha256'],source_RVA=base['source_rva'],mode=32,
                precondition=base['precondition'],observables='All 256 GPR bits and six arithmetic flags at exit; zero data accesses within window',
                division='Original DIV and #DE retained',placement=placement,unknown_indirect_entry_closure='PENDING',
                debug='Original only' if placement=='strict-debug-reference' else 'Changed internal TF/#DB frontiers accepted only in experimental line',
                performance_kind=data['measurement_kind'])
            points=[dict(kind='original',hex=base['old'],bytes=base['original_bytes'],cycles=base['old_block_cycles'],saved=0)]
            points += [dict(kind='candidate',hex=r['new'],bytes=r['new_bytes'],cycles=base['old_block_cycles']-r['cycles_saved'],saved=r['cycles_saved'],proof_key=r['proof']['proof_key'],raw_result=r['raw_result'],raw_result_sha256=r['raw_result_sha256']) for r in eligible]
            front=[a for a in points if not any(b['bytes']<=a['bytes'] and b['cycles']<=a['cycles']+tolerance and (b['bytes']<a['bytes'] or b['cycles']<a['cycles']-tolerance) for b in points if b is not a)]
            key=hashlib.sha256(json.dumps(contract,sort_keys=True).encode()).hexdigest()
            frontiers.append(dict(contract_key=key,contract=contract,front=front,all_eligible=points,two_tick_resolution=tolerance,certified_reusable_bytes=0,integration_approved=False))
            for p in points:table.append(dict(cpu=cpu,contract=placement,contract_key=key,kind=p['kind'],hex=p['hex'],bytes=p['bytes'],paired_cycles_saved=p['saved'],on_front=p in front,integration_approved=False))
    out=dict(status='CONTRACT_SEPARATED_RESEARCH_FRONTIERS',source_results_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),alternatives=len(rows)//5,CPU_profiles=5,frontiers=frontiers,
        comparison_across_incompatible_contracts_allowed=False,ROM_seed_reestablished_each_iteration=True,actual_Windows_improvement_measured=False,ISO_changes=0,production_promoted=False)
    (O/'contract-Pareto.json').write_text(json.dumps(out,indent=2))
    with (O/'contract-Pareto.csv').open('w',newline='',encoding='utf-8-sig') as stream:w=csv.DictWriter(stream,fieldnames=table[0]);w.writeheader();w.writerows(table)
    print('CONTRACT PARETO PASS',len(frontiers),'frontiers',len(rows)//5,'alternatives; original strict reference preserved')
if __name__=='__main__':main()
