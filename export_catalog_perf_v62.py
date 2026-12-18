"""Contract-aware fronts, keeping measured fragments distinct from Windows."""
import collections,csv,json
from perf_storage_v59 import R,sha
OUT=R/'reports/performance-v62'
def main():
    path=OUT/'PIT-active/results.json';raw=json.loads(path.read_text());groups=collections.defaultdict(list)
    for row in raw['results']:
        if row['family']=='CLOCK_CONTROL':continue
        family=row['family'].replace('remove-NEG','NEG').replace('same-size-LEA','NEG');groups[row['cpu'],family].append(row)
    fronts=[]
    for (cpu,family),rows in groups.items():
        assert len({(r['old'],r['original_bytes']) for r in rows})==1
        base=rows[0];tolerance=base['two_tick_resolution'];contracts=['all GPRs and six flags at endpoint']
        if family.startswith('NTDLL-'):contracts+=['same instruction boundaries and per-step state after valid prefix']
        for contract in contracts:
            eligible=[r for r in rows if 'same instruction' not in contract or 'same-size' in r['family']]
            points=[dict(kind='original',hex=base['old'],bytes=base['original_bytes'],cycles=base['old_block_cycles'],paired_gain=0)]
            points += [dict(kind=r['family'],hex=r['new'],bytes=r['new_bytes'],cycles=base['old_block_cycles']-r['cycles_saved'],paired_gain=r['cycles_saved']) for r in eligible]
            front=[a for a in points if not any(b['bytes']<=a['bytes'] and b['cycles']<=a['cycles']+tolerance and (b['bytes']<a['bytes'] or b['cycles']<a['cycles']-tolerance) for b in points if b is not a)]
            if contract.startswith('same instruction'):selected=points[0] # no significant gain measured
            else:
                fastest=min(points,key=lambda x:x['cycles']);selected=fastest if fastest['paired_gain']>tolerance else points[0]
            fronts.append(dict(cpu=cpu,family=family,contract=contract,front=front,lab_cost_preference=selected,two_tick_resolution=tolerance,source_entry_and_memory_contract_closed=False,production_promoted=False))
    report=dict(measurement='86Box interpreter PIT, CPL0/IF0 fixed seeds, full register fragments; not Windows performance',source_result_SHA256=sha(path),raw_pairs=len(raw['results']),non_control_pairs=35,fronts=fronts,global_integration_certificates=0)
    (OUT/'cost-catalog.json').write_text(json.dumps(report,indent=2))
    with (OUT/'cost-catalog.csv').open('w',newline='') as f:
        cols=['cpu','family','original_bytes','new_bytes','cycles_saved','two_tick_resolution'];w=csv.DictWriter(f,fieldnames=cols);w.writeheader();w.writerows({k:r[k] for k in cols} for r in raw['results'])
    lines=['# Catálogo PIT v62','',report['measurement'],'','| CPU | Secuencia | Bytes menos | Ciclos menos | Resolución 2 ticks |','|---|---|---:|---:|---:|']
    for r in raw['results']:
        lines.append('| '+r['cpu']+' | '+r['family']+' | '+str(r['original_bytes']-r['new_bytes'])+' | '+format(r['cycles_saved'],'.4f')+' | '+format(r['two_tick_resolution'],'.4f')+' |')
    lines+=['','LEA del mismo tamaño no acredita una mejora; se conserva el original en ese contrato. Los frentes de endpoint no autorizan compactación ni integración.']
    (OUT/'COSTES-ES.md').write_text('\n'.join(lines)+'\n');print('EXPORTED',len(fronts),'contract fronts')
if __name__=='__main__':main()
