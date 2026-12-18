import collections,csv,json
from perf_storage_v59 import R,sha
OUT=R/'reports/performance-v62'
def main():
    source=OUT/'PIT-exact/results.json';r=json.loads(source.read_text());groups=collections.defaultdict(list)
    for row in r['results']:
        if row['family']!='CLOCK_CONTROL':groups[row['cpu'],row['family'].rsplit('-',1)[0]].append(row)
    fronts=[]
    for (cpu,family),rows in groups.items():
        b=rows[0];tol=b['two_tick_resolution'];points=[dict(kind='original',bytes=b['original_bytes'],cycles=b['old_block_cycles'],hex=b['old'],paired_gain=0)]
        points += [dict(kind=x['family'],bytes=x['new_bytes'],cycles=b['old_block_cycles']-x['cycles_saved'],hex=x['new'],paired_gain=x['cycles_saved']) for x in rows]
        front=[a for a in points if not any(v['bytes']<=a['bytes'] and v['cycles']<a['cycles']-tol for v in points if v is not a)]
        fastest=min(points,key=lambda x:x['cycles']);choice=fastest if fastest['paired_gain']>tol else points[0]
        fronts.append(dict(cpu=cpu,family=family,contract='All GPR and six flags at the same outer window endpoint; source internal-entry and observer contracts not certified',front=front,lab_cost_preference=choice,resolution=tol,bytes_recovered=0,production_promoted=False))
    (OUT/'cost-catalog-exact.json').write_text(json.dumps(dict(source_SHA256=sha(source),raw_pairs=35,non_control_pairs=30,fronts=fronts,measurement='PIT, 86Box CPL0 IF0 fixed seeds; not Windows API throughput'),indent=2))
    cols=['cpu','family','original_bytes','new_bytes','cycles_saved','two_tick_resolution']
    with (OUT/'cost-catalog-exact.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=cols);w.writeheader();w.writerows({k:x[k] for k in cols} for x in r['results'])
    lines=['# Codificaciones de longitud exacta v62','','| CPU | Familia | Variante | Ciclos menos |','|---|---|---:|---:|']
    for x in r['results']:
        if x['family']!='CLOCK_CONTROL':lines.append('| '+x['cpu']+' | '+x['family'].rsplit('-',1)[0]+' | '+x['family'].rsplit('-',1)[1]+' | '+format(x['cycles_saved'],'.4f')+' |')
    lines+=['','No recuperan bytes. HAL permanece original en el perfil Am386 al no demostrar mejora. KERNEL32 tiene preferencia matemática/PIT; faltan los contratos de instalación global.']
    (OUT/'COSTES-EXACTOS-ES.md').write_text('\n'.join(lines)+'\n');print('EXACT FRONTS',len(fronts))
if __name__=='__main__':main()
