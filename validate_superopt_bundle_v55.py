"""Final integrity of evidence exports, encoded lengths and measured fronts."""
import csv,hashlib,json
from pathlib import Path
import superopt_ssa_v55 as s

def main():
    o=s.O;read=lambda p:json.loads(Path(p).read_text(encoding='utf-8'))
    catalog=read(o/'catalog-final.json');costs=read(o/'costs/results-revalidated.json')
    def csvrows(name):
        with (o/name).open(encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))
    rows=csvrows('catalog.csv');assert len(rows)==len(catalog['rows'])==172
    assert len(csvrows('module-inventory.csv'))==3310
    queries={}
    def proof(p):
        assert p['proved'] and p['result']=='unsat' and p['precondition_satisfiable']
        assert p['query'] not in queries or queries[p['query']]==p['sha256']
        queries[p['query']]=p['sha256']
    for row in catalog['rows']:
        assert row['original_bytes']==len(bytes.fromhex(row['original']))
        if row['new']:
            assert row['new_bytes']==len(bytes.fromhex(row['new']))
            assert row['theoretical_bytes_saved']==row['original_bytes']-row['new_bytes']
            proof(row['proof'])
    for point in costs['results']:
        assert point['original_bytes']==len(bytes.fromhex(point['old']))
        assert point['new_bytes']==len(bytes.fromhex(point['new']))
        if point['family']!='CLOCK_CONTROL':proof(point['proof'])
        if 'result_sha256' in point:assert hashlib.sha256(Path(point['result']).read_bytes()).hexdigest()==point['result_sha256']
    for path,digest in queries.items():assert hashlib.sha256(Path(path).read_bytes()).hexdigest()==digest,path
    for group in costs['Pareto']:
        front=group['front'];assert front
        for a in front:
            assert a['bytes']==len(bytes.fromhex(a['code']))
            assert not any(b['bytes']<=a['bytes'] and b['cycles']<=a['cycles'] and (b['bytes']<a['bytes'] or b['cycles']<a['cycles']) for b in front)
        assert group['fastest']['cycles']==min(x['cycles'] for x in front)
        assert group['most_compact']['bytes']==min(x['bytes'] for x in front)
    for path in catalog['evidence'].values():assert Path(path).exists(),path
    for label in ['component-flag-liveness.json','model-tests.json','candidate-tests.json','known-count-tests.json','counterexample-regressions.json','proof-revalidation.json']:
        assert read(o/label)['status']=='PASS'
    gate=read(o/'release-gate.json');assert gate['production_promoted'] is False and gate['ISO_changes']==0
    profiles=read(o/'profiles.json');assert all(not x['production_activation'] for x in profiles['profiles'])
    result=dict(status='PASS',catalog_rows=len(rows),inventory_rows=3310,proof_files_hash_verified=len(queries),PIT_pairs=len(costs['results']),Pareto_fronts=len(costs['Pareto']),production_promoted=False,ISO_changes=0)
    s.v.dump(o/'bundle-check.json',result);print(json.dumps(result),flush=True)

if __name__=='__main__':main()
