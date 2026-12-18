from pathlib import Path
import json,hashlib,shutil,sys,os,time
D=Path(__file__).resolve().parent;R=D.parents[2]
def h(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def read(p):return json.loads(p.read_text())
def dump(p,data):
    with p.open('x') as f:json.dump(data,f,indent=2)
def main():
    checked=0
    for name in ('compact','clock','audit'):
        f=next((D/name).glob('SHA256SUMS*'))
        for line in f.read_text().splitlines():
            key,path=line.split(None,1);assert h(f.parent/path)==key,path
            checked+=1
    for folder in ('allocation-r2','smt'):
        for row in read(D/folder/('results.json' if folder=='smt' else 'queries-progress.json')):
            assert row.get('status',row.get('result'))==row['expected']
            assert h(next((D/folder).glob(row['name']+'*.smt2')))==row.get('sha',row.get('SHA256'))
            checked+=1
    results=[]
    for p in D.glob('*/reports/*/result.json'):
        r=read(p)
        assert r['completed_records']==192 and r['benchmark_marker']=='0x24b0d00d'
        results.append(dict(file=str(p.relative_to(D)),sha=h(p),pid=r['pid'],iterations=sum(x['iterations'] for x in r['microbench'])))
    print('verified',checked,len(results),sum(x['iterations'] for x in results))
    files=[p for p in D.rglob('*') if p.is_file()]
    summary=dict(checked=checked,benches=results,logical=sum(p.stat().st_size for p in files),largest=sorted([(p.stat().st_size,str(p.relative_to(D))) for p in files],reverse=True)[:5],free=shutil.disk_usage(D).free)
    print(summary['largest'],summary['logical'],summary['free'])
    if 'save' in sys.argv:dump(D/'validation.json',summary)
if __name__=='__main__':main()
