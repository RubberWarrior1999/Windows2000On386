import json,statistics,hashlib
from pathlib import Path
D=Path(__file__).resolve().parent
p=D/'pit-conservative/reports/am386-dx40/result.json';r=json.loads(p.read_text())
assert r['benchmark_marker']=='0x24b0d00d' and r['completed_records']==len(r['microbench'])==192 and int(r['reset_EDX_signature'],16)==0x308
q=40000000/(1193182*400);stats=[]
for i in range(12):
    a=[x for x in r['microbench'] if x['case']==i]
    assert [x['variant'] for x in a]==[0,1,1,0]*4
    expected=int(i%6<4)
    for x in a:
        assert x['memory']==x['result']==expected and x['full_endpoint'][:8]==[expected,0,0x80087000,7,0x87654321,0x10203040,1,0x90000]
        assert x['full_endpoint'][8]&0x8c5==(0 if expected else 68)
    t=[x['ticks'] for x in a];assert min(t)>0 and max(t)<32000
    sign=-1 if i%6 in (3,5) else 1
    stats.append([sign*(t[j]+t[j+3]-t[j+1]-t[j+2])*q/2 for j in range(0,16,4)])
out={}
for n,label in [(0,'old_minus_safe'),(6,'fast_minus_safe')]:
    noise=max([2*q]+[abs(x) for row in stats[n:n+2] for x in row])
    out[label]=dict(noise=noise,medians=[statistics.median(v) for v in stats[n+2:n+6]])
print(out)
with (D/'safe-cycles.json').open('x') as f:json.dump(dict(stats=stats,out=out,sha=hashlib.sha256(p.read_bytes()).hexdigest()),f,indent=2)
