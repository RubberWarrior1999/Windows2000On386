from hotpit_r2 import *
import statistics as st
def analyze(name):
    n=pit.N;path=pit.root;f=path/'reports'/name/'result.json';r=ld(f)
    assert r['benchmark_marker']=='0x24b0d00d' and r['completed_records']==len(r['microbench'])==192 and int(r['reset_EDX_signature'],16)==pit.cpu[name][1]
    q=pit.cpu[name][0]/(1193182*n);rows={};summary={}
    for i,c in enumerate(cases()):
        a=[x for x in r['microbench'] if x['case']==i]
        assert [x['variant'] for x in a]==[0,1,1,0]*4 and [x['block'] for x in a]==list(range(16))
        seed=c['initial'];cas=i>=6
        for x in a:
            assert x['iterations']==n
            expected=[seed if cas else seed-1,0,0x80087000,7,0x87654321,0x10203040,1,0x90000]
            flags={2:2,1:70,3:70,9:0x97}[seed]
            assert x['full_endpoint'][:8]==expected and x['result']==expected[0] and x['memory']=={1:0,2:1,3:7,9:9}[seed],(i,x,expected)
            mask=0x8d5 if cas else 0x8c5
            assert (x['full_endpoint'][8]^flags)&mask==0,(i,x,flags)
        assert len({tuple(x['full_endpoint']) for x in a})==1
        t=[x['ticks'] for x in a];assert min(t)>0 and max(t)<32000
        sign=-1 if c['family'].endswith('BA') else 1
        v=[sign*(t[j]+t[j+3]-t[j+1]-t[j+2])*q/2 for j in range(0,16,4)]
        rows[c['family']]=dict(ticks=t,cycles=v,median=st.median(v),endpoint=a[0]['full_endpoint'])
    for p in ('XADD-','CAS-'):
        threshold=max([2*q]+[abs(x) for suffix in ('AA','BB') for x in rows[p+suffix]['cycles']])
        for variant in ('','edge-'):
            seq=[rows[p+variant+o] for o in ('AB','BA')]
            vals=sum((v['cycles'] for v in seq),[])
            med=[v['median'] for v in seq]
            summary[p+variant]=dict(medians=med,range=[min(vals),max(vals)],threshold=threshold,passes=min(med)>threshold)
    print(name,summary)
    return dict(name=name,sha=sha(f.read_bytes()),rows=rows,summary=summary)
if __name__=='__main__':
    data=[analyze(name) for name in sys.argv[1:] or pit.cpu]
    if len(data)==2:
        with (D/'hot-timing.json').open('x') as f:json.dump(data,f,indent=2)
