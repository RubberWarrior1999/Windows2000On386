from pit import *
def analyze(path,name,n):
    f=path/'reports'/name/'result.json';raw=ld(f)
    assert raw['benchmark_marker']=='0x24b0d00d' and int(raw['reset_EDX_signature'],16)==cpu[name][1] and raw['completed_records']==192
    assert len(raw['microbench'])==192
    q=cpu[name][0]/(1193182*n)
    rows={};canon=ld(path/'design.json')['rows']
    for i,c in enumerate(canon):
        a=[x for x in raw['microbench'] if x['case']==i]
        assert [x['variant'] for x in a]==[0,1,1,0]*4 and [x['block'] for x in a]==list(range(16))
        for r in a:
            busy=c['busy'];Q=i>=5;assert r['iterations']==n
            expect=[144 if Q else busy,0,0x80087000,0x8ffe4 if Q else 1,0x87654321,0x10203040,1,0x90000,2 if busy else 70]
            assert r['full_endpoint']==expect and r['memory']==(0 if Q else 1) and r['result']==expect[0],(i,r,expect)
        t=[x['ticks'] for x in a];assert min(t)>0 and max(t)<32000
        sign=-1 if c['family'].endswith('reverse') else 1
        v=[sign*(t[j]+t[j+3]-t[j+1]-t[j+2])/2 for j in range(0,16,4)]
        rows[c['family']]=dict(ticks=t,normalized_quartet_ticks=v,cycles=[a*q for a in v],median_cycles_saved=st.median(v)*q)
    comparison={}
    for key,ab,ba,aa,bb in [('exchange','guarded-free','guarded-reverse','A-A','B-B'),('mov','Q-MOV','Q-MOV-reverse','Q-AA','Q-MOV-BB'),('push','Q-PUSH','Q-PUSH-reverse','Q-AA','Q-PUSH-BB')]:
        e=max([2*q]+[abs(x) for k in (aa,bb) for x in rows[k]['cycles']])
        v=rows[ab]['cycles']+rows[ba]['cycles'];median=[rows[k]['median_cycles_saved'] for k in (ab,ba)]
        comparison[key]=dict(medians=median,threshold=e,range=[min(v),max(v)],both_orders_gain=min(median)>e,both_orders_loss=max(median)<-e)
    return dict(profile=name,n=n,raw_result_sha=sha(f.read_bytes()),clock=cpu[name][0],timer=1193182,cycles_per_tick_per_op=q,rows=rows,comparison=comparison)
if __name__=='__main__':
    data=[analyze(root,p,N) for p in cpu]
    for x in data:print(x['profile'],x['comparison'],'busy',x['rows']['guarded-busy']['median_cycles_saved'])
    with (D/'timing.json').open('x') as f:json.dump(data,f,indent=2)
