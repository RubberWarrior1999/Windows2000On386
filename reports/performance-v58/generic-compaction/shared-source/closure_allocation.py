"""Binary, staged space allocation. No patching or implied certificates.

Nodes are producers, consumers or helper closures. Resources are physical
nonoverlapping intervals in ONE image/CPU/contract domain. Fixed placement
options, not aggregate byte balances, establish fit and addressability.
"""
def solve(problem, z):
    nodes=problem['nodes']; regions=problem['regions']; by={n['id']:n for n in nodes}
    assert len(by)==len(nodes)
    domain=problem['domain']; region_by={r['id']:r for r in regions}
    assert len(region_by)==len(regions)
    for r in regions:
        assert r['end']>r['start'] and r['domain']==domain
    # An overlapping resource cannot be spent twice, even under different IDs.
    for i,a in enumerate(regions):
        for b in regions[i+1:]:
            assert a['end']<=b['start'] or b['end']<=a['start'], 'overlapping resources'
    s=z.Optimize();s.set(timeout=30000)
    x={n['id']:z.Bool('select_'+str(i)) for i,n in enumerate(nodes)}
    rank={k:z.Int('rank_'+str(i)) for i,k in enumerate(by)}
    placements={}; gates=['functional','entries','exceptions','atomicity','ABI','layout','reads_copies','measurement']
    protected=problem.get('protected_regions',[])
    for r in protected:assert r['domain']==domain and r['start']<r['end']
    def guarded(lo,hi):return any(lo<r['end'] and r['start']<hi for r in protected)
    for r in regions:
        if guarded(r['start'],r['end']) and r.get('provided_by') in by:s.add(z.Not(x[r['provided_by']]))
    protected=problem.get('protected_regions',[])
    for r in protected:assert r['domain']==domain and r['start']<r['end']
    def guarded(lo,hi):return any(lo<r['end'] and r['start']<hi for r in protected)
    for r in regions:
        if guarded(r['start'],r['end']) and r.get('provided_by') in by:s.add(z.Not(x[r['provided_by']]))
    for k,n in by.items():
        s.add(rank[k]>=0,rank[k]<=len(nodes))
        certificate=n.get('certificate')
        bound=isinstance(certificate,dict) and certificate.get('domain')==domain and bool(certificate.get('evidence_sha256'))
        eligible=n.get('domain')==domain and bound and all(n.get('gates',{}).get(g) is True for g in gates)
        if n.get('kind')=='consumer' and not (n.get('consume_bytes',0)>0 and n.get('placements')):eligible=False
        if not eligible:s.add(z.Not(x[k]))
        for dep in n.get('requires',[]):
            if dep not in by:s.add(z.Not(x[k]));continue
            s.add(z.Implies(x[k],z.And(x[dep],rank[dep]<rank[k])))
        # Every still-live reference must have a certified retirement action.
        for ref in n.get('remaining_references',[]):
            choices=[r for r in ref.get('retired_by',[]) if r in by]
            s.add(z.Implies(x[k],z.Or(*[z.And(x[r],rank[r]<rank[k]) for r in choices])))
        opts=[]
        for j,p in enumerate(n.get('placements',[])):
            v=z.Bool('place_'+str(len(placements)));placements[k,j]=(v,p);opts.append(v)
            r=region_by[p['region']]
            assert r['start']<=p['start']<p['end']<=r['end']
            assert p['end']-p['start']==n['consume_bytes']
            s.add(z.Implies(v,x[k]))
            provider=r.get('provided_by')
            if provider in by:s.add(z.Implies(v,z.And(x[provider],rank[provider]<rank[k])))
            else:
                certificate=r.get('certificate')
                certified=r.get('certified_existing') is True and isinstance(certificate,dict) and certificate.get('domain')==domain and bool(certificate.get('evidence_sha256'))
                if not certified:s.add(z.Not(v))
            if not p.get('addressability_certified'):s.add(z.Not(v))
            if guarded(p['start'],p['end']):s.add(z.Not(v))
            if guarded(p['start'],p['end']):s.add(z.Not(v))
        if n.get('consume_bytes',0):s.add(z.Sum([z.If(v,1,0) for v in opts])==z.If(x[k],1,0))
    ps=list(placements.values())
    for i,(a,p) in enumerate(ps):
        for b,q in ps[i+1:]:
            if p['region']==q['region'] and p['start']<q['end'] and q['start']<p['end']:s.add(z.Not(z.And(a,b)))
    groups={n.get('exclusive_group') for n in nodes if n.get('exclusive_group')}
    for group in groups:s.add(z.Sum([z.If(x[n['id']],1,0) for n in nodes if n.get('exclusive_group')==group])<=1)
    windows=[n for n in nodes if n.get('rewrite_window')]
    for i,a in enumerate(windows):
        if guarded(*a['rewrite_window']):s.add(z.Not(x[a['id']]))
        if guarded(*a['rewrite_window']):s.add(z.Not(x[a['id']]))
        for b in windows[i+1:]:
            lo,hi=a['rewrite_window'];start,end=b['rewrite_window']
            if lo<end and start<hi:s.add(z.Not(z.And(x[a['id']],x[b['id']])))
    # Lexicographic: simultaneous local gain, atomic reintegration, benefit, net
    # region bytes. Unknown execution frequency is never invented.
    def total(f):return z.Sum([z.IntVal(0)]+[z.If(x[n['id']],f(n),0) for n in nodes])
    s.maximize(total(lambda n:int(n.get('produce_bytes',0)>n.get('consume_bytes',0) and n.get('measured_gain_millicycles',0)>0)))
    s.maximize(total(lambda n:int(n.get('kind')=='consumer' and n.get('family') in ['XADD','CMPXCHG'])))
    s.maximize(total(lambda n:int(n.get('measured_gain_millicycles',0))))
    s.maximize(total(lambda n:int(n.get('produce_bytes',0))-int(n.get('consume_bytes',0))))
    s.minimize(total(lambda n:1))
    status=str(s.check());result=dict(status=status,selected=[],placements=[],domain=domain,SMT=s.sexpr(),patches_written=0,objective_scope='Local priority heuristic; not aggregate Windows throughput without measured execution frequencies')
    if status!='sat':return result
    m=s.model();result['selected']=[k for k in by if z.is_true(m.eval(x[k]))]
    result['order']=sorted(result['selected'],key=lambda k:m.eval(rank[k]).as_long())
    result['placements']=[dict(node=k,**p) for (k,j),(v,p) in placements.items() if z.is_true(m.eval(v))]
    return result
