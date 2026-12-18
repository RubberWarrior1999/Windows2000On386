"""Small source-qualified contract library. A cycle is not a proof of its members."""
import hashlib,json,math
from dataclasses import dataclass,field

def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def identity(value):return hashlib.sha256(canonical(value)).hexdigest()

@dataclass
class Claim:
    scope: dict
    proposition: str
    status: str='OPEN'
    evidence: list=field(default_factory=list)
    premises: list=field(default_factory=list)
    def proved(self):return self.status=='PROVED' and bool(self.evidence) and all(self.scope.get(k) for k in ['OS','image_SHA256','observable_domain'])

def compose(nodes):
    """Least fixed point: unmet premises, absent nodes and circular claims stay open."""
    closed=set();changed=True
    while changed:
        changed=False
        for key,node in nodes.items():
            if key not in closed and node.proved() and all(p in closed for p in node.premises):closed.add(key);changed=True
    return dict(closed=sorted(closed),open=sorted(set(nodes)-closed),missing=sorted({p for x in nodes.values() for p in x.premises if p not in nodes}))

def dominators(edges,entry):
    reached=set();todo=[entry]
    while todo:
        x=todo.pop()
        if x in reached:continue
        reached.add(x);todo.extend(edges.get(x,[]))
    pred={x:set() for x in reached}
    for x in reached:
        for y in edges.get(x,[]):
            if y in reached:pred[y].add(x)
    dom={x:({entry} if x==entry else set(reached)) for x in reached};changed=True
    while changed:
        changed=False
        for x in sorted(reached):
            if x==entry:continue
            parents=pred[x];new={x}|set.intersection(*(dom[p] for p in parents)) if parents else {x}
            if new!=dom[x]:dom[x]=new;changed=True
    return dom

def can_dominate(a,b):
    """Unknown costs remain incomparable; equal byte length alone proves nothing."""
    ac,bc=a.get('cost'),b.get('cost')
    required=['CPU','model_SHA256','workload','Ring','clock_evidence','measurement_scope','scheduling_profile','load_conditions','alignment']
    if not ac or not bc or any(ac.get(k) is None or ac.get(k)!=bc.get(k) for k in required):return dict(dominates=False,status='INCOMPARABLE_COSTS')
    if not a.get('contract_ID') or a.get('contract_ID')!=b.get('contract_ID') or not a.get('contract_closed') or not b.get('contract_closed'):return dict(dominates=False,status='INCOMPARABLE_CONTRACTS')
    if not all(k in ac and k in bc for k in ['lower','upper']):return dict(dominates=False,status='MISSING_INTERVAL')
    values=[c[k] for c in [ac,bc] for k in ['lower','upper']]
    if any(type(v) not in [int,float] or not math.isfinite(v) or v<0 for v in values) or ac['lower']>ac['upper'] or bc['lower']>bc['upper']:return dict(dominates=False,status='INVALID_INTERVAL')
    if any(type(x.get(k)) is not int or x[k]<0 for x in [a,b] for k in ['bytes','certification_complexity']):return dict(dominates=False,status='INVALID_OBJECTIVES')
    result=ac['upper']<=bc['lower'] and a['bytes']<=b['bytes'] and a['certification_complexity']<=b['certification_complexity'] and (ac['upper']<bc['lower'] or a['bytes']<b['bytes'] or a['certification_complexity']<b['certification_complexity'])
    return dict(dominates=result,status='COMPARABLE')

def scoped_reference(module,digest,entry,end,domain):return dict(OS='Windows 2000 exact v62 active images',module=module,image_SHA256=digest,entry_RVA=entry,end_RVA=end,observable_domain=domain)
