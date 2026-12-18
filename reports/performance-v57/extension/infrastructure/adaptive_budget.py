"""Fair, adaptive admission shared by register-only superoptimizers.

Semantic equivalence alone never removes different byte/cost alternatives.
Originals and proof-bound permanent seeds are exempt. Resource ceilings may
interrupt a reservation, in which case the unmet reservation is explicit.
"""
from collections import Counter,defaultdict

def deduplicate(rows):
    merged={}
    for item in rows:
        r=dict(item);key=(r.get('mode',32),r['new'])
        groups=set(r.get('groups') or [r.get('family','other')])
        if key not in merged:r['groups']=groups;merged[key]=r
        else:merged[key]['groups'].update(groups)
    return list(merged.values())

def estimated_frontier(rows):
    """Keep ties and family coverage; pruning is estimated, never measured."""
    out=[]
    for a in rows:
        av=[a['bytes']]+list(a['estimated_costs'].values())
        if not any(b is not a and all(x<=y for x,y in zip([b['bytes']]+list(b['estimated_costs'].values()),av)) and any(x<y for x,y in zip([b['bytes']]+list(b['estimated_costs'].values()),av)) for b in rows):out.append(a)
    return out

class Admission:
    def __init__(self,rows,profile,previous=()):
        self.rows=deduplicate(rows);self.profile=profile;self.previous=set(previous)
        self.queues=defaultdict(list);self.stats=defaultdict(Counter);self.done=set(previous);self.selected=[]
        for r in self.rows:
            for g in r['groups']:self.queues[g].append(r)
        for q in self.queues.values():q.sort(key=lambda r:(r['bytes'],sum(r['estimated_costs'].values()),r['new']))
        self.required={g:min(profile.family_minimum,len(q)) for g,q in self.queues.items()}
        for r in self.rows:
            if r['new'] in self.previous:
                for g in r['groups']:self.stats[g]['attempted']+=1
        # Reservation may raise an unrealistically small configured cap.
        self.limit=max(profile.candidates,sum(self.required.values()))

    def next(self):
        remaining={g:[r for r in q if r['new'] not in self.done] for g,q in self.queues.items()}
        remaining={g:q for g,q in remaining.items() if q}
        if not remaining:return None
        under=[g for g in remaining if self.stats[g]['attempted']<self.required[g]]
        used=len(self.done)
        if not under and used>=self.limit:
            promising=[g for g in remaining if self.stats[g]['proved'] and self.stats[g]['attempted']<self.profile.family_quota]
            # Protected continuation is separately accounted, never unlimited.
            # A hard wall/RAM stop still takes precedence over a family quota.
            if not promising or used>=self.limit+self.profile.candidates:return None
            remaining={g:remaining[g] for g in promising}
        # Minimum coverage first. Then benefit/attempt yield with exploration.
        def rank(g):
            s=self.stats[g];return (s['improved']*3+s['proved']+1)/(s['attempted']+1)
        if under:g=min(under,key=lambda g:(self.stats[g]['attempted'],g))
        else:
            eligible=[g for g in remaining if self.stats[g]['attempted']<self.profile.family_quota]
            if not eligible:eligible=list(remaining) # borrowing after every active quota
            g=max(eligible,key=lambda g:(rank(g),-self.stats[g]['attempted'],g))
        row=remaining[g][0];self.done.add(row['new']);self.selected.append(row)
        for group in row['groups']:self.stats[group]['attempted']+=1
        return row

    def feedback(self,row,status,improved=False):
        for g in row['groups']:
            self.stats[g][status.lower()]+=1
            if improved:self.stats[g]['improved']+=1

    def extend_deep(self,improvements,maximum=8192,step=512,minimum=2):
        """Explicit opt-in growth; only proved new Pareto improvements count.

        Improvements may use estimated cost vectors, which must remain labeled
        estimated by the caller; they are not measured cycle savings.
        """
        if self.profile.depth<12 or improvements<minimum or self.limit>=maximum:return False
        self.limit=min(maximum,self.limit+step);return True

    def report(self,proofs):
        excluded=[r for r in self.rows if r['new'] not in self.done]
        counts=Counter(proofs.get(r['new'],{}).get('status','UNTESTED_BUDGET') for r in excluded)
        return dict(nominal=self.profile.candidates,effective=self.limit,protected_continuation=max(0,len(self.done)-self.limit),newly_selected=len(self.selected),previous_new_candidates=len(self.previous),
                    families={g:dict(s) for g,s in self.stats.items()},minimum=self.required,
                    unmet_minimum={g:max(0,n-self.stats[g]['attempted']) for g,n in self.required.items()},
                    excluded_by_status=dict(counts),excluded=[r['new'] for r in excluded],
                    measured_dominated=0,estimated_dominance_is_not_measurement=True)
