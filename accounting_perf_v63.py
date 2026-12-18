"""Generic interval arithmetic; no OS offsets, sampled-state extrapolation or cycles invented."""
def union(intervals):
    merged=[]
    for a,b in sorted(intervals):
        assert a<=b
        if merged and a<=merged[-1][1]:merged[-1][1]=max(merged[-1][1],b)
        else:merged.append([a,b])
    return merged

class Ledger:
    def __init__(self,start,end,categories,dimension):
        assert start<=end and dimension in ['exclusive_execution','thread_residence']
        self.start=start;self.end=end;self.categories=set(categories);self.dimension=dimension;self.rows=[]
    def add(self,start,end,category,evidence):
        assert self.start<=start<=end<=self.end and category in self.categories
        assert evidence.get('continuous_interval_qualified') is True
        assert evidence.get('dimension')==self.dimension
        assert evidence.get('kernel_SHA256') and evidence.get('adapter_SHA256') and evidence.get('owner_generation')
        assert all(end<=a or start>=b for a,b,_,_ in self.rows),'Overlap cannot be summed'
        self.rows.append((start,end,category,evidence))
    def finish(self):
        costs={c:sum(b-a for a,b,k,_ in self.rows if k==c) for c in self.categories}
        known=sum(costs.values());assert known<=self.end-self.start
        return dict(dimension=self.dimension,span=self.end-self.start,classified=costs,unknown=self.end-self.start-known)

def subtract_nested_cpu(parent,children,qualified_execution_intervals):
    """Intersect actual own-CPU intervals, then exclude the union of nested spans."""
    a,b=parent;assert a<=b
    for c,d in children:assert a<=c<=d<=b
    nested=union(children);cpu=union(qualified_execution_intervals);inclusive_cpu=exclusive=0
    for c,d in cpu:
        c=max(c,a);d=min(d,b)
        if c>=d:continue
        inclusive_cpu+=d-c
        excluded=sum(max(0,min(d,y)-max(c,x)) for x,y in nested)
        exclusive+=d-c-excluded
    assert 0<=exclusive<=inclusive_cpu<=b-a
    return dict(inclusive_elapsed=b-a,inclusive_own_CPU=inclusive_cpu,exclusive_own_CPU=exclusive,
                nested_own_CPU=inclusive_cpu-exclusive,not_running_or_unclassified_elapsed=b-a-inclusive_cpu,
                inclusive_latencies_must_not_be_added_to_exclusive_CPU=True)
