"""Collapse mutually dependent/overlapping helper owners before allocation."""
import bisect,collections
def components(helpers):
    by={h['id']:h for h in helpers};assert len(by)==len(helpers);images=collections.defaultdict(list)
    for h in helpers:images[h['image_sha256']].append(h)
    graph={k:set() for k in by};owners={}
    for image,rows in images.items():
        rows.sort(key=lambda h:h['start']);starts=[h['start'] for h in rows];prefix=[];m=0
        for h in rows:m=max(m,h['end']);prefix.append(m)
        def at(address):
            n=bisect.bisect_right(starts,address);found=[]
            while n and prefix[n-1]>address:
                n-=1
                if rows[n]['start']<=address<rows[n]['end']:found.append(rows[n]['id'])
            return found
        for h in rows:
            for other in h.get('overlapping_helpers',[]):
                assert other in by and by[other]['image_sha256']==image,'Foreign image ownership cannot be merged'
                graph[h['id']].add(other);graph[other].add(h['id'])
            for r in h.get('references',[]):
                source=at(r['source_rva']);owners[(h['id'],r['source_rva'])]=source
                for s in source:
                    if s!=h['id']:graph[s].add(h['id'])
    # Iterative Kosaraju, deterministic and safe for thousands of helpers.
    seen=set();order=[]
    for root in sorted(graph):
        if root in seen:continue
        todo=[(root,False)]
        while todo:
            v,done=todo.pop()
            if done:order.append(v);continue
            if v in seen:continue
            seen.add(v);todo.append((v,True));todo.extend((w,False) for w in sorted(graph[v],reverse=True) if w not in seen)
    reverse={k:set() for k in graph}
    for v,edges in graph.items():
        for w in edges:reverse[w].add(v)
    seen=set();groups=[]
    for root in reversed(order):
        if root in seen:continue
        todo=[root];group=[]
        while todo:
            v=todo.pop()
            if v in seen:continue
            seen.add(v);group.append(v);todo.extend(sorted(reverse[v],reverse=True))
        groups.append(sorted(group))
    membership={h:i for i,g in enumerate(groups) for h in g}
    return dict(groups=groups,membership=membership,edges={k:sorted(v) for k,v in graph.items()},reference_owners=owners)
