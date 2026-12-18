"""Versioned persistent queue and reproducible v65 experiments."""
import argparse,cProfile,json,pstats,time,shutil
from pathlib import Path
from dxt_v64_common import R,OUT as V64,read,sha,put as oldput,dependency
O=V64.parent/'research-v65'
def save(name,value):
    from dxt_v64_common import put
    return put(Path('../research-v65')/name,value)
def init():
    O.mkdir(exist_ok=True)
    src=Path(r'C:\Users\user\.codex\attachments\a82debe3-6b7d-4fcb-b3cd-7f296e30a8e6\Texto pegado.txt')
    if not (O/'request.txt').exists():shutil.copyfile(src,O/'request.txt')
    if not (O/'queue.json').exists():
        tasks=[]
        for n,(title,deps) in enumerate([('profile-baseline',[]),('optimize-and-compare',['profile-baseline']),('server-measurements',[]),('server-acceptance',[]),('DXT-local-contracts',[]),('Windows-workloads',['DXT-local-contracts']),('extended-audit',[]),('CFG-resume',[]),('report',['optimize-and-compare','server-measurements','server-acceptance','DXT-local-contracts','extended-audit','CFG-resume'])]):
            tasks.append(dict(id=title,priority=n,dependencies=deps,initial_state='pending',state='pending',evidence_needed='source-bound executed results',tests=[],results=[],closed_contracts=[],blockers=[],next_action='execute'))
        save('queue.json',dict(tasks=tasks,ISO_modified=False,RAW_modified=False))
def update(task,state,evidence,blockers=()):
    import msvcrt
    with (O/'queue.lock').open('a+b') as lock:
        lock.seek(0,2)
        if lock.tell()==0:lock.write(b'0');lock.flush()
        deadline=time.monotonic()+30
        while True:
            try:lock.seek(0);msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1);break
            except OSError:
                if time.monotonic()>deadline:raise
                time.sleep(.05)
        try:
            q=read(O/'queue.json');r=next(r for r in q['tasks'] if r['id']==task);r.update(state=state,results=[evidence],blockers=list(blockers),next_action='review remaining obligations' if state=='partial' else 'dependent tasks');save('queue.json',q)
        finally:lock.seek(0);msvcrt.locking(lock.fileno(),msvcrt.LK_UNLCK,1)
def profile(label):
    # Fresh profiled runs publish thousands of records. They are deferred under
    # the low-storage policy; existing results remain available for math/review.
    from storage_v65 import monitor
    space=monitor()
    if space['free_bytes']<=25*2**30 or space['session_logical_bytes']+(512<<20)>5_000_000_000:raise RuntimeError('Storage policy defers a fresh corpus publication')
    import dxt_ssa_corpus_v64 as work
    folder=O/label;folder.mkdir(exist_ok=True)
    assert not (folder/'SSA/summary.json').exists()
    # The same 124 v64 input groups; all output/cache written to a fresh tree.
    original_read=work.read
    def scoped_read(path):
        path=Path(path)
        if str(path).startswith(str(folder/'server2003/groups')):path=V64/'server2003/groups'/path.name
        return original_read(path)
    # Directory enumeration must use the same immutable corpus.
    (folder/'server2003').mkdir(exist_ok=True)
    shutil.copytree(V64/'server2003/groups',folder/'server2003/groups',dirs_exist_ok=True)
    work.OUT=folder
    caches=[]
    if label.startswith('optimized'):
        from contract_cache_v65 import TransactionCache
        import lane_search_v65 as fast
        work.S.search=fast.search
        def make_cache(path,z):
            cache=TransactionCache(path,z);caches.append(cache);return cache
        work.ProofCache=make_cache
    def publish_group(name,value):
        for cache in caches:cache.flush()
        return save(label+'/'+name,value)
    work.put=publish_group
    # Win2000 input is resolved through OUT.parent by v64; use a source-only junction-free copy.
    local=folder.parent/'lane-research-v63/corpus-groups';local.mkdir(parents=True,exist_ok=True)
    for p in (V64.parent/'lane-research-v63/corpus-groups').glob('*.json'):
        dest=local/p.name
        if not dest.exists():shutil.copyfile(p,dest)
    update('optimize-and-compare' if label.startswith('optimized') else 'profile-baseline','running',dict(label=label))
    profiler=cProfile.Profile();profiler.enable();started=time.perf_counter();work.main();elapsed=time.perf_counter()-started;profiler.disable();profiler.dump_stats(str(folder/'profile.pstats'))
    stats=pstats.Stats(profiler);top=[]
    for (file,line,function),(cc,nc,tt,ct,callers) in sorted(stats.stats.items(),key=lambda kv:-kv[1][3])[:100]:top.append(dict(file=file,line=line,function=function,calls=nc,self_seconds=tt,cumulative_seconds=ct))
    save(label+'/profile.json',dict(elapsed=elapsed,top=top));update('optimize-and-compare' if label.startswith('optimized') else 'profile-baseline','done',dict(label=label,seconds=elapsed,summary=str(folder/'SSA/summary.json')))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['init','profile']);p.add_argument('--label',default='baseline');a=p.parse_args();init();profile(a.label) if a.action=='profile' else None
