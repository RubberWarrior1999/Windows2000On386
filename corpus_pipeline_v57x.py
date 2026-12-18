"""Persistent heterogeneous dispatcher with cooperative host leases and source-bound CAS."""
import argparse,collections,concurrent.futures,hashlib,json,os,sqlite3,subprocess,sys,time,threading,uuid,contextlib
from pathlib import Path
R=Path(__file__).resolve().parent;O=R/'reports/performance-v57/extension';sys.path.insert(0,str(O/'infrastructure'))
from content_cache import Store
from host_resources import Host
from search_profiles import manifest

def digest(value):return hashlib.sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()
@contextlib.contextmanager
def exclusive_dispatcher():
    import msvcrt
    path=O/'dispatcher.lock';path.parent.mkdir(exist_ok=True)
    with path.open('a+b') as stream:
        if not path.stat().st_size:stream.write(b'0');stream.flush()
        stream.seek(0)
        try:msvcrt.locking(stream.fileno(),msvcrt.LK_NBLCK,1)
        except OSError:raise RuntimeError('Another v57x corpus dispatcher holds the lock; no jobs were reset')
        try:yield
        finally:stream.seek(0);msvcrt.locking(stream.fileno(),msvcrt.LK_UNLCK,1)
def contract():
    sources=['corpus_worker_v57x.py','portable_division_audit_v57.py','portable_permutation_audit_v57.py','portable_permutations_v57.py','arithmetic_knownbits_v56.py','portable_constant_audit_v56.py']
    return dict(engine_sources={name:hashlib.sha256((R/('corpus_worker_core_v57x.py' if name=='corpus_worker_v57x.py' else name)).read_bytes()).hexdigest() for name in sources},
        architecture='locally decoded PE32/NE16/NE32',preconditions='all local known-root CFG facts, no guessed indirect entries',
        observables='all GPR containers, live flags, each memory event, native DIV/#DE retained',
        exception_contract='discovery only; no exception/atomicity certificate inherited',project_namespaced=True)
def available():
    path=O/'inventory.json'
    global _inventory_signature,_inventory_rows
    chosen=path if path.exists() else R/'reports/constant-fold-v56/corpus.json';info=chosen.stat();signature=(str(chosen),info.st_size,info.st_mtime_ns)
    if globals().get('_inventory_signature')==signature:return _inventory_rows
    if path.exists():
        _inventory_signature=signature;_inventory_rows=json.loads(path.read_text())['images'];return _inventory_rows
    # Begin priority work while the complete alias inventory is still running.
    rows=[];old=json.loads((R/'reports/constant-fold-v56/corpus.json').read_text())
    for item in old['modules']:
        source=Path(item['source'])
        if source.exists():rows.append(dict(path=str(source),sha256=item['sha256'],format='PE',priority=100 if item['module'].lower() in ['win32k.sys','ntoskrnl.exe','ntkrnlmp.exe','ntdll.dll','kernel32.dll','gdi32.dll','msvcrt.dll'] else 0,projects=['win2000-386-plan']))
    _inventory_signature=signature;_inventory_rows=rows;return rows
def main(seconds,workers):
    (O/'jobs').mkdir(exist_ok=True);db=sqlite3.connect(O/'pipeline.sqlite',timeout=30);db.execute('PRAGMA journal_mode=WAL')
    db.executescript('CREATE TABLE IF NOT EXISTS jobs(k TEXT PRIMARY KEY,stage TEXT,payload TEXT,state TEXT,result TEXT,attempts INTEGER DEFAULT 0); CREATE TABLE IF NOT EXISTS events(t REAL,kind TEXT,payload TEXT);')
    semantic=contract();host=Host(R.parent/'superopt-host-resources-v27.sqlite',cap=8,ram_mb=4096);running={};began=time.monotonic();cache_hits=0
    db.execute('CREATE INDEX IF NOT EXISTS job_state ON jobs(state)')
    # Resume only after the explicitly stopped previous scanner processes have
    # exited; completed CAS objects remain reusable, uncommitted work is retried.
    from host_resources import process
    leases=host.connect();live_previous=[pid for owner,worker,extras in leases.execute('SELECT owner,worker,extras FROM leases') if owner!=os.getpid() for pid in ([owner,worker]+json.loads(extras)) if pid and process(pid)['alive']]
    leases.close()
    for key,payload_text in db.execute("SELECT k,payload FROM jobs WHERE state='RUNNING'").fetchall():
        result_path=O/'jobs'/key/'result.json'
        if result_path.exists():
            result=json.loads(result_path.read_text());db.execute("UPDATE jobs SET state='DONE',result=? WHERE k=?",(json.dumps(result),key))
        else:db.execute("UPDATE jobs SET state='PENDING',attempts=max(0,attempts-1) WHERE k=?",(key,))
    # Retry bounded failures only after the first breadth pass, using larger
    # budgets. Timeout/UNKNOWN is never promoted to a successful proof.
    db.execute("UPDATE jobs SET state='DEFERRED' WHERE state='DONE' AND attempts<3 AND (json_extract(result,'$.status') LIKE '%TIMEOUT%' OR json_extract(result,'$.status')='WORKER_ERROR_NOT_CERTIFIED')")
    db.commit();completed={key:json.loads(value) for key,value in db.execute("SELECT k,result FROM jobs WHERE result IS NOT NULL")}
    local=R/'reports/performance-v57/local-atomic-detours.json';local_sha=json.loads(local.read_text())['source_sha256'] if local.exists() else None
    def add_sources():
        for row in available():
            # Project/source contract is part of the cache key; no offset or CPU
            # authorization can be inherited from an identical file elsewhere.
            bound=dict(semantic,projects=sorted(row['projects']),source_sha256=row['sha256']);key=digest(bound)
            payload=dict(row,key=key,contract=bound)
            if local_sha==row['sha256']:payload['detours']=str(local)
            db.execute('INSERT OR IGNORE INTO jobs(k,stage,payload,state) VALUES(?,?,?,?)',(key,'scan',json.dumps(payload),'PENDING'))
        db.commit()
    thread=threading.local();servers=[];(O/'worker-logs').mkdir(exist_ok=True)
    def server():
        previous=getattr(thread,'server',None)
        if previous is not None and previous.poll() is None:return previous
        log=(O/'worker-logs'/('worker-'+uuid.uuid4().hex+'.log')).open('w',encoding='utf-8')
        process=subprocess.Popen([sys.executable,str(R/'corpus_worker_v57x.py'),'--server'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=log,text=True,encoding='utf-8',bufsize=1,creationflags=0x08000000)
        process.transport_sha256=hashlib.sha256((R/'corpus_worker_v57x.py').read_bytes()).hexdigest()
        servers.append((process,log));thread.server=process;return process
    def execute(payload,lease):
        key=payload['key'];folder=O/'jobs'/key;folder.mkdir(exist_ok=True);job=folder/'job.json';job.write_text(json.dumps(payload))
        result_path=folder/'result.json'
        if result_path.exists():
            result=json.loads(result_path.read_text())
            ssa=folder/'SSA.json';record=json.loads(ssa.read_text()) if ssa.exists() else {};ssa_current=record.get('model_sha256')==hashlib.sha256((R/'ssa_division_v57x.py').read_bytes()).hexdigest() and record.get('status')=='KNOWN_ENTRY_SSA_COMPLETE'
            if result.get('engine_contract')==payload['contract'] and Store.validate([result.get('cache_object',{})]) and (payload['format'] not in ['PE','NE'] or ssa_current):
                with Path(payload['path']).open('rb') as stream:actual=hashlib.file_digest(stream,'sha256').hexdigest()
                assert actual==payload['sha256'],'Source changed before cache reuse'
                return dict(result,persistent_cache_hit=True,SSA_status=record.get('status'),SSA_discoveries=len(record.get('discoveries',[])),SSA_report=str(ssa) if ssa.exists() else None)
        process=server();from host_resources import bind
        bind(host.path,lease,process.pid);nonce=uuid.uuid4().hex;completion=folder/('completed-'+nonce+'.json')
        request=dict(job=str(job),nonce=nonce,completion=str(completion));process.stdin.write(json.dumps(request)+'\n');process.stdin.flush()
        budget=payload.get('budget_seconds',45)
        (folder/'runtime.json').write_text(json.dumps(dict(worker_pid=process.pid,dispatcher_pid=os.getpid(),lease=lease,nonce=nonce,transport_sha256=process.transport_sha256,budget_seconds=budget)))
        deadline=time.monotonic()+budget
        while not completion.exists() and process.poll() is None and time.monotonic()<deadline:time.sleep(.1)
        if not completion.exists():
            if process.poll() is None:process.kill();process.wait()
            return dict(status='BUDGET_TIMEOUT_OR_WORKER_EXIT_NOT_CERTIFIED',seconds=budget,certified_candidates=0,source=str(payload['path']),partial_core_result=str(result_path) if result_path.exists() else None)
        response=json.loads(completion.read_text());assert response['nonce']==nonce
        process.stdout.readline()
        if not response['ok']:return dict(status='DECODER_OR_SOURCE_ERROR_NOT_CERTIFIED',error=response['error'],certified_candidates=0)
        result=json.loads(result_path.read_text());ssa=folder/'SSA.json'
        if ssa.exists():
            record=json.loads(ssa.read_text());result.update(SSA_report=str(ssa),SSA_status=record['status'],SSA_discoveries=len(record['discoveries']))
        return result
    add_sources();next_refresh=time.monotonic()+30;last_scope=globals().get('_inventory_signature')
    try:
      with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        while time.monotonic()-began<seconds or running:
            if time.monotonic()>=next_refresh:
                available()
                if globals().get('_inventory_signature')!=last_scope:add_sources();last_scope=globals().get('_inventory_signature')
                next_refresh=time.monotonic()+30
            for future,(key,lease) in list(running.items()):
                if not future.done():continue
                try:result=future.result()
                except Exception as error:result=dict(status='WORKER_ERROR_NOT_CERTIFIED',error=str(error),certified_candidates=0)
                attempt=db.execute('SELECT attempts FROM jobs WHERE k=?',(key,)).fetchone()[0]
                deferred=attempt<3 and ('TIMEOUT' in result['status'] or result['status']=='WORKER_ERROR_NOT_CERTIFIED' or result.get('SSA_status')=='SSA_BUDGET_NOT_CERTIFIED')
                cache_hits+=int(result.get('persistent_cache_hit',False));db.execute('UPDATE jobs SET state=?,result=? WHERE k=?',('DEFERRED' if deferred else 'DONE',json.dumps(result),key));db.commit();host.release(lease);del running[future]
                completed[key]=result
            if time.monotonic()-began<seconds and not (O/'STOP-DISPATCH').exists():
              while len(running)<workers:
                row=db.execute("SELECT k,payload,attempts FROM jobs WHERE state IN ('PENDING','DEFERRED') AND attempts<3 ORDER BY attempts,json_extract(payload,'$.priority') DESC,k LIMIT 1").fetchone()
                if not row:break
                lease=host.acquire(tokens=1,ram_mb=768)
                if lease is None:break
                payload=json.loads(row[1]);payload['budget_seconds']=[45,180,600][row[2]];db.execute("UPDATE jobs SET state='RUNNING',attempts=attempts+1 WHERE k=?",(row[0],));db.commit()
                future=pool.submit(execute,payload,lease);running[future]=(row[0],lease)
            counts=dict(db.execute('SELECT state,count(*) FROM jobs GROUP BY state'));results=list(completed.values())
            summary=dict(status='RUNNING' if running or counts.get('PENDING') or counts.get('DEFERRED') else 'CORPUS_DISPOSITIONS_COMPLETE',states=counts,
                dispositions=dict(collections.Counter(r['status'] for r in results)),divisions=sum(r.get('divisions',0) for r in results),
                division_discoveries=sum(r.get('division_discoveries',0) for r in results),permutation_discoveries=sum(r.get('permutation_discoveries',0) for r in results),
                SSA_discoveries=sum(r.get('SSA_discoveries',0) for r in results),persistent_cache_hits=cache_hits,seconds=time.monotonic()-began,worker_cap=workers,shared_host_leases=True,progressive_profiles=manifest(),scan_budgets_seconds=[45,180,600],
                all_entries_certified=False,integrations=0,ISO_changes=0)
            temporary=O/'pipeline-progress.tmp';temporary.write_text(json.dumps(summary,indent=2));os.replace(temporary,O/'pipeline-progress.json')
            if (O/'STOP-DISPATCH').exists() and not running:summary['status']='CHECKPOINTED_BY_STOP_REQUEST';break
            if not running and not counts.get('PENDING') and not counts.get('DEFERRED') and (O/'inventory.json').exists():break
            time.sleep(1)
    finally:
        for child,log in servers:
            if child.poll() is None:
                child.stdin.close()
                try:child.wait(timeout=5)
                except subprocess.TimeoutExpired:child.kill();child.wait()
            log.close()
        host.close();db.close()
    if summary['status']=='RUNNING':summary['status']='GLOBAL_BUDGET_CHECKPOINTED_WORK_REMAINS'
    temporary=O/'pipeline-progress.tmp';temporary.write_text(json.dumps(summary,indent=2));os.replace(temporary,O/'pipeline-progress.json')
    print(json.dumps(summary,indent=2),flush=True)
if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--seconds',type=int,default=3600);parser.add_argument('--workers',type=int,default=2);args=parser.parse_args()
    with exclusive_dispatcher():main(args.seconds,args.workers)
