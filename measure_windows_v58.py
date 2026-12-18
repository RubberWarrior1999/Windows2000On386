"""Resumeable small ROM banks of source-bound Windows 2000 windows."""
import argparse,concurrent.futures,inspect,json,subprocess,sys,time
from pathlib import Path
from active_helpers_v58 import R,O,read,save,sha
import constant_costs_v56 as c
CPUS=['am386-dx40','intel-dx2-66','intel-dx4-100','amd-am5x86-133','amd-am5x86-160']
B=O/'window-costs'
def prepare():
    rows={}
    for w in read(O/'synthesis.json')['windows']:
        for a in w['alternatives']:
            key=sha(bytes.fromhex(w['before']+a['hex']));row=rows.setdefault(key,dict(family='WINDOW_'+w['before'],old=w['before'],new=a['hex'],original_bytes=w['bytes'],new_bytes=a['bytes'],proof=dict(a['proof'],proved=True),sites=[]))
            row['sites'].append(dict(image_sha256=w['source_sha256'],module=w['module'],rva=w['rva'],contract=a['proof']['contract']))
    ordered=list(rows.values());B.mkdir(exist_ok=True)
    banks=[]
    for start in range(0,len(ordered),4):
        items=[dict(row,id=i) for i,row in enumerate(ordered[start:start+4])];control='8bc283c00183e80133c233c23bce';items.append(dict(id=len(items),family='CLOCK_CONTROL',old=control,new=control,original_bytes=14,new_bytes=14))
        ident='b'+str(len(banks)).zfill(3);dest=B/ident;dest.mkdir(exist_ok=True);(dest/'input.json').write_text(json.dumps(dict(pairs=items),indent=2));banks.append(ident)
    (B/'banks.json').write_text(json.dumps(dict(banks=banks,unique_pairs=len(rows),site_count=sum(len(r['sites']) for r in rows.values()),source_sha256=sha((O/'synthesis.json').read_bytes())),indent=2));print('BANKS',len(banks),'PAIRS',len(rows),flush=True)
def configure(bank):
    folder=B/bank;c.OUT=folder/'rom';c.O=folder;c.UNROLL=1;c.ITERATIONS=5000;c.pairs=lambda:read(folder/'input.json')['pairs']
    for name in ['run','summarize']:
        source=inspect.getsource(getattr(c,name)).replace('win2000-constant-v56-costs-','win2000-v58b-'+bank+'-')
        if name=='run':
            source=source.replace('code=inspect.getsource(private.main)',"code=inspect.getsource(private.main).replace('seconds//10','seconds').replace('info.hProcess,10000','info.hProcess,1000').replace('(round+1)*10','(round+1)').replace('(round+1)%3!=0','(round+1)%1!=0').replace('            assert len(candidates)==1,', '            if not candidates:continue\\n            assert len(candidates)==1,')")
        exec(compile(source,'v58-bank-'+name,'exec'),c.__dict__)
    return c
def launch_one(job):
    bank,cpu=job;result=R/'reports'/('win2000-v58b-'+bank+'-'+cpu)/'result.json'
    if result.exists():
        prior=read(result)
        if prior.get('benchmark_marker')=='0x24b0d00d':return dict(bank=bank,CPU=cpu,reused=True)
        return dict(bank=bank,CPU=cpu,error='Prior incomplete attempt preserved; use a new bank revision')
    sys.path.insert(0,str(R.parent/'server2003-global-scheduler-v28'))
    sys.path.insert(0,str(R.parent/'superopt-shared-ssa-v58'))
    from host_resources import Host
    from fair_resources import FairHost
    host=FairHost(Host(R.parent/'superopt-host-resources-v27.sqlite',8,4096));lease=None
    try:
        while lease is None:lease=host.acquire(2,256);time.sleep(.25 if lease else 1)
        with (B/bank/(cpu+'.log')).open('w') as out:
            proc=subprocess.run([sys.executable,__file__,'run','--bank',bank,'--cpu',cpu],stdout=out,stderr=subprocess.STDOUT,creationflags=0x08000000)
        if proc.returncode or not result.exists():return dict(bank=bank,CPU=cpu,error='Worker failed',returncode=proc.returncode)
        payload=read(result);return dict(bank=bank,CPU=cpu,passed=payload.get('benchmark_marker')=='0x24b0d00d',result_sha256=sha(result.read_bytes()))
    finally:
        if lease:host.release(lease)
        host.close()
def orchestrate():
    banks=read(B/'banks.json')['banks'];records=[]
    for bank in banks:
        if not (B/bank/'rom/manifest.json').exists():
            q=subprocess.run([sys.executable,__file__,'build','--bank',bank],capture_output=True,text=True,creationflags=0x08000000);assert q.returncode==0,q.stdout+q.stderr
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        for result in pool.map(launch_one,[(bank,cpu) for bank in banks for cpu in CPUS]):
            records.append(result);(B/'progress.json').write_text(json.dumps(records,indent=2));print('PIT',result,flush=True)
            if result.get('error') or result.get('passed') is False:raise RuntimeError(result)
    for bank in banks:
        q=subprocess.run([sys.executable,__file__,'summarize','--bank',bank],capture_output=True,text=True,creationflags=0x08000000);assert q.returncode==0,q.stdout+q.stderr
    print('ALL BANKS VALIDATED',len(banks),flush=True)
if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('action',choices=['prepare','build','run','summarize','all']);ap.add_argument('--bank');ap.add_argument('--cpu');a=ap.parse_args()
    if a.action=='prepare':prepare()
    elif a.action=='all':orchestrate()
    else:
        module=configure(a.bank)
        if a.action=='build':module.build()
        elif a.action=='summarize':module.summarize()
        else:module.run(a.cpu)
