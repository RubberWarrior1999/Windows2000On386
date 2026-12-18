"""Budgeted, resumable Win9x inventory; no foreign mutations or certificates."""
import argparse,hashlib,json,struct,subprocess,time
from pathlib import Path
from recover_windows_v57x import R
from investigate_boot_v58 import OUT
def put(path,value):
    temp=path.with_suffix('.tmp');temp.write_text(json.dumps(value));temp.replace(path)
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--seconds',type=int,default=60);ap.add_argument('--files',type=int,default=500);args=ap.parse_args()
    folder=OUT/'corpus';root=R.parent/'386-direct-kernel-lab';cache=folder/'Win9x-inventory-cache.json';paths=folder/'Win9x-inventory-paths.json';started=time.monotonic();deadline=started+args.seconds
    state=json.loads(cache.read_text()) if cache.exists() else dict(cursor=0,records=[],errors=[],done=False)
    if paths.exists():names=json.loads(paths.read_text())
    else:
        try:r=subprocess.run(['rg','--files',str(root),'-g','*.exe','-g','*.dll','-g','*.sys','-g','*.drv','-g','*.vxd','-g','*.386','-g','*.EXE','-g','*.DLL','-g','*.SYS','-g','*.DRV','-g','*.VXD'],capture_output=True,text=True,creationflags=0x08000000,timeout=min(30,args.seconds))
        except subprocess.TimeoutExpired:
            put(folder/'inventory-extension.json',dict(status='ENUMERATION_TIMEOUT_NOT_CERTIFIED',seconds=time.monotonic()-started,foreign_files_changed=False));print('Inventory enumeration timeout; no proof or mutation');return
        assert r.returncode in [0,1];names=sorted(set(r.stdout.splitlines()));put(paths,names)
    examined=0;seen={x['sha256'] for x in state['records']}
    while state['cursor']<len(names) and examined<args.files and time.monotonic()<deadline:
        name=names[state['cursor']];p=Path(name)
        try:
            before=p.stat()
            with p.open('rb') as f:
                h=f.read(64)
                if len(h)<64 or h[:2]!=b'MZ':form=None
                else:
                    offset=struct.unpack_from('<I',h,60)[0]
                    if offset+4>before.st_size:form=None
                    else:
                        f.seek(offset);k=f.read(4);form='PE' if k==b'PE\0\0' else k[:2].decode('ascii',errors='replace')
                if form in ['PE','NE','LE','LX','W3']:
                    f.seek(0);digest=hashlib.sha256()
                    while True:
                        chunk=f.read(1024*1024)
                        if not chunk:break
                        digest.update(chunk)
                        if time.monotonic()>=deadline:raise TimeoutError('file budget')
                    after=p.stat();assert (before.st_size,before.st_mtime_ns)==(after.st_size,after.st_mtime_ns),'File changed while hashing'
                    sha=digest.hexdigest()
                    if sha not in seen:
                        seen.add(sha);state['records'].append(dict(path=name,sha256=sha,format=form,projects=['386-direct-kernel-lab'],priority=100 if p.name.lower() in ['dibeng.dll','kernel32.dll','gdi.exe','gdi32.dll','user.exe'] else 0))
        except TimeoutError:break
        except (OSError,ValueError,struct.error,AssertionError) as e:state['errors'].append(dict(path=name,error=str(e)))
        state['cursor']+=1;examined+=1
        if examined%25==0:put(cache,state)
    state['done']=state['cursor']==len(names);put(cache,state)
    dest=folder/'inventory.json';inventory=json.loads(dest.read_text());existing={(x['sha256'],tuple(x.get('projects',[]))) for x in inventory['images']};added=[]
    for row in state['records']:
        key=(row['sha256'],tuple(row['projects']))
        if key not in existing:inventory['images'].append(row);existing.add(key);added.append(row)
    put(dest,inventory)
    result=dict(status='INVENTORY_COMPLETE' if state['done'] else 'BUDGET_CHECKPOINTED_INVENTORY_INCOMPLETE',files_enumerated=len(names),cursor=state['cursor'],examined_this_run=examined,unique_images_recorded=len(state['records']),images_added_this_run=len(added),seconds=time.monotonic()-started,source_files_modified=False,analysis_jobs_automatically_certified=0,costs_or_certificates_imported=False,cache=str(cache),errors=state['errors'])
    put(folder/'inventory-extension.json',result);print(json.dumps({k:v for k,v in result.items() if k!='errors'}),flush=True)
if __name__=='__main__':main()
