"""Persistent v66 decisions, elapsed budget and shared-storage guard."""
import json,time,os,tempfile,shutil,hashlib
from pathlib import Path
from dxt_v64_common import R,OUT as V64,dependency,read,sha
V65=V64.parent/'research-v65';O=V64.parent/'research-v66';O.mkdir(exist_ok=True)
MASTER=R/'reports/performance-v59/windows/v62-native-resume/vm/disk.img'
PRIVATE=V65/'Windows/vm/disk.img'
EXPECTED='71bd4ea06c53a3ea1a15dc2a3d25f5565853a21fe7e484c7ee5938adee266ba3'
def save(name,value):
    path=O/name;path.parent.mkdir(parents=True,exist_ok=True);fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.v66-')
    try:
        with os.fdopen(fd,'w',encoding='utf-8',newline='\n') as f:json.dump(value,f,indent=2);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
    return path
def initialize():
    path=O/'session.json'
    if not path.exists():
        save('session.json',dict(start_epoch=time.time(),target_seconds=21600,initial_free_bytes=shutil.disk_usage(R).free,reserve_bytes=25_000_000_000,capture_threshold_bytes=35_000_000_000,growth_limit_bytes=10_000_000_000,ISO_promoted=False,master_modified=False))
        shutil.copyfile(Path(r'C:\Users\user\.codex\attachments\f951b8ef-1646-4814-93d3-dfe5eaefa930\Texto pegado.txt'),O/'request.txt')
    if not (O/'tasks-session.json').exists():save('tasks-session.json',dict(tasks=[dict(id=name,state='pending',decision_required=decision,evidence=[],blocked_by=[],next_action='Investigate without repeating existing proofs') for name,decision in [('boot','Identify last boot stage and distinguish disk/config/harness/Windows'),('COM','Admit or reject complete joint workload'),('seven-server','One admission/rejection/block decision per candidate'),('arithmetic','Identify a real profitable 486 window with closed applicability'),('DXT','Close actual mapping/observer premises or record specific blockers'),('integration','Only one fully admitted experimental modification'),('report','Answer the ten requested result questions')]]))
def decision(task,state,evidence,blocked=(),next_action='Review dependent decision'):
    data=read(O/'tasks-session.json');row=next(r for r in data['tasks'] if r['id']==task);row.update(state=state,evidence=evidence,blocked_by=list(blocked),next_action=next_action);save('tasks-session.json',data)
def storage(extra=0,large=False):
    session=read(O/'session.json');free=shutil.disk_usage(R).free;pending=[str(O)];size=0;largest=[]
    while pending:
        with os.scandir(pending.pop()) as entries:
            for e in entries:
                if e.is_dir(follow_symlinks=False):pending.append(e.path)
                elif e.is_file(follow_symlinks=False):n=e.stat(follow_symlinks=False).st_size;size+=n;largest.append((n,e.path))
    # Capture directories created by this revision are outside O.
    folders=list((R/'reports').glob('v66-*'))+list((R/'reports').glob('dxt-v64-v66exact365-*'))+list((R/'reports').glob('dxt-v64-v66exact100-*'))
    for folder in folders:
        for path in folder.rglob('*'):
            if path.is_file():n=path.stat().st_size;size+=n;largest.append((n,str(path)))
    sources=['v66_common.py','boot_audit_v66.py','disk_delta_v66.py','repair_fat_v66.py','run_private_v66.py','capture_stage_v66.py','bios_readonly_v66.py','seven_decisions_v66.py','arithmetic365_v66.py','measure365_v66.py','context365_v66.py','bind_release_cpu_v66.py','run_control_v66.py','differential365_v66.py','fat_owners_v66.py','compare_private_files_v66.py','run_reboot_control_v66.py','imports365_v66.py']
    sources+=['arithmetic100_v66.py','context100_v66.py','measure100_v66.py']
    index=O/'session-sources.json'
    if index.exists():sources+=read(index)['paths']
    for path in sorted(set([R/name for name in sources]+list(R.glob('v66-*.log')))):
        if path.exists():n=path.stat().st_size;size+=n;largest.append((n,str(path)))
    previous=read(O/'storage.json') if (O/'storage.json').exists() else {};samples=previous.get('samples',[]);samples.append(dict(epoch=time.time(),free_bytes=free,new_logical_bytes=size))
    peak=max([size]+[r['new_logical_bytes'] for r in samples])
    private_bound=PRIVATE.stat().st_size if PRIVATE.exists() else 0
    result=dict(samples=samples,free_bytes=free,new_logical_bytes=size,peak_logical_bytes=peak,conservative_peak_bound_bytes=peak+(64<<20),private_allocation_growth_upper_bound_bytes=private_bound,total_growth_upper_bound_bytes=peak+(64<<20)+private_bound,temporary_bound_reason='One owned32MiB capture at a time plus64MiB overlap allowance. Initial NTFS allocation of reused RAW was not sampled; additionally reserve its entire unchanged logical length as a conservative possible allocation-growth bound, not as observed growth.',elapsed_seconds=time.time()-session['start_epoch'],largest=[dict(path=p,bytes=n) for n,p in sorted(largest,reverse=True)[:12]])
    save('storage.json',result)
    if free-extra<session['reserve_bytes'] or size+extra+private_bound>session['growth_limit_bytes'] or large and free<session['capture_threshold_bytes']:raise RuntimeError('Storage policy: defer growing task; continue existing low-storage analysis')
    return result
initialize()
