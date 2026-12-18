"""User-requested Windows 2000 media cleanup, preserving the chosen checkpoint.

Only image files under this project are candidates. Every removal is individually
hashed and journaled while an exclusive handle excludes any active emulator.
"""
import ctypes as C,hashlib,json,msvcrt,os,shutil,subprocess,sys,time
from ctypes import wintypes as W
from pathlib import Path
from perf_storage_v59 import R,OUT,sha
KEEP=R/'reports/performance-v58/protected-am386-explorer/disk.img'
ISO=R.parent/'Windows 2000 - 386 installer v43 experimental.iso'
EXPECTED='832ec9db058ea049ccbea594c7442a6104cdfeceb21ff6b6bfec23d05f581d88'
SUFFIXES=['.iso','.img','.vhd','.vhdx','.vdi','.qcow2','.hdd']

def paths():
    args=['rg','--files']
    for suffix in SUFFIXES:args+=['-g','*'+suffix]
    p=subprocess.run(args,cwd=R,capture_output=True,text=True,check=True,creationflags=0x08000000)
    return sorted((R/x).resolve() for x in p.stdout.splitlines())

def main(retire_incomplete=False):
    stage=OUT/'cleanup';stage.mkdir(exist_ok=True);assert sha(KEEP)==EXPECTED
    assert sha(ISO)=='b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e'
    media=paths();plan=dict(scope='Windows 2000 project only; no other project media',user_choice='Keep latest FUNCTIONAL Am386 checkpoint, not most recently created unvalidated disk',keep_disk=str(KEEP),keep_disk_SHA256=EXPECTED,keep_ISO=str(ISO),ISO_SHA256=sha(ISO),candidates=[dict(path=str(p),bytes=p.stat().st_size) for p in media if p!=KEEP.resolve()],active_images_deferred=True,reference_binaries_sources_reports_untouched=True)
    plan_path=stage/'plan.json'
    if not plan_path.exists():plan_path.write_text(json.dumps(plan,indent=2))
    k=C.WinDLL('kernel32',use_last_error=True);k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE];k.SetFileInformationByHandle.argtypes=[W.HANDLE,C.c_int,C.c_void_p,W.DWORD]
    journal=stage/'removals.jsonl';removed=[];deferred=[];before=shutil.disk_usage(R).free
    with journal.open('a',encoding='utf-8') as log:
        for path in media:
            assert path.is_relative_to(R.resolve()) and path.suffix.lower() in SUFFIXES and path.is_file()
            if path==KEEP.resolve() or os.path.samefile(path,KEEP):continue
            pin=path.parent.parent/'PINNED-PERSISTENCE.json'
            if pin.exists():
                deferred.append(dict(path=str(path),reason='Explicit user preservation for kernel persistence investigation',pin=str(pin)));continue
            # This ongoing v59 run is always excluded until its result closes.
            if path.is_relative_to((OUT/'windows').resolve()):
                case=path.parent.parent;result=case/'result.json'
                if not retire_incomplete and (not result.exists() or not json.loads(result.read_text()).get('stopped_snapshot')):
                    deferred.append(dict(path=str(path),reason='Current experiment not closed'));continue
            h=k.CreateFileW(str(path),0x80010000,0,None,3,0,None)
            if h in [None,C.c_void_p(-1).value]:deferred.append(dict(path=str(path),reason='Exclusive handle unavailable; possibly active',winerror=C.get_last_error()));continue
            try:fd=msvcrt.open_osfhandle(h,os.O_RDONLY|os.O_BINARY)
            except BaseException:k.CloseHandle(h);raise
            with os.fdopen(fd,'rb') as f:
                digest=hashlib.file_digest(f,'sha256').hexdigest();length=os.fstat(f.fileno()).st_size
                row=dict(path=str(path),SHA256=digest,bytes=length,scope_checked=True,exclusive_handle=True,phase='VERIFIED_BEFORE_REMOVAL',recovery='Latest functional Am386 checkpoint retained; old mutable guest state is discarded unless a separate CAS/recovery manifest is recorded',timestamp=time.time())
                row['retire_incomplete_explicit']=retire_incomplete
                receipts=[p for p in [path.parent.parent/'deduplicated-storage-v59.json',path.parent.parent/'plan.json',path.parent.parent/'result.json'] if p.exists()]
                row['related_evidence']=[dict(path=str(p),SHA256=sha(p)) for p in receipts];log.write(json.dumps(row)+'\n');log.flush();os.fsync(log.fileno())
                # The user explicitly superseded preservation of old disks,
                # including the older read-only v47/v57 checkpoints.
                path.chmod(0o666);delete=W.BOOL(True)
                if not k.SetFileInformationByHandle(h,4,C.byref(delete),C.sizeof(delete)):
                    deferred.append(dict(path=str(path),reason='Deletion failed; retained',winerror=C.get_last_error()));continue
            assert not path.exists();row['phase']='REMOVED';log.write(json.dumps(row)+'\n');log.flush();os.fsync(log.fileno());removed.append(row);print('REMOVED',path.relative_to(R),length,flush=True)
    remaining=[str(p) for p in paths()];report=dict(removed_this_pass=len(removed),logical_bytes_removed=sum(x['bytes'] for x in removed),free_before=before,free_after=shutil.disk_usage(R).free,free_delta_not_exclusive_to_this_task=True,deferred=deferred,remaining_images=remaining,keep_disk_SHA256=sha(KEEP),keep_ISO_SHA256=sha(ISO),other_projects_modified=False)
    assert report['keep_disk_SHA256']==EXPECTED
    target=stage/('pass-'+str(time.time_ns())+'.json');target.write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2),flush=True)

if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser()
    parser.add_argument('--retire-incomplete',action='store_true',help='Explicitly retire abandoned preparations without a completed result; exclusive file access is still mandatory.')
    main(parser.parse_args().retire_incomplete)
