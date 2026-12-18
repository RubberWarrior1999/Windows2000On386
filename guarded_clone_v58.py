"""Fail closed while cloning if host space falls below the validation reserve."""
import ctypes as C,hashlib,msvcrt,os,shutil,json
from ctypes import wintypes as W
from pathlib import Path
def copy(source,target,reserve=2<<30,reuse_from=None):
    source,target=Path(source).resolve(),Path(target).resolve()
    if source==target or target.exists():raise ValueError('New independent clone required')
    if shutil.disk_usage(target.parent).free<(0 if reuse_from else source.stat().st_size)+reserve:raise OSError('HOST_STORAGE_BUDGET before clone')
    k=C.WinDLL('kernel32',use_last_error=True);k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE]
    handle=k.CreateFileW(str(source),0x80000000,1,None,3,0,None)
    if handle in (None,C.c_void_p(-1).value):raise OSError(C.get_last_error(),'Source is not read-only shareable')
    try:fd=msvcrt.open_osfhandle(handle,os.O_RDONLY|os.O_BINARY)
    except BaseException:k.CloseHandle(handle);raise
    created=False;h=hashlib.sha256();reused=False;source_file=os.fdopen(fd,'rb')
    try:
        if reuse_from:
            donor=Path(reuse_from).resolve();windows=Path(__file__).resolve().parent/'reports/performance-v58/windows';assert target.parent.parent.parent==windows
            assert donor.parent.parent.parent==windows and windows.name=='windows' and donor.name=='disk.img' and donor.parent.name=='vm'
            evidence=donor.parent.parent/'disposable-disk-evidence.json';r=json.loads(evidence.read_text());assert Path(r['disk_path']).resolve()==donor and not r['protected_checkpoint'] and not r['ISO'] and not r['strict_reference']
            assert donor.stat().st_size==source.stat().st_size==r['disk_bytes']
            check=k.CreateFileW(str(donor),0x80000000,0,None,3,0,None)
            if check in (None,C.c_void_p(-1).value):raise OSError(C.get_last_error(),'Donor is still in use')
            k.CloseHandle(check)
            old=hashlib.sha256()
            with donor.open('rb') as d:
                for b in iter(lambda:d.read(8<<20),b''):old.update(b)
            assert old.hexdigest()==r['disk_sha256'],'Donor changed after archival'
            donor.rename(target);reused=True
            (evidence.parent/'disposable-disk-reuse.json').write_text(json.dumps(dict(old_disk_SHA256=r['disk_sha256'],new_path=str(target),purpose='Reuse host allocation for a new independent byte-exact copy; no checkpoint changed'),indent=2))
        with source_file as f,target.open('r+b' if reused else 'xb') as g:
            created=True
            while True:
                if shutil.disk_usage(target.parent).free<reserve+(8<<20):raise OSError('HOST_STORAGE_BUDGET during clone; incomplete output cannot be booted')
                block=f.read(8<<20)
                if not block:break
                g.write(block);h.update(block)
            g.flush();os.fsync(g.fileno())
        with target.open('rb') as verify:assert hashlib.file_digest(verify,'sha256').hexdigest()==h.hexdigest(),'Clone readback differs'
        return h.hexdigest()
    except BaseException:
        if created and target.is_file() and not reused:target.unlink()
        if reused:(target.parent/'INVALID-INCOMPLETE-COPY.txt').write_text('Not a bootable certified clone. Copy did not complete. Source checkpoint remains intact.\n')
        raise
    finally:
        source_file.close()
