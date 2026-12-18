"""Add SHA identities after a private VM has stopped, without changing its disk."""
import ctypes as C,hashlib,json,msvcrt,os,sys
from ctypes import wintypes as W
from investigate_boot_v58 import OUT

def sha(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def main(label):
    assert label in ['checkpoint-load-child','checkpoint-child-drive','control-combined-serial','dx2-chs-extended-sp3g','checkpoint-applications']
    folder=OUT/'windows'/label;result_path=folder/'result.json';plan_path=folder/'plan.json'
    result=json.loads(result_path.read_text());assert result.get('stopped_snapshot')
    path=(folder/'vm/disk.img').resolve();assert path.is_relative_to((OUT/'windows').resolve())
    k=C.WinDLL('kernel32',use_last_error=True);k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE]
    handle=k.CreateFileW(str(path),0x80000000,1,None,3,0,None)
    if handle in (None,C.c_void_p(-1).value):raise OSError(C.get_last_error(),'Disk has a writer or cannot be protected from new writers')
    try:fd=msvcrt.open_osfhandle(handle,os.O_RDONLY|os.O_BINARY)
    except BaseException:k.CloseHandle(handle);raise
    with os.fdopen(fd,'rb') as f:
        digest=hashlib.file_digest(f,'sha256').hexdigest();size=os.fstat(f.fileno()).st_size
    config=[p for p in (folder/'vm').rglob('*') if p.is_file() and p.suffix in ['.cfg','.nvr']]
    report=dict(status='CLOSED_IMAGE_HASHED_WITH_WRITERS_EXCLUDED',disk_path=str(path),disk_SHA256=digest,disk_bytes=size,result_SHA256=sha(result_path),plan_SHA256=sha(plan_path),configuration={p.relative_to(folder).as_posix():sha(p) for p in config},disk_modified=False,protected_checkpoint=False,production_approved=False)
    target=folder/'final-image-identity.json';assert not target.exists();target.write_text(json.dumps(report,indent=2));print(label,digest,flush=True)

if __name__=='__main__':main(sys.argv[1])
