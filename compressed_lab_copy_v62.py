"""NTFS-compressed independent lab copy, source read-locked and hash-checked."""
import ctypes as C,ctypes.wintypes as W,hashlib,msvcrt,os,shutil
from pathlib import Path

def compressed_copy(source,target,reserve=512<<20):
    source=Path(source).resolve();target=Path(target).resolve();assert source!=target and not target.exists()
    root=Path(__file__).resolve().parent/'reports/atomic-contracts-v61/DXTMSFT/windows-frequency'
    assert target.is_relative_to(root.resolve()),'Only this experiment may receive compressed copies'
    assert shutil.disk_usage(target.parent).free>reserve+(512<<20),'Insufficient workspace space even for compressed lab'
    kernel=C.WinDLL('kernel32',use_last_error=True)
    kernel.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];kernel.CreateFileW.restype=W.HANDLE
    kernel.DeviceIoControl.argtypes=[W.HANDLE,W.DWORD,C.c_void_p,W.DWORD,C.c_void_p,W.DWORD,C.POINTER(W.DWORD),C.c_void_p];kernel.DeviceIoControl.restype=W.BOOL
    h=kernel.CreateFileW(str(source),0x80000000,1,None,3,0,None)
    if h==W.HANDLE(-1).value:raise C.WinError(C.get_last_error())
    fd=msvcrt.open_osfhandle(h,os.O_RDONLY|os.O_BINARY);count=0
    try:
        with os.fdopen(fd,'rb') as src:
            before=hashlib.file_digest(src,'sha256').hexdigest();src.seek(0)
            with target.open('x+b') as dst:
                mode=W.WORD(1);returned=W.DWORD();handle=W.HANDLE(msvcrt.get_osfhandle(dst.fileno()))
                if not kernel.DeviceIoControl(handle,0x9c040,C.byref(mode),2,None,0,C.byref(returned),None):raise C.WinError(C.get_last_error())
                while True:
                    block=src.read(8<<20)
                    if not block:break
                    if shutil.disk_usage(target.parent).free<reserve:raise OSError('Configured free-space reserve reached; no reference was modified')
                    dst.write(block);count+=len(block)
                    if count%(64<<20)==0:dst.flush();os.fsync(dst.fileno());print('Compressed lab copy',count,'logical bytes',flush=True)
                dst.flush();os.fsync(dst.fileno())
            with target.open('rb') as check:after=hashlib.file_digest(check,'sha256').hexdigest()
            assert after==before,'Compressed copy content mismatch'
        kernel.GetFileAttributesW.argtypes=[W.LPCWSTR];kernel.GetFileAttributesW.restype=W.DWORD
        assert kernel.GetFileAttributesW(str(target))&0x800,'NTFS compression attribute missing'
        print('Compressed copy verified',count,before,flush=True);return before
    except BaseException:
        # Only this call's exclusive-create partial output, never the source.
        if target.exists():assert target.is_relative_to(root.resolve());target.unlink()
        raise
