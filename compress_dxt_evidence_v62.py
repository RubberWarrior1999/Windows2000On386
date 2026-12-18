"""Compress only this turn's private ROM RAM captures; verify identical content."""
import ctypes as C,ctypes.wintypes as W,hashlib,msvcrt
from contracts_v61 import put
from active_helpers_v58 import R

def main():
    kernel=C.WinDLL('kernel32',use_last_error=True);kernel.DeviceIoControl.argtypes=[W.HANDLE,W.DWORD,C.c_void_p,W.DWORD,C.c_void_p,W.DWORD,C.POINTER(W.DWORD),C.c_void_p];kernel.DeviceIoControl.restype=W.BOOL;rows=[]
    paths=sorted(set((R/'reports').glob('win2000-v61-dxt-user-*/guest-ram.bin'))|set((R/'reports').glob('win2000-v61-permutation-*/guest-ram.bin'))|set((R/'reports').glob('v61-dxt-windows-frequency-am386-r1/guest-ram.bin')))
    for p in paths:
        assert p.resolve().is_relative_to((R/'reports').resolve()) and p.name=='guest-ram.bin'
        with p.open('r+b') as f:
            before=hashlib.file_digest(f,'sha256').hexdigest();mode=W.WORD(1);count=W.DWORD()
            if not kernel.DeviceIoControl(W.HANDLE(msvcrt.get_osfhandle(f.fileno())),0x9c040,C.byref(mode),2,None,0,C.byref(count),None):raise C.WinError(C.get_last_error())
            f.seek(0);after=hashlib.file_digest(f,'sha256').hexdigest();assert before==after
        rows.append(dict(path=str(p),sha256=after,bytes=p.stat().st_size,content_unchanged=True,NTFS_compressed=True))
    put('DXTMSFT/evidence-compression.json',dict(rows=rows,strict_artifacts_modified=False,ISO_modified=False));print('Compressed',len(rows),'owned captures with unchanged SHA-256',flush=True)

if __name__=='__main__':main()
