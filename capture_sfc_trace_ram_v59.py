"""One coherent RAM read of the exact private child, immediately resumed."""
import ctypes as C,json,sys
from ctypes import wintypes as W
from pathlib import Path
from perf_storage_v59 import OUT,sha
from recover_windows_v57x import NT4,summary
import device_text_v58 as video

def main(pid):
    dest=OUT/'persistence/trace-intermediate';dest.mkdir(exist_ok=False)
    k=C.WinDLL('kernel32',use_last_error=True);k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE]
    h=k.OpenProcess(0xc10,False,pid);assert h,C.get_last_error()
    nt=C.WinDLL('ntdll');nt.NtSuspendProcess.argtypes=[W.HANDLE];nt.NtSuspendProcess.restype=C.c_long;nt.NtResumeProcess.argtypes=[W.HANDLE];nt.NtResumeProcess.restype=C.c_long
    try:
        k.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)];name=C.create_unicode_buffer(32768);size=W.DWORD(len(name));assert k.QueryFullProcessImageNameW(h,0,name,C.byref(size))
        assert Path(name.value).resolve()==(NT4/'emulator52/86Box.exe').resolve();assert sha(name.value)=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
        assert nt.NtSuspendProcess(h)==0
        try:
            regions=[r for r in video.probe.regions(h) if r.Type==0x20000 and r.Protect==4 and (32<<20)<=r.RegionSize<=(32<<20)+4096];assert len(regions)==1
            base=regions[0].BaseAddress;ram=b''.join(video.probe.read(h,base+i,1<<20) for i in range(0,32<<20,1<<20))
        finally:assert nt.NtResumeProcess(h)==0
    finally:k.CloseHandle(h)
    (dest/'guest-ram.bin').write_bytes(ram);result=summary(ram);result.update(pid=pid,stopped_snapshot=True,resumed_immediately_after_capture=True,RAM_SHA256=sha(dest/'guest-ram.bin'));(dest/'result.json').write_text(json.dumps(result,indent=2));print('Coherent intermediate capture, child resumed',pid)

if __name__=='__main__':main(int(sys.argv[1]))
