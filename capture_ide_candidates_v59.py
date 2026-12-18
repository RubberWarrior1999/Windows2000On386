"""Bounded diagnostic reads of candidate IDE headers in this task's private VM."""
import ctypes as C,json,re,struct,sys
from ctypes import wintypes as W
from pathlib import Path
from perf_storage_v59 import OUT,sha
from recover_windows_v57x import NT4
import device_text_v58 as video

def main(pid,label):
    assert label in ['dx2-4dps-observe-ports','dx2-4dps-observe-ports-r2']
    target=OUT/'windows'/label/'IDE-header-diagnostic.json';assert not target.exists()
    k=C.WinDLL('kernel32',use_last_error=True);k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE]
    h=k.OpenProcess(0xc10,False,pid);assert h,C.get_last_error()
    nt=C.WinDLL('ntdll');nt.NtSuspendProcess.argtypes=[W.HANDLE];nt.NtSuspendProcess.restype=C.c_long;nt.NtResumeProcess.argtypes=[W.HANDLE];nt.NtResumeProcess.restype=C.c_long
    try:
        k.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)];name=C.create_unicode_buffer(32768);size=W.DWORD(len(name));assert k.QueryFullProcessImageNameW(h,0,name,C.byref(size))
        assert Path(name.value).resolve()==(NT4/'emulator52/86Box.exe').resolve()
        assert sha(name.value)=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
        assert nt.NtSuspendProcess(h)==0
        try:
            rows=[];budget=0
            for region in video.probe.regions(h):
                if region.Type!=0x20000 or region.Protect!=4 or not 4096<=region.RegionSize<=16*2**20:continue
                budget+=region.RegionSize
                if budget>256*2**20:break
                try:b=video.probe.read(h,region.BaseAddress,region.RegionSize)
                except OSError:continue
                for m in re.finditer(rb'\xf0\x01\xf6\x03|\x70\x01\x76\x03',b):
                    start=m.start()-2
                    if start<0 or start+112>len(b) or (region.BaseAddress+start)%8:continue
                    raw=b[start:start+112];fields=list(struct.unpack_from('<6i',raw,8))
                    if fields[0] not in [0,1] or fields[3]!=1:continue
                    row=dict(address=hex(region.BaseAddress+start),header=raw.hex(),bit32_curdev_irq_inited_diag_ata=fields,drive_headers=[])
                    for p in struct.unpack_from('<QQ',raw,88):
                        try:row['drive_headers'].append(dict(pointer=hex(p),bytes=video.probe.read(h,p,168).hex()))
                        except OSError:row['drive_headers'].append(dict(pointer=hex(p),unavailable=True))
                    rows.append(row)
            target.write_text(json.dumps(dict(pid=pid,raw_candidates_only=True,guest_writes=False,candidates=rows),indent=2));print('IDE diagnostic headers',len(rows))
        finally:assert nt.NtResumeProcess(h)==0
    finally:k.CloseHandle(h)

if __name__=='__main__':main(int(sys.argv[1]),sys.argv[2])
