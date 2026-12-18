"""Freeze only the identified private child to timestamp disk identity changes."""
import ctypes as C,gzip,hashlib,json,sys,time
from ctypes import wintypes as W
from pathlib import Path
from perf_storage_v59 import R,OUT,sha
from recover_windows_v57x import NT4,FAT16,summary
import device_text_v58 as video

def main(pid,label):
    assert label and all(c.isalnum() or c=='-' for c in label);case=OUT/'windows/am386-sfc-trace-long';dest=case/'observations'/label;dest.mkdir(parents=True,exist_ok=False)
    k=C.WinDLL('kernel32',use_last_error=True);k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE];h=k.OpenProcess(0xc10,False,pid);assert h,C.get_last_error()
    nt=C.WinDLL('ntdll');nt.NtSuspendProcess.argtypes=[W.HANDLE];nt.NtSuspendProcess.restype=C.c_long;nt.NtResumeProcess.argtypes=[W.HANDLE];nt.NtResumeProcess.restype=C.c_long
    started=time.time();ram=None;pagefile=None
    try:
        k.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)];name=C.create_unicode_buffer(32768);n=W.DWORD(len(name));assert k.QueryFullProcessImageNameW(h,0,name,C.byref(n));assert Path(name.value).resolve()==(NT4/'emulator52/86Box.exe').resolve();assert sha(name.value)=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
        assert nt.NtSuspendProcess(h)==0
        try:
            fs=FAT16(case/'vm/disk.img')
            try:
                files={p:hashlib.sha256(fs.content(p)).hexdigest() for p in ['/WINNT.1/SYSTEM32/NTOSKRNL.EXE','/WINNT.1/SYSTEM32/SFC.DLL']}
                changed=files['/WINNT.1/SYSTEM32/NTOSKRNL.EXE']!='edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e'
                if changed:
                    regs=[r for r in video.probe.regions(h) if r.Type==0x20000 and r.Protect==4 and (32<<20)<=r.RegionSize<=(32<<20)+4096];assert len(regs)==1;base=regs[0].BaseAddress;ram=b''.join(video.probe.read(h,base+i,1<<20) for i in range(0,32<<20,1<<20));pagefile=fs.content('/PAGEFILE.SYS')
            finally:fs.close()
        finally:assert nt.NtResumeProcess(h)==0
    finally:k.CloseHandle(h)
    report=dict(pid=pid,host_unix_start=started,host_unix_end=time.time(),files=files,kernel_changed=changed,process_resumed=True,scope='Read while the identified child is suspended; host buffered I/O may not be fully flushed. Interim evidence only, to be corroborated against the final closed-disk capture.')
    if changed:
        (dest/'guest-ram.bin').write_bytes(ram)
        with gzip.open(dest/'PAGEFILE.SYS.gz','xb',compresslevel=1) as f:f.write(pagefile)
        result=summary(ram);result.update(stopped_snapshot=True,resumed_immediately_after_capture=True);(dest/'result.json').write_text(json.dumps(result,indent=2));report.update(RAM_SHA256=sha(dest/'guest-ram.bin'),PAGEFILE_SHA256=hashlib.sha256(pagefile).hexdigest())
    (dest/'observation.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))

if __name__=='__main__':main(int(sys.argv[1]),sys.argv[2])
