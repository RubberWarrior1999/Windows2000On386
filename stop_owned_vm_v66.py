"""Close only a source-qualified, recorded private VM after a bounded diagnostic."""
import ctypes as C
from ctypes import wintypes as W
import json,re,sys,time
from pathlib import Path
from storage_budget_v66 import OUT
from observer_callers_reader_perf_v64 import Reader
from perf_storage_v59 import sha
from run_storage_integrity_v66 import graceful_close


def main(experiment,number,reason):
    assert re.fullmatch(r'io-persistence-r[567]|msvcrt-integration-r5|cpu-smoke-(dx2|dx4|am5x86-133|am5x86-160)',experiment)
    assert 1<=number<=9;case=OUT/experiment/f'run{number:02d}'
    assert not (case/'result.json').exists()
    owner=json.loads((case/'owner.json').read_text());plan=json.loads((case/'plan.json').read_text());reader=Reader()
    assert sha(reader.exe)==plan['emulator_SHA256']
    k=C.WinDLL('kernel32',use_last_error=True);u=C.WinDLL('user32',use_last_error=True)
    k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE
    k.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)]
    k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];k.GetExitCodeProcess.argtypes=[W.HANDLE,C.POINTER(W.DWORD)]
    k.CloseHandle.argtypes=[W.HANDLE]
    u.OpenDesktopW.argtypes=[W.LPCWSTR,W.DWORD,W.BOOL,W.DWORD];u.OpenDesktopW.restype=W.HANDLE;u.CloseDesktop.argtypes=[W.HANDLE]
    handle=k.OpenProcess(0x100410,False,owner['pid']);assert handle,C.get_last_error()
    desktop=None
    try:
        name=C.create_unicode_buffer(32768);size=W.DWORD(len(name))
        assert k.QueryFullProcessImageNameW(handle,0,name,C.byref(size)) and Path(name.value).resolve()==reader.exe.resolve()
        desktop=u.OpenDesktopW(owner['desktop'],0,False,0xc7);assert desktop,C.get_last_error()
        result=graceful_close(desktop,owner['pid'],handle,k);assert result['process_exited']
        result.update(reason=reason,unix=time.time(),Windows_failure_claimed=False,Windows_clean_shutdown_certified=False)
        (case/'bounded-stop.json').write_text(json.dumps(result,indent=2));print('OWNED_VM_CLOSED',owner['pid'],flush=True)
    finally:
        if desktop:u.CloseDesktop(desktop)
        k.CloseHandle(handle)


if __name__=='__main__':main(sys.argv[1],int(sys.argv[2]),sys.argv[3])
