"""Close only the exact registered historical private VM; preserve the disk."""
import ctypes as C
from ctypes import wintypes as W
import json,sys,time
from pathlib import Path
from run_original_boot_v66 import HistoricalReader,graceful_close
from storage_budget_v66 import OUT

def main(number,reason):
 case=OUT/'original-boot'/f'run{number:02d}';owner=json.loads((case/'owner.json').read_text());assert not (case/'result.json').exists();r=HistoricalReader();k=C.WinDLL('kernel32',use_last_error=True);u=C.WinDLL('user32',use_last_error=True)
 k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE];k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];k.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)];u.OpenDesktopW.argtypes=[W.LPCWSTR,W.DWORD,W.BOOL,W.DWORD];u.OpenDesktopW.restype=W.HANDLE;u.CloseDesktop.argtypes=[W.HANDLE]
 h=k.OpenProcess(0x100410,False,owner['pid']);assert h;desktop=None
 try:
  name=C.create_unicode_buffer(32768);n=W.DWORD(len(name));assert k.QueryFullProcessImageNameW(h,0,name,C.byref(n)) and Path(name.value).resolve()==r.exe.resolve();desktop=u.OpenDesktopW(owner['desktop'],0,False,0xc7);assert desktop;result=graceful_close(desktop,owner['pid'],h,k);assert result['process_exited'];result.update(reason=reason,unix=time.time(),Windows_failure_claimed=False,native_clean_shutdown_certified=False);(case/'bounded-stop.json').write_text(json.dumps(result,indent=2));print('OWNED_HISTORICAL_VM_CLOSED',owner['pid'])
 finally:
  if desktop:u.CloseDesktop(desktop)
  k.CloseHandle(h)
if __name__=='__main__':main(int(sys.argv[1]),sys.argv[2])
