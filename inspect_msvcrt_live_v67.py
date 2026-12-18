"""Inspect this exact existing VM and retain a published checkpoint if ready."""
import ctypes as C
from ctypes import wintypes as W
import json,struct,time,sys
from v67_common import *
from run_msvcrt_v67 import LiveMemory,find_owner,capture,HistoricalReader,probe

def main():
    case=OUT/'original-boot/run01';owner=json.loads((case/'owner.json').read_text());build=json.loads((case/'build.json').read_text());r=HistoricalReader();k=C.WinDLL('kernel32');k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE];k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];h=k.OpenProcess(0x100c10,False,owner['pid']);assert h and k.WaitForSingleObject(h,0)==258
    try:
        base=r.base(h);regions=[v for v in probe.regions(h) if v.Type==0x20000 and v.Protect==4 and (32<<20)<=v.RegionSize<=(32<<20)+4096];assert len(regions)==1;pointer=regions[0].BaseAddress;cr3=r.value(h,base,'cr3','<I');p=find_owner(h,pointer,cr3,build);result=dict(unix=time.time(),VM_pid=owner['pid'],VM_running=True,owned_consumer=p)
        if p:
            m=LiveMemory(h,pointer,p['CR3']);result['phase']=list(struct.unpack('<16I',m.read(build['phase_VA'],64)));result['ready']=list(struct.unpack('<4I',m.read(build['ready_VA'],16)))
            if '--no-capture' not in sys.argv and result['ready'][0]==build['readiness_magic'] and result['ready'][3]==1:
                files=[x for x in case.glob('checkpoint-*.json') if x.stem.split('-')[-1].isdigit()];n=max([int(x.stem.split('-')[-1]) for x in files]+[0])+1;capture(h,r,base,p,build,case,n);result['checkpoint_captured']=n
        (case/f'live-state-{int(time.time())}.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)
    finally:k.CloseHandle(h)

if __name__=='__main__':main()
