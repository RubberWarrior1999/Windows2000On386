"""Tiny read-only state of one exact v67 VM; no pause and no RAM dump."""
import ctypes as C
from ctypes import wintypes as W
import json,struct,sys,time
from v67_common import *
from run_msvcrt_v67 import LiveMemory,HistoricalReader,probe,kernel_binding,find_owner
from recover_windows_v57x import FAT16
from io_patterns_v66 import fnv

def main(number):
    case=OUT/'original-boot'/f'run{number:02d}';owner=json.loads((case/'owner.json').read_text());r=HistoricalReader();k=C.WinDLL('kernel32');k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE];h=k.OpenProcess(0x101410,False,owner['pid']);assert h
    try:
        base=r.base(h);regions=[v for v in probe.regions(h) if v.Type==0x20000 and v.Protect==4 and (32<<20)<=v.RegionSize<=(32<<20)+4096];assert len(regions)==1;cr3=r.value(h,base,'cr3','<I');m=LiveMemory(h,regions[0].BaseAddress,cr3);exports,anchor,expected=kernel_binding();actual=m.read(0x80400000+anchor,32);record=dict(unix=time.time(),VM_pid=owner['pid'],actual_CR3=hex(cr3),kernel_anchor_matches=actual==expected,kernel_anchor_actual=actual.hex(),kernel_anchor_expected=expected.hex(),bugcheck=list(struct.unpack('<5I',m.read(0x80400000+exports['KiBugCheckData'],20))),timer_period=m.d(0x80476064),processes=[])
        ep=m.d(0x80400000+exports['PsInitialSystemProcess']);first=ep;seen=set()
        while ep not in seen and len(seen)<128:
            seen.add(ep)
            if m.read(ep,1)==b'\x03':record['processes'].append(dict(name=m.read(ep+0x1fc,16).split(b'\0')[0].decode(errors='replace'),pid=m.d(ep+0x9c),CR3=hex(m.d(ep+0x18))))
            ep=m.d(ep+0xa0)-0xa0
        build_path=case/'build.json'
        if build_path.exists():
            build=json.loads(build_path.read_text())
            found=find_owner(h,regions[0].BaseAddress,cr3,build)
            if found:
                cm=LiveMemory(h,regions[0].BaseAddress,found['CR3']);progress=dict(scope='Read-only unpaused mutable progress; not a coherent checkpoint or admission',pid=found['pid'])
                # Exact installed KERNEL32 GetTickCount RVA EE12: load the
                # shared low tick, MUL its multiplier, SHRD by24, return EAX.
                try:
                    tick,multiplier=struct.unpack('<2I',cm.read(0x7ffe0000,8))
                    progress['shared_GetTickCount_ms']=((tick*multiplier)>>24)&0xffffffff
                except ValueError:progress['shared_GetTickCount_ms']='nonresident; not paged in by this read-only observer'
                for key,field,count in [('phase','phase_VA',16),('ready','ready_VA',4),('stress_row0','stress_rows_VA',32)]:
                    if field in build:
                        try:progress[key]=list(struct.unpack('<'+str(count)+'I',cm.read(build[field],count*4)))
                        except ValueError:progress[key]='nonresident'
                record['consumer_progress']=progress
        (case/f'boot-inspection-{int(time.time())}.json').write_text(json.dumps(record,indent=2));print(json.dumps(record),flush=True)
    finally:k.CloseHandle(h)
    fs=FAT16(WORK/'disk.img')
    try:
        logs=[]
        for p in sorted(fs.files):
            if p.startswith('/B67L') and p.endswith('.BIN'):
                raw=fs.content(p);logs.append(dict(path=p,words=list(struct.unpack('<32I',raw)) if len(raw)==128 else [],checksum_valid=len(raw)==128 and fnv(raw[:124])==struct.unpack_from('<I',raw,124)[0]))
        print('LAUNCH_LOGS',json.dumps(logs),flush=True)
    finally:fs.close()

if __name__=='__main__':main(int(sys.argv[1]))
