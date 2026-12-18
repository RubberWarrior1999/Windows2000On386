"""Guarded keyboard-ring input to this task's private BIOS setup only."""
import argparse,ctypes as C,hashlib,json,struct,time
from ctypes import wintypes as W
from perf_storage_v59 import R,OUT,sha
from recover_windows_v57x import NT4
import device_text_v58 as video

def main():
    ap=argparse.ArgumentParser();ap.add_argument('pid',type=int);ap.add_argument('case');ap.add_argument('expect');ap.add_argument('key',type=lambda x:int(x,16));a=ap.parse_args()
    assert all(c.isalnum() or c=='-' for c in a.case) and 'setup' in a.case and 0<=a.key<=65535
    case=OUT/'windows'/a.case;assert (case/'plan.json').exists() and not (case/'result.json').exists()
    k=C.WinDLL('kernel32',use_last_error=True);k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE]
    h=k.OpenProcess(0x1fffff,False,a.pid);assert h,C.get_last_error()
    nt=C.WinDLL('ntdll');nt.NtSuspendProcess.argtypes=[W.HANDLE];nt.NtSuspendProcess.restype=C.c_long;nt.NtResumeProcess.argtypes=[W.HANDLE];nt.NtResumeProcess.restype=C.c_long
    assert nt.NtSuspendProcess(h)==0
    try:
        assert sha(NT4/'emulator52/86Box.exe')=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
        records=video.capture(h);lines=[x for r in records for p in r['text_planes'] for x in p['lines']];assert any(a.expect in line for line in lines),'Expected BIOS screen not present'
        regions=list(video.probe.regions(h));images=[]
        for base in {r.AllocationBase for r in regions if r.Type==0x1000000}:
            try:
                header=video.probe.read(h,base,4096);offset=int.from_bytes(header[60:64],'little')
                if header[:2]==b'MZ' and offset<3500 and struct.unpack_from('<I',header,offset+8)[0]==0x68fd7ef9:images.append(base)
            except (OSError,struct.error):pass
        assert len(images)==1;cpu=video.probe.read(h,images[0]+0x419d0c0,416);pc=struct.unpack_from('<I',cpu,0x44)[0];cs=struct.unpack_from('<I',cpu,0xfc)[0];cr0=struct.unpack_from('<I',cpu,0x18c)[0]
        assert cs==0xf0000 and 0xe850<=pc<=0xe89f and not cr0&1,'Not stopped in the real-mode BIOS keyboard routine'
        ram=[r for r in regions if r.Type==0x20000 and r.Protect==4 and 128<<20<=r.RegionSize<=(128<<20)+4096];assert len(ram)==1;base=ram[0].BaseAddress
        bda=video.probe.read(h,base+0x400,256);head,tail=struct.unpack_from('<HH',bda,0x1a);start,end=struct.unpack_from('<HH',bda,0x80);assert (start,end)==(0x1e,0x3e) and head==tail and start<=tail<end and not tail%2
        nxt=tail+2 if tail+2<end else start;writes=[(0x400+tail,struct.pack('<H',a.key)),(0x41c,struct.pack('<H',nxt))]
        record=dict(pid=a.pid,case=a.case,kind='PRIVATE_BIOS_INPUT',expected_screen=a.expect,screen=lines,key=hex(a.key),PC=hex(pc),CS_base=hex(cs),CR0=hex(cr0),BDA_before_SHA256=hashlib.sha256(bda).hexdigest(),writes=[dict(physical=hex(x),bytes=y.hex()) for x,y in writes],code_modified=False,Windows_memory_modified=False,GUI_activated=False)
        receipt=case/('BIOS-input-'+str(time.time_ns())+'.json');receipt.write_text(json.dumps(dict(record,status='PREPARED'),indent=2))
        k.WriteProcessMemory.argtypes=[W.HANDLE,C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t)]
        for address,raw in writes:
            buf=C.create_string_buffer(raw);done=C.c_size_t();assert k.WriteProcessMemory(h,base+address,buf,len(raw),C.byref(done)) and done.value==len(raw);assert video.probe.read(h,base+address,len(raw))==raw
        receipt.write_text(json.dumps(dict(record,status='WRITTEN_AND_READBACK_VERIFIED'),indent=2));print(json.dumps(record),flush=True)
    finally:assert nt.NtResumeProcess(h)==0;k.CloseHandle(h)

if __name__=='__main__':main()
