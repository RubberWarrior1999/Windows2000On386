"""Coherent compressed RAM from our exact private emulator, no GUI or writes."""
import argparse,ctypes as C,ctypes.wintypes as W,gzip,struct
from v66_common import *
import direct_386_backend as D
from prepare_movzx_windows_v47 import FAT16,NT4
import sys
sys.path.insert(0,str(NT4));import probe_private_guest_v14 as probe
def main():
    p=argparse.ArgumentParser();p.add_argument('--pid',type=int,required=True);p.add_argument('--tag',required=True);a=p.parse_args();assert a.tag.replace('-','').isalnum();storage(extra=40<<20,large=True)
    kernel=C.WinDLL('kernel32',use_last_error=True);kernel.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];kernel.OpenProcess.restype=W.HANDLE;kernel.CloseHandle.argtypes=[W.HANDLE];handle=kernel.OpenProcess(0x410|0x800,False,a.pid);assert handle
    psapi=C.WinDLL('psapi');psapi.GetModuleFileNameExW.argtypes=[W.HANDLE,W.HMODULE,W.LPWSTR,W.DWORD];buffer=C.create_unicode_buffer(32768);assert psapi.GetModuleFileNameExW(handle,None,buffer,len(buffer));assert Path(buffer.value).resolve()==(NT4/'emulator52/86Box.exe').resolve()
    nt=C.WinDLL('ntdll');nt.NtSuspendProcess.argtypes=[W.HANDLE];nt.NtResumeProcess.argtypes=[W.HANDLE];paused=False
    try:
        assert nt.NtSuspendProcess(handle)==0;paused=True;size=32<<20;regions=[r for r in probe.regions(handle) if r.Type==0x20000 and r.Protect==4 and size<=r.RegionSize<=size+4096];assert len(regions)==1;ram=b''.join(probe.read(handle,regions[0].BaseAddress+n,min(1<<20,size-n)) for n in range(0,size,1<<20))
    finally:
        if paused:assert nt.NtResumeProcess(handle)==0
        kernel.CloseHandle(handle)
    folder=O/'boot'/a.tag;folder.mkdir(exist_ok=False)
    with gzip.open(folder/'guest-ram.bin.gz','xb',compresslevel=6) as f:f.write(ram)
    with gzip.open(folder/'guest-ram.bin.gz','rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()==hashlib.sha256(ram).hexdigest()
    fs=FAT16(PRIVATE)
    try:
        modules=[]
        for name in ['/NTLDR','/WINNT.1/SYSTEM32/NTOSKRNL.EXE','/WINNT.1/SYSTEM32/HAL.DLL','/WINNT.1/SYSTEM32/CONFIG/SYSTEM']:
            raw=fs.content(name);needle=raw[:128];hits=[];at=ram.find(needle)
            while at>=0:hits.append(at);at=ram.find(needle,at+1)
            modules.append(dict(file=name,sha256=hashlib.sha256(raw).hexdigest(),physical_header_hits=hits))
    finally:fs.close()
    pe_headers=[]
    for at in range(0,len(ram)-4096,4096):
        if ram[at:at+2]!=b'MZ':continue
        off=struct.unpack_from('<I',ram,at+60)[0]
        if off>3000 or ram[at+off:at+off+4]!=b'PE\0\0':continue
        pe_headers.append(dict(physical=at,preferred_base=hex(struct.unpack_from('<I',ram,at+off+52)[0]),size=struct.unpack_from('<I',ram,at+off+80)[0]))
    save('boot/'+a.tag+'/analysis.json',dict(PID=a.pid,ram_sha256=hashlib.sha256(ram).hexdigest(),compressed_bytes=(folder/'guest-ram.bin.gz').stat().st_size,modules=modules,PE_headers=pe_headers,scope='Read-only physical header presence; loaded bytes do not establish execution or process-list validity'))
    print('Stage capture',a.tag,modules,flush=True)
if __name__=='__main__':main()
