"""Read only a structurally identified SVGA device's VRAM, never GUI pixels."""
import ctypes as C,hashlib,json,re,struct,sys
from pathlib import Path
from investigate_boot_v58 import OUT
from recover_windows_v57x import NT4
sys.path.insert(0,str(NT4));import probe_private_guest_v14 as probe

def capture(handle):
    fields=json.loads((OUT/'instrumentation/layout.json').read_text())['fields'];regions=list(probe.regions(handle));images=[]
    for base in {r.AllocationBase for r in regions if r.Type==0x1000000}:
        try:
            h=probe.read(handle,base,4096);off=int.from_bytes(h[60:64],'little')
            if h[:2]==b'MZ' and off<3500 and struct.unpack_from('<I',h,off+8)[0]==0x68fd7ef9:images.append(base)
        except (OSError,struct.error):pass
    assert len(images)==1;exe=images[0];found=[];budget=0
    for region in regions:
        if region.Type!=0x20000 or region.Protect!=4 or not 4096<=region.RegionSize<=16*2**20:continue
        budget+=region.RegionSize
        if budget>256*2**20:break
        try:data=probe.read(handle,region.BaseAddress,region.RegionSize)
        except OSError:continue
        for match in re.finditer(b'\x00\x00\x0a\x00|\x00\x00\x0b\x00|\x00\x80\x0b\x00',data):
            offset=match.start()-fields['map_base'];svga=region.BaseAddress+offset
            if offset<0 or offset+fields['vram']+8>len(data):continue
            q=lambda key:struct.unpack_from('<Q',data,offset+fields[key])[0]
            d=lambda key:struct.unpack_from('<I',data,offset+fields[key])[0]
            if q('map_priv')!=svga or not exe+0x1000<=q('map_read_b')<exe+0x2500000:continue
            size=d('vram_max');vram=q('vram')
            if size not in [0x40000,0x80000,0x100000,0x200000,0x400000,0x800000] or d('vram_mask')!=size-1:continue
            if not any(r.Type==0x20000 and r.Protect==4 and r.BaseAddress<=vram and vram+min(size,0x20000)<=r.BaseAddress+r.RegionSize for r in regions):continue
            raw=probe.read(handle,vram,min(size,0x20000));texts=[]
            for stride in [4,8]:
                for start in [0,0x8000,0x10000]:
                    plane=raw[start:start+2000*stride:stride]
                    if re.search(rb'(?i)Windows|NTLDR|Press|CMOS|BIOS|disk|error|memory',plane):texts.append(dict(stride=stride,start=start,lines=[plane[y*80:(y+1)*80].decode('cp437').rstrip('\0 ') for y in range(25)]))
            found.append(dict(structure=hex(svga),device_backpointer_verified=True,callback_in_exact_executable=True,VRAM=hex(vram),VRAM_bytes=size,VRAM_sample_sha256=hashlib.sha256(raw).hexdigest(),text_planes=texts))
    return found

def main(pid,label):
    # PID is supplied by this task's private harness; verify its executable
    # path before reading the pinned PE image and the device self-pointer.
    k=C.WinDLL('kernel32',use_last_error=True);k.OpenProcess.argtypes=[C.c_ulong,C.c_int,C.c_ulong];k.OpenProcess.restype=C.c_void_p;k.CloseHandle.argtypes=[C.c_void_p]
    h=k.OpenProcess(0x410,False,pid);assert h,C.get_last_error()
    try:
        k.QueryFullProcessImageNameW.argtypes=[C.c_void_p,C.c_ulong,C.c_wchar_p,C.POINTER(C.c_ulong)];s=C.create_unicode_buffer(32768);n=C.c_ulong(len(s));assert k.QueryFullProcessImageNameW(h,0,s,C.byref(n));assert Path(s.value).resolve()==(NT4/'emulator52/86Box.exe').resolve()
        result=dict(pid=pid,source_label=label,device_records=capture(h),host_memory_writes=False,GUI_used=False)
        (OUT/'instrumentation'/(label+'-device.json')).write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2))
    finally:k.CloseHandle(h)
if __name__=='__main__':main(int(sys.argv[1]),sys.argv[2])
