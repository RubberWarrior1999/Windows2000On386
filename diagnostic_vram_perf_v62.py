"""Diagnostic guest VRAM decode only: no host screenshot, UI or memory write."""
import ctypes as C,json,struct,sys,zlib
from pathlib import Path
from perf_storage_v59 import R,sha
import device_text_v58 as d
def main():
    pid=int(sys.argv[1]);assert pid==21768,'Only the explicitly owned v62-r3 child'
    exe=d.NT4/'emulator52/86Box.exe';assert sha(exe)=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
    k=C.WinDLL('kernel32',use_last_error=True);k.OpenProcess.argtypes=[C.c_ulong,C.c_int,C.c_ulong];k.OpenProcess.restype=C.c_void_p;k.CloseHandle.argtypes=[C.c_void_p];h=k.OpenProcess(0x410,False,pid);assert h
    try:
        k.QueryFullProcessImageNameW.argtypes=[C.c_void_p,C.c_ulong,C.c_wchar_p,C.POINTER(C.c_ulong)];s=C.create_unicode_buffer(32768);n=C.c_ulong(len(s));assert k.QueryFullProcessImageNameW(h,0,s,C.byref(n));assert Path(s.value).resolve()==exe.resolve()
        records=d.capture(h);assert len(records)==1;row=records[0];svga=int(row['structure'],16);fields=json.loads((d.OUT/'instrumentation/layout.json').read_text())['fields'];crtc=d.probe.read(h,svga+fields['crtc'],256);start=struct.unpack('<I',d.probe.read(h,svga+fields['memaddr_latch'],4))[0];raw=d.probe.read(h,int(row['VRAM'],16),row['VRAM_bytes']);stride=crtc[0x13]*8
    finally:k.CloseHandle(h)
    assert stride==320 and start==0,(stride,start);palette=bytes(c for rgb in [(0,0,0),(0,0,128),(0,128,0),(0,128,128),(128,0,0),(128,0,128),(128,128,0),(192,192,192),(128,128,128),(0,0,255),(0,255,0),(0,255,255),(255,0,0),(255,0,255),(255,255,0),(255,255,255)] for c in rgb)
    pixels=bytearray()
    for y in range(480):
        pixels.append(0)
        for x in range(640):pixels.append(sum(((raw[y*stride+(x//8)*4+p]>>(7-x%8))&1)<<p for p in range(4)))
    def chunk(name,b):return struct.pack('>I',len(b))+name+b+struct.pack('>I',zlib.crc32(name+b)&0xffffffff)
    image=b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',640,480,8,3,0,0,0))+chunk(b'PLTE',palette)+chunk(b'IDAT',zlib.compress(pixels))+chunk(b'IEND',b'')
    out=R/'reports/performance-v62/instrumentation';out.mkdir(exist_ok=True);(out/'r3-vram.png').write_bytes(image);(out/'r3-vram.json').write_text(json.dumps(dict(device=row,crtc=crtc.hex(),scope='Diagnostic approximation of standard mode12 planar VRAM with a fixed EGA palette; no UI interaction or pixel oracle certificate',host_memory_writes=False,guest_memory_writes=False),indent=2));print(str(out/'r3-vram.png'))
if __name__=='__main__':main()
