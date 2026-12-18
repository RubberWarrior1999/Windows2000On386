"""Read the primary SVGA device of one exact, owned private v65 emulator."""
import ctypes as C
from ctypes import wintypes as W
import json
from pathlib import Path
import re
import struct
import sys
import time
from perf_storage_v59 import R,sha
from observer_callers_reader_perf_v64 import Reader
import observer_reader_perf_v63 as host


def main(pid,case):
    assert re.fullmatch('v65r[23]-consumer-b[1-9]|v66-persistence-01|v66-msvcrt-02|v66-msvcrt-r5|v66-io-reboot-r7|v66-io-reboot-01|v66-io-reboot-r5|v66-cpu-(dx2|dx4|am5x86-133|am5x86-160)',case)
    paths={'v66-persistence-01':'persistence-diagnostic-r2/run01','v66-msvcrt-02':'msvcrt-integration-r2/run02','v66-io-reboot-01':'io-persistence-r4/run01','v66-io-reboot-r5':'io-persistence-r5/run01'}
    paths.update({'v66-cpu-'+p:'cpu-smoke-'+p+'/run01' for p in ['dx2','dx4','am5x86-133','am5x86-160']})
    paths['v66-msvcrt-r5']='msvcrt-integration-r5/run01'
    paths['v66-io-reboot-r7']='io-persistence-r7/run01'
    folder=R/'reports/performance-v59/windows'/case if case.startswith('v65') else R/'reports/performance-v66'/paths[case]
    if case.startswith('v66'):assert json.loads((folder/'owner.json').read_text())['pid']==pid
    plan=json.loads((folder/'plan.json').read_text());assert not (folder/'result.json').exists()
    reader=Reader();assert sha(reader.exe)==plan['emulator_SHA256']
    k=C.WinDLL('kernel32',use_last_error=True)
    k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE
    k.CloseHandle.argtypes=[W.HANDLE]
    k.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)]
    handle=k.OpenProcess(0xc10,False,pid);assert handle,C.get_last_error();paused=False
    result=dict(pid=pid,case=case,guest_memory_written=False,GUI_activated=False)
    try:
        name=C.create_unicode_buffer(32768);count=W.DWORD(len(name))
        assert k.QueryFullProcessImageNameW(handle,0,name,C.byref(count))
        assert Path(name.value).resolve()==reader.exe.resolve()
        assert reader.nt.NtSuspendProcess(handle)==0;paused=True
        base=reader.base(handle)
        def read(name,n):
            assert len(reader.symbols[name])==1
            return host.probe.read(handle,base+reader.symbols[name][0],n)
        tick=struct.unpack('<Q',read('tsc',8))[0]
        primary=struct.unpack('<Q',read('svga_pri',8))[0];assert primary
        layout=json.loads((R/'reports/performance-v65/platform-inspection/layout.json').read_text())
        fields=layout['fields'];raw=host.probe.read(handle,primary,fields['vram']+8)
        q=lambda key:struct.unpack_from('<Q',raw,fields[key])[0]
        d=lambda key:struct.unpack_from('<I',raw,fields[key])[0]
        result.update(primary_device=primary,map_priv=q('map_priv'),map_read_b=q('map_read_b'),
            proposed_vram=q('vram'),proposed_vram_max=d('vram_max'),proposed_vram_mask=d('vram_mask'),
            old_layout_vram=struct.unpack_from('<Q',raw,4784)[0],
            old_layout_vram_max=struct.unpack_from('<I',raw,392)[0],
            old_layout_vram_mask=struct.unpack_from('<I',raw,396)[0])
        assert q('map_priv')==primary,'primary device backpointer mismatch'
        assert base+0x1000<=q('map_read_b')<base+reader.pe.OPTIONAL_HEADER.SizeOfImage
        size=d('vram_max');assert size in [0x40000,0x80000,0x100000,0x200000,0x400000,0x800000]
        assert d('vram_mask')==size-1,'VRAM mask mismatch'
        full_video=host.probe.read(handle,q('vram'),min(size,0x40000))
        video=full_video[:0x20000];planes=[]
        for stride in [4,8]:
            for start in [0,0x8000,0x10000]:
                plane=video[start:start+2000*stride:stride]
                if re.search(rb'(?i)Windows|NTLDR|Press|CMOS|BIOS|disk|error|memory',plane):
                    planes.append(dict(stride=stride,start=start,
                        lines=[plane[y*80:(y+1)*80].decode('cp437').rstrip('\0 ') for y in range(25)]))
        assert struct.unpack('<Q',read('tsc',8))[0]==tick
        result.update(exe_SHA256=sha(reader.exe),primary_device=primary,device_backpointer_verified=True,
            callback_in_exact_executable=True,layout_SHA256=sha(R/'reports/performance-v65/platform-inspection/layout.json'),
            model_tsc=tick,planes=planes)
    except Exception as error:
        result['error']=repr(error)
    finally:
        if paused:assert reader.nt.NtResumeProcess(handle)==0
        k.CloseHandle(handle)
    out=R/'reports/performance-v65/platform-inspection'/f'{case}-video.json' if case.startswith('v65') else folder/f'video-{int(time.time())}.json'
    out.write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2),flush=True)
    if case in ['v66-msvcrt-r5','v66-io-reboot-r7'] and 'error' not in result:
        # Diagnostic VGA reconstruction only. Do not infer precise DAC colors
        # or geometry from this conventional640x480 planar interpretation.
        import gzip,hashlib,zlib,binascii
        archive=out.with_suffix('.VRAM.gz');archive.write_bytes(gzip.compress(full_video))
        assert gzip.decompress(archive.read_bytes())==full_video
        colors=[(0,0,0),(0,0,170),(0,170,0),(0,170,170),(170,0,0),(170,0,170),(170,85,0),(170,170,170),
                (85,85,85),(85,85,255),(85,255,85),(85,255,255),(255,85,85),(255,85,255),(255,255,85),(255,255,255)]
        scanlines=bytearray()
        for y in range(480):
            scanlines.append(0)
            for x in range(640):
                at=(y*80+x//8)*4;mask=128>>(x&7)
                index=sum((bool(full_video[at+p]&mask)<<p) for p in range(4))
                scanlines.append(index)
        def chunk(kind,data):return struct.pack('>I',len(data))+kind+data+struct.pack('>I',binascii.crc32(kind+data)&0xffffffff)
        png=b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',640,480,8,3,0,0,0))
        png+=chunk(b'PLTE',bytes(c for rgb in colors for c in rgb))+chunk(b'IDAT',zlib.compress(bytes(scanlines)))+chunk(b'IEND',b'')
        target=out.with_suffix('.planar-diagnostic.png');target.write_bytes(png)
        result.update(VRAM_archive=str(archive),VRAM_SHA256=hashlib.sha256(full_video).hexdigest(),
            planar_diagnostic=str(target),render_assumptions='640x480,4 interleaved VGA planes,standard EGA palette;diagnostic interpretation,not exact video-mode qualification')
        out.write_text(json.dumps(result,indent=2));print('PLANAR_DIAGNOSTIC',str(target),flush=True)


if __name__=='__main__':main(int(sys.argv[1]),sys.argv[2])
