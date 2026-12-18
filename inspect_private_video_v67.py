"""Find the exact owned VGA object by bounds and device backpointer, then archive VRAM."""
import ctypes as C
from ctypes import wintypes as W
import gzip,hashlib,json,re,struct,sys,time
from run_original_boot_v66 import HistoricalReader,probe
from v67_common import OUT
from perf_storage_v59 import sha

def main(number):
 case=OUT/'original-boot'/f'run{number:02d}';owner=json.loads((case/'owner.json').read_text());assert not (case/'result.json').exists();r=HistoricalReader();k=C.WinDLL('kernel32',use_last_error=True);k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE]
 h=k.OpenProcess(0xc10,False,owner['pid']);assert h;paused=False
 try:
  scan_started=time.monotonic();assert r.nt.NtSuspendProcess(h)==0;paused=True
  base=r.base(h);regions=[z for z in probe.regions(h) if z.Type==0x20000 and z.Protect==4];rows=[];scanned=0
  for region in regions:
   assert time.monotonic()-scan_started<10,'Initial coherent VGA scan exceeded its ten-second pause budget'
   if not 4792<=region.RegionSize<=8<<20:continue
   raw=probe.read(h,region.BaseAddress,region.RegionSize);scanned+=len(raw)
   for hit in re.finditer(re.escape(struct.pack('<2I',0x40000,0x3ffff)),raw):
    at=hit.start()-392
    if not 0<=at<=len(raw)-4792:continue
    obj=region.BaseAddress+at;block=raw[at:at+4792];vram=struct.unpack_from('<Q',block,4784)[0]
    # The old mem_mapping prefix still owns its callback and private object.
    pointers=[(i,struct.unpack_from('<Q',block,i)[0]) for i in range(0,128,8)]
    backs=[i for i,v in pointers if v==obj];callbacks=[(i,v) for i,v in pointers if base+0x1000<=v<base+r.pe.OPTIONAL_HEADER.SizeOfImage]
    if not backs or not callbacks or not any(z.BaseAddress<=vram and vram+0x40000<=z.BaseAddress+z.RegionSize for z in regions):continue
    rows.append(dict(object=obj,vram=vram,max=0x40000,mask=0x3ffff,backpointer_offsets=backs,callbacks=callbacks,field_offsets=dict(max=392,mask=396,vram=4784)))
   if scanned>128<<20:break
  assert len(rows)==1,('VGA ownership ambiguity',rows);row=rows[0]
  video=probe.read(h,row['vram'],0x40000);cpu=probe.read(h,base+0x419d0c0,432)
  assert r.nt.NtResumeProcess(h)==0;paused=False
  scan_seconds=time.monotonic()-scan_started
  stamp=int(time.time());target=case/f'video-{stamp}.VRAM.gz';target.write_bytes(gzip.compress(video));assert gzip.decompress(target.read_bytes())==video
  planes=[]
  for stride in [4,8]:
   for start in [0,0x8000,0x10000]:
    plane=video[start:start+2000*stride:stride]
    if re.search(rb'(?i)Windows|NTLDR|CHKDSK|Checking|BIOS|disk|error|memory',plane):planes.append(dict(stride=stride,start=start,lines=[plane[y*80:(y+1)*80].decode('cp437').rstrip('\0 ') for y in range(25)]))
  result=dict(scan_coherent_paused=True,scan_pause_seconds=scan_seconds,scan_source_SHA256=sha(__file__),owner=owner,exe_SHA256=sha(r.exe),video_SHA256=hashlib.sha256(video).hexdigest(),VRAM_archive=str(target),device=row,planes=planes,CPU_prefix=cpu.hex(),guest_memory_written=False,GUI_activated=False,layout_scope='Runtime structural qualification; geometry and palette remain diagnostic pending exact binary derivation')
  (case/f'video-{stamp}.json').write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2))
 finally:
  if paused:r.nt.NtResumeProcess(h)
  k.CloseHandle(h)
if __name__=='__main__':main(int(sys.argv[1]))
