"""One compressed owned-RAM diagnostic, with exact kernel anchors and list backlinks."""
import ctypes as C
from ctypes import wintypes as W
import gzip,hashlib,json,struct,sys,time
from run_original_boot_v66 import HistoricalReader,probe,rec,Memory
from storage_budget_v66 import OUT,admit
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency

def main(number):
 case=OUT/'original-boot'/f'run{number:02d}';owner=json.loads((case/'owner.json').read_text());assert not (case/'result.json').exists();admit(40<<20,'large');r=HistoricalReader();k=C.WinDLL('kernel32',use_last_error=True);k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE];h=k.OpenProcess(0xc10,False,owner['pid']);assert h;paused=False
 try:
  base=r.base(h);assert r.nt.NtSuspendProcess(h)==0;paused=True;ram=r.capture(h,base);cpu=probe.read(h,base+0x419d0c0,432);system=rec.summary(ram);mem=Memory(ram,int(system['CR3'],16));kernelbase=int(system['kernel_base'],16);source=R/'reports/performance-v62/active/ntoskrnl.exe';assert sha(source)=='edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e';pe=dependency('pefile').PE(str(source));exports={x.name.decode():x.address for x in pe.DIRECTORY_ENTRY_EXPORT.symbols if x.name}
  result=dict(system=system,CPU_prefix=cpu.hex(),kernel_source_SHA256=sha(source),legacy_summary_source_SHA256=sha(rec.O/'kernel-source.exe'),kernel_MZ=mem.read(kernelbase,2).hex(),bugcheck=list(struct.unpack('<5I',mem.read(kernelbase+exports['KiBugCheckData'],20))))
  head=kernelbase+0x815c0;cur=mem.d(head);prev=head;modules=[]
  while cur!=head:
   assert len(modules)<256 and mem.d(cur+4)==prev;modules.append(dict(name=mem.name(cur+0x2c),base=mem.d(cur+0x18),size=mem.d(cur+0x20)));prev=cur;cur=mem.d(cur)
  assert mem.d(head+4)==prev;result['modules']=modules
  ep=mem.d(kernelbase+exports['PsInitialSystemProcess']);head=ep+0xa0;cur=head;prev=mem.d(head+4);processes=[]
  while True:
   assert mem.d(cur+4)==prev and len(processes)<256;obj=cur-0xa0;processes.append(dict(eprocess=obj,name=mem.read(obj+0x1fc,16).split(b'\0')[0].decode(errors='replace'),pid=mem.d(obj+0x9c),CR3=mem.d(obj+0x18),threadlist=list(struct.unpack('<2I',mem.read(obj+0x50,8)))));prev=cur;cur=mem.d(cur)
   if cur==head:break
  result['processes_with_backlinks']=processes
  pc=(struct.unpack_from('<I',cpu,68)[0]+struct.unpack_from('<I',cpu,252)[0])&0xffffffff;result['linear_PC']=pc;result['PC_bytes']=mem.read(pc,64).hex();result['PC_module']=[x for x in modules if x['base']<=pc<x['base']+x['size']]
  assert r.nt.NtResumeProcess(h)==0;paused=False
  stamp=int(time.time());out=case/f'diagnostic-{stamp}';archive=out.with_suffix('.RAM.gz');archive.write_bytes(gzip.compress(ram,compresslevel=1));assert gzip.decompress(archive.read_bytes())==ram;result.update(RAM_SHA256=hashlib.sha256(ram).hexdigest(),RAM_archive=str(archive),coherent_stopped_snapshot=True,guest_written=False)
  out.with_suffix('.json').write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2))
 finally:
  if paused:r.nt.NtResumeProcess(h)
  k.CloseHandle(h)
if __name__=='__main__':main(int(sys.argv[1]))
