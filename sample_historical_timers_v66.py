"""Tiny coherent clock/PCR samples of the exact owned historical VM."""
import ctypes as C
from ctypes import wintypes as W
import json,struct,sys,time
from run_original_boot_v66 import HistoricalReader,probe,kernel_binding,dependency,R
from storage_budget_v66 import OUT

def main(number,seconds):
 case=OUT/'original-boot'/f'run{number:02d}';owner=json.loads((case/'owner.json').read_text());assert not (case/'result.json').exists();r=HistoricalReader();exports,anchor,expected=kernel_binding();p=dependency('pefile').PE(str(R/'reports/performance-v62/active/ntoskrnl.exe'));cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True;definitions={}
 for name in ['KeQueryTimeIncrement','KeIsExecutingDpc','KeGetCurrentThread']:
  if name in exports:definitions[name]=dict(RVA=exports[name],bytes=p.get_data(exports[name],48).hex(),assembly=[f'{i.mnemonic} {i.op_str}' for i in md.disasm(p.get_data(exports[name],48),p.OPTIONAL_HEADER.ImageBase+exports[name])])
 k=C.WinDLL('kernel32',use_last_error=True);k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE];k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];h=k.OpenProcess(0x100c10,False,owner['pid']);assert h;rows=[];paused=False
 try:
  base=r.base(h);allocs=[z for z in probe.regions(h) if z.Type==0x20000 and z.Protect==4 and (32<<20)<=z.RegionSize<=(32<<20)+4096];assert len(allocs)==1;ram=allocs[0].BaseAddress;start=time.monotonic()
  while time.monotonic()-start<seconds and k.WaitForSingleObject(h,0)==258:
   assert r.nt.NtSuspendProcess(h)==0;paused=True;cpu=probe.read(h,base+0x419d0c0,432);u=lambda at:struct.unpack_from('<I',cpu,at)[0];cr3=r.value(h,base,'cr3','<I')&~4095;row=dict(unix=time.time(),CR3=cr3,CR0=u(396),PC=u(68),CS_base=u(252),FS_base_diagnostic=u(0x15c))
   def d(at):
    assert 0<=at<=(32<<20)-4;return struct.unpack('<I',probe.read(h,ram+at,4))[0]
   def read(va,n):
    result=bytearray()
    while n:
     pd=d(cr3+(va>>22)*4);assert pd&1
     if pd&128:at=(pd&0xffc00000)+(va&0x3fffff)
     else:
      pt=d((pd&~4095)+((va>>12)&1023)*4);assert pt&1;at=(pt&~4095)+(va&4095)
     size=min(n,4096-(va&4095));assert 0<=at and at+size<=32<<20;result.extend(probe.read(h,ram+at,size));va+=size;n-=size
    return bytes(result)
   try:
    assert row['CR0']&0x80000000 and read(0x80400000+anchor,32)==expected;v=lambda va:struct.unpack('<I',read(va,4))[0];row['KeTickCount']=list(struct.unpack('<3I',read(0x80400000+exports['KeTickCount'],12)));row['bugcheck']=list(struct.unpack('<5I',read(0x80400000+exports['KiBugCheckData'],20)));pcr=row['FS_base_diagnostic'];assert v(pcr+0x1c)==pcr;row['PCR_IRQL_diagnostic']=read(pcr+0x24,1)[0];row['PCR_PRCB']=v(pcr+0x20);row['PCR_current_thread_diagnostic']=v(pcr+0x124)
    for name,key in [('KeIsExecutingDpc','native_DPC_active'),('KeGetCurrentThread','native_current_thread')]:
     body=bytes.fromhex(definitions[name]['bytes']);assert body[0]==0xa1 and body[5]==0xc3;row[key]=v(struct.unpack_from('<I',body,1)[0])
    if 'KeQueryTimeIncrement' in definitions:
     ins=list(md.disasm(bytes.fromhex(definitions['KeQueryTimeIncrement']['bytes']),p.OPTIONAL_HEADER.ImageBase+exports['KeQueryTimeIncrement']))
     for i in ins:
      if i.mnemonic=='mov' and len(i.operands)==2 and i.operands[0].type==cs.x86.X86_OP_REG and i.operands[1].type==cs.x86.X86_OP_MEM and i.operands[1].mem.base==0:
       va=0x80400000+i.operands[1].mem.disp-p.OPTIONAL_HEADER.ImageBase;row['KeQueryTimeIncrement_value']=v(va);break
   except (AssertionError,OSError,ValueError,struct.error) as error:row['incomplete']=repr(error)
   assert r.nt.NtResumeProcess(h)==0;paused=False;rows.append(row);print(json.dumps(row),flush=True);time.sleep(2)
  (case/f'timer-samples-{int(time.time())}.json').write_text(json.dumps(dict(source_definitions=definitions,samples=rows,guest_memory_written=False),indent=2))
 finally:
  if paused:r.nt.NtResumeProcess(h)
  k.CloseHandle(h)
if __name__=='__main__':main(int(sys.argv[1]),int(sys.argv[2]))
