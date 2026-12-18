"""Bounded process lifecycle sampler; read-only, small pages, no instruction trace."""
import ctypes as C
from ctypes import wintypes as W
import hashlib,json,struct,sys,time
from run_original_boot_v66 import HistoricalReader,probe,dependency,R,kernel_binding
from storage_budget_v66 import OUT

def main(number,seconds):
 case=OUT/'original-boot'/f'run{number:02d}';owner=json.loads((case/'owner.json').read_text());assert not (case/'result.json').exists();r=HistoricalReader();p=dependency('pefile').PE(str(R/'reports/performance-v62/active/ntoskrnl.exe'));exports={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
 k=C.WinDLL('kernel32',use_last_error=True);k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE];k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];h=k.OpenProcess(0x100410,False,owner['pid']);assert h;known={};last={}
 try:
  base=r.base(h);regions=[z for z in probe.regions(h) if z.Type==0x20000 and z.Protect==4 and (32<<20)<=z.RegionSize<=(32<<20)+4096];assert len(regions)==1;ram=regions[0].BaseAddress
  started=time.monotonic();counter=0
  while time.monotonic()-started<seconds and k.WaitForSingleObject(h,0)==258:
   counter+=1;row=dict(unix=time.time());cr3=r.value(h,base,'cr3','<I')&~4095;row['CR3']=cr3
   def physical(at,n):
    assert 0<=at and at+n<=32<<20;return probe.read(h,ram+at,n)
   def d(at):return struct.unpack('<I',physical(at,4))[0]
   def virtual(va,n):
    result=bytearray()
    while n:
     pd=d(cr3+(va>>22)*4);assert pd&1
     if pd&128:at=(pd&0xffc00000)+(va&0x3fffff)
     else:
      pt=d((pd&~4095)+((va>>12)&1023)*4);assert pt&1;at=(pt&~4095)+(va&4095)
     amount=min(n,4096-(va&4095));result.extend(physical(at,amount));va+=amount;n-=amount
    return bytes(result)
   def v(va):return struct.unpack('<I',virtual(va,4))[0]
   try:
    _,anchor,expected=kernel_binding();assert virtual(0x80400000+anchor,32)==expected;ep=v(0x80400000+exports['PsInitialSystemProcess']);head=ep+0xa0;link=head;seen=set();processes=[]
    while link not in seen and len(seen)<128:
     seen.add(link);raw=virtual(link-0xa0,0x280);f=lambda a:struct.unpack_from('<I',raw,a)[0];nextlink=f(0xa0);prev=f(0xa4);assert v(nextlink+4)==link and v(prev)==link
     if raw[0]==3:
      name=raw[0x1fc:0x20c].split(b'\0')[0].decode(errors='replace');pid=f(0x9c);processes.append(dict(name=name,pid=pid,EPROCESS=link-0xa0,CR3=f(0x18)))
      if name.lower() in ['smss.exe','autochk.exe','csrss.exe','winlogon.exe','b43probe.exe']:known[(link-0xa0,pid)]=name
     link=nextlink
    assert link==head;row['processes']=processes;row['bugcheck']=list(struct.unpack('<5I',virtual(0x80400000+exports['KiBugCheckData'],20)))
    changed=[]
    for (obj,pid),name in known.items():
     raw=virtual(obj,0x280)
     if raw[0]!=3 or struct.unpack_from('<I',raw,0x9c)[0]!=pid:continue
     digest=hashlib.sha256(raw).hexdigest()
     if digest!=last.get((obj,pid)):
      changed.append(dict(name=name,pid=pid,EPROCESS=obj,bytes=raw.hex()));last[(obj,pid)]=digest
    if changed:row['process_object_changes']=changed
   except (AssertionError,ValueError,OSError,struct.error) as error:row['incomplete']=repr(error)
   raw=probe.read(h,base+0x419d0c0,96);row['CPU_prefix']=raw.hex()
   with (case/'process-timeline-v2.jsonl').open('a') as f:f.write(json.dumps(row)+'\n')
   if counter%30==0:print('PROCESS_TIMELINE',counter,[(x['name'],x['pid']) for x in row.get('processes',[])],flush=True)
   time.sleep(.5)
  print('PROCESS_WATCH_FINISHED',counter,flush=True)
 finally:k.CloseHandle(h)
if __name__=='__main__':main(int(sys.argv[1]),int(sys.argv[2]))
