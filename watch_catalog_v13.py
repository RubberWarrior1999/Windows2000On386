"""Read-only repeated observations of v13 Setup's catalog table and guest disk."""
from pathlib import Path
import sys,json,struct,time,ctypes as C,datetime,hashlib
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'xp486-cpuid'),str(R.parent/'nt4-386-audit')]
import probe_guest_memory as p
from inspect_installed_boot import FAT16
cap=json.loads((R/'reports/v13-wait-followup-a/capture.json').read_text())
pid=cap['pid'];ram=int(cap['guest_ram_host_base'],16);pd=0x1e46000
out=R/'reports/v13-catalog-followup';out.mkdir(exist_ok=False)
h=p.k.OpenProcess(0x410,False,pid);assert h
def rd(v,n):
 b=b''
 while n:
  d=int.from_bytes(p.read(h,ram+pd+(v>>22)*4,4),'little');assert d&1 and not d&128
  t=int.from_bytes(p.read(h,ram+(d&~4095)+((v>>12)&1023)*4,4),'little');assert t&1
  k=min(n,4096-(v&4095));a=(t&~4095)+(v&4095);assert a+k<=32<<20
  b+=p.read(h,ram+a,k);v+=k;n-=k
 return b
def disk():
 f=FAT16(R/'vm/windows2000-386-v13/windows2000-v13-2gb.img')
 try:return {q:dict(size=e['size'],sha256=hashlib.sha256(f.content(q)).hexdigest()) for q,e in f.files.items() if '/CATROOT/' in q}
 finally:f.close()
try:
 name=C.create_unicode_buffer(32768);n=p.W.DWORD(32768)
 assert p.k.QueryFullProcessImageNameW(h,0,name,C.byref(n))
 assert Path(name.value).resolve()==(R/'emulator52/86Box.exe').resolve()
 man=json.loads((R/'installer-v11/ntoskrnl.exe.manifest.json').read_text())
 assert p.read(h,ram+0x400000+man['shim_rva'],man['shim_size'])==(R/'installer-v11/ntoskrnl.exe.shim.bin').read_bytes()
 before=disk();start=time.monotonic();rows=[];last=None
 while time.monotonic()-start<90:
  try:
   b=rd(0x6d2b8,0x42c);capacity,count,ptr=struct.unpack_from('<III',b,8)
   path=b[20:0x21c].decode('utf-16le').split('\0')[0]
   assert '\\CatRoot\\' in path and path.endswith('.tmp') and 0<count<=capacity<10000
   row=dict(seconds=round(time.monotonic()-start,2),count=count,capacity=capacity,path=path)
   if (count,path)!=last:rows.append(row);print(json.dumps(row),flush=True);last=(count,path)
  except (AssertionError,OSError,UnicodeError):pass
  time.sleep(1)
 after=disk();changed=[dict(path=q,before=before.get(q),after=x) for q,x in after.items() if before.get(q)!=x]
 stats=dict(zip(man['stats_fields'],struct.unpack('<12I',p.read(h,ram+0x400000+man['stats_rva'],48))))
 report=dict(pid=pid,seconds=time.monotonic()-start,observations=rows,disk_changes=changed,removed_paths=sorted(set(before)-set(after)),stats=stats,read_only=True,live_snapshots_nonatomic=True)
 (out/'report.json').write_text(json.dumps(report,indent=2));print(json.dumps(dict(changed_files=len(changed),observations=len(rows),stats=stats)))
finally:p.k.CloseHandle(h)
