"""Read-only short-interval Winlogon snapshots from the isolated control VM."""
from pathlib import Path
import ctypes as C,datetime,hashlib,json,struct,sys,time
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'xp486-cpuid'),str(R.parent/'xp486-cpuid/tools/python')]
import probe_guest_memory as p,pefile
pid=int(sys.argv[1]);label=sys.argv[2];duration=int(sys.argv[3])
assert label.replace('-','').isalnum()
previous=json.loads((R/'reports'/label/'capture.json').read_text())
assert previous['pid']==pid
base=int(previous['guest_ram_host_base'],16)
kernel=pefile.PE(str(R/'installer-v19/ntoskrnl.exe'));kernel.relocate_image(0x80400000)
exports={x.name.decode():0x80400000+x.address for x in kernel.DIRECTORY_ENTRY_EXPORT.symbols if x.name}
system_process_ptr=exports['PsInitialSystemProcess']
h=p.k.OpenProcess(0x410,False,pid)
if not h:raise C.WinError(C.get_last_error())
name=C.create_unicode_buffer(32768);n=p.W.DWORD(32768)
assert p.k.QueryFullProcessImageNameW(h,0,name,C.byref(n))
assert Path(name.value).resolve()==(R/'emulator52/86Box.exe').resolve()
stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
out=R/'reports'/('v19-control-winlogon-'+stamp);out.mkdir()
def phys(off,n):return p.read(h,base+off,n)
def u32(off):return struct.unpack('<I',phys(off,4))[0]
def virt(v,n,pd=0x30000):
 b=bytearray()
 while n:
  d=u32(pd+4*(v>>22))
  if not d&1 or d&128:raise ValueError('PDE unavailable')
  t=u32((d&~4095)+4*((v>>12)&1023))
  if not(t&1 or (t&0xc01)==0x800):raise ValueError('PTE unavailable')
  k=min(n,4096-(v&4095));b.extend(phys((t&~4095)+(v&4095),k));v+=k;n-=k
 return bytes(b)
def uv(v):return struct.unpack('<I',virt(v,4))[0]
def processes():
 ep=uv(system_process_ptr);head=ep+0xa0;node=head;seen=set();rows=[]
 while node not in seen and len(seen)<60:
  seen.add(node);ep=node-0xa0
  data=virt(ep,0x20c)
  if data[0]!=3:break
  rows.append(dict(name=data[0x1fc:0x20c].split(b'\0')[0].decode('ascii','replace'),pid=struct.unpack_from('<I',data,0x9c)[0],eprocess=hex(ep),pd=hex(struct.unpack_from('<I',data,0x18)[0])))
  node=uv(node)
 return rows
start=time.monotonic();first=None;last_capture=0;events=[]
try:
 while time.monotonic()-start<duration:
  try:
   rows=processes();win=next((x for x in rows if x['name'].lower()=='winlogon.exe'),None)
   now=time.monotonic()
   if win and (first is None or now-last_capture>=3):
    ram=b''.join(phys(i,1<<20) for i in range(0,32<<20,1<<20))
    capture=out/('ram-%02d.bin'%sum(bool(x.get('capture')) for x in events))
    capture.write_bytes(ram)
    event=dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),winlogon=win,all_process_names=[x['name'] for x in rows],capture=str(capture),sha256=hashlib.sha256(ram).hexdigest())
    events.append(event);last_capture=now
    print(json.dumps(event),flush=True)
    if first is None:first=now
   if first is not None and not win:
    event=dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),winlogon_disappeared=True,all_process_names=[x['name'] for x in rows]);events.append(event);print(json.dumps(event),flush=True);break
  except (ValueError,OSError):
   pass
  time.sleep(.25)
finally:
 p.k.CloseHandle(h)
report=dict(pid=pid,capture_basis=label,read_only=True,events=events)
(out/'watch.json').write_text(json.dumps(report,indent=2))
print(json.dumps(dict(report=str(out/'watch.json'),events=len(events),winlogon_seen=first is not None)),flush=True)
