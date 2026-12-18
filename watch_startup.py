"""Read-only sampling during the loader-to-kernel transition."""
from pathlib import Path
import sys,ctypes as C,struct,json,time,hashlib,gzip,collections
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'xp486-cpuid'),str(R.parent/'xp486-cpuid/tools/python')]
import probe_guest_memory as p
import pefile
pid=int(sys.argv[1]);label=sys.argv[2];seconds=int(sys.argv[3])
assert label.replace('-','').isalnum()
out=R/'reports'/label;out.mkdir()
exe=R/'emulator52/86Box.exe'
assert hashlib.sha256(exe.read_bytes()).hexdigest()=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
h=p.k.OpenProcess(0x410,False,pid)
if not h:raise C.WinError(C.get_last_error())
try:
 name=C.create_unicode_buffer(32768);n=p.W.DWORD(32768)
 assert p.k.QueryFullProcessImageNameW(h,0,name,C.byref(n))
 assert Path(name.value).resolve()==exe.resolve()
 regs=list(p.regions(h));matches=[]
 for base in set(r.AllocationBase for r in regs if r.Type==0x1000000):
  try:
   b=p.read(h,base,4096)
   if b[:2]!=b'MZ':continue
   q=pefile.PE(data=b,fast_load=True)
   if (q.FILE_HEADER.TimeDateStamp,q.OPTIONAL_HEADER.SizeOfImage)==(0x68fd7ef9,0x9512000):matches.append(base)
  except (OSError,pefile.PEFormatError):pass
 assert len(matches)==1
 base=matches[0];start=time.monotonic();kernel_at=None;previous=None;stable_at=start
 counts=collections.Counter();tail=collections.deque(maxlen=256);abort_samples=[];count=0
 print('Watching PID',pid,'for',seconds,'seconds; process memory is read-only',flush=True)
 with gzip.open(out/'cpu-states.bin.gz','xb') as log:
  while time.monotonic()-start<seconds:
   b=p.read(h,base+0x419d0c0,416);now=time.monotonic()
   pc=struct.unpack_from('<I',b,0x44)[0];oldpc=struct.unpack_from('<I',b,0x48)[0]
   esp=struct.unpack_from('<I',b,16)[0];csbase=struct.unpack_from('<I',b,0xfc)[0]
   sample={'seconds':now-start,'pc':hex(pc),'oldpc':hex(oldpc),'esp':hex(esp),'abrt':b[0x5a],'cs_base':hex(csbase)}
   log.write(struct.pack('<d',now-start)+b);tail.append(sample);counts[pc]+=1;count+=1
   if b[0x5a]:abort_samples.append(sample)
   if pc>=0x80400000 and pc<0x81000000 and csbase==0 and kernel_at is None:
    kernel_at=now;print('Kernel observed at',hex(pc),'after',round(now-start,2),'s',flush=True)
   key=(b[:32],pc,oldpc,csbase)
   if key!=previous:stable_at=now;previous=key
   if kernel_at and now-stable_at>2:
    print('CPU state stable for 2 seconds at',hex(pc),flush=True);break
   time.sleep(.005)
 result={'pid':pid,'seconds':time.monotonic()-start,'samples':count,'read_only':True,
  'binary_record_format':'little-endian double elapsed_seconds + 416-byte cpu_state',
  'kernel_observed':kernel_at is not None,'kernel_at_seconds':None if kernel_at is None else kernel_at-start,
  'top_pcs':[(hex(pc),n) for pc,n in counts.most_common(24)],'abort_samples':abort_samples,'tail':list(tail)}
 (out/'watch.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
 print(json.dumps({k:v for k,v in result.items() if k not in ['tail','abort_samples']},indent=2),flush=True)
finally:p.k.CloseHandle(h)
