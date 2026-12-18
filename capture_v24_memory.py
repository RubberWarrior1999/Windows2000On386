"""Read-only CPU/RAM capture for the exact private 86Box 5.2 VM.

No process writes or injection. Only emulator CPU state and guest RAM are read.
"""
from pathlib import Path
import sys,ctypes as C,struct,json,hashlib,time,datetime
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT.parent/'xp486-cpuid'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import probe_guest_memory as p
import pefile
pid=int(sys.argv[1]);label=sys.argv[2]
assert label.replace('-','').isalnum()
out=ROOT/'reports'/label;out.mkdir(exist_ok=True)
assert not (out/'guest-ram.bin').exists(),'Existing capture preserved'
exe=ROOT/'emulator52/86Box.exe'
assert hashlib.sha256(exe.read_bytes()).hexdigest()=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
h=p.k.OpenProcess(0x410,False,pid)
if not h:raise C.WinError(C.get_last_error())
try:
 name=C.create_unicode_buffer(32768);n=p.W.DWORD(32768)
 assert p.k.QueryFullProcessImageNameW(h,0,name,C.byref(n))
 assert Path(name.value).resolve()==exe.resolve()
 q=pefile.PE(str(exe),fast_load=True)
 assert (q.FILE_HEADER.TimeDateStamp,q.OPTIONAL_HEADER.SizeOfImage)==(0x68fd7ef9,0x9512000)
 regs=list(p.regions(h));matches=[]
 for base in set(r.AllocationBase for r in regs if r.Type==0x1000000):
  try:
   b=p.read(h,base,4096)
   if b[:2]!=b'MZ':continue
   z=pefile.PE(data=b,fast_load=True)
   if (z.FILE_HEADER.TimeDateStamp,z.OPTIONAL_HEADER.SizeOfImage)==(q.FILE_HEADER.TimeDateStamp,q.OPTIONAL_HEADER.SizeOfImage):matches.append(base)
  except (OSError,pefile.PEFormatError):pass
 assert len(matches)==1,matches
 base=matches[0];samples=[]
 for k in range(24):
  b=p.read(h,base+0x419d0c0,416)
  u=lambda off:struct.unpack_from('<I',b,off)[0]
  samples.append({'index':k,'monotonic':time.monotonic(),
   'registers':dict(zip(['eax','ecx','edx','ebx','esp','ebp','esi','edi'],[hex(u(x)) for x in range(0,32,4)])),
   'pc':hex(u(0x44)),'oldpc':hex(u(0x48)),'abrt':b[0x5a],'cr0':hex(u(0x18c)),
   'cs_base':hex(u(0xfc)),'cs_selector':hex(struct.unpack_from('<H',b,0x106)[0]),
   'fs_base':hex(u(0x15c)),'fs_selector':hex(struct.unpack_from('<H',b,0x166)[0])})
  if k<23:time.sleep(.15)
 size=128<<20
 candidates=[r for r in regs if r.Type==0x20000 and r.Protect==4 and size<=r.RegionSize<=size+4096]
 assert len(candidates)==1,[(hex(r.BaseAddress),r.RegionSize) for r in candidates]
 ram_base=candidates[0].BaseAddress
 ram=b''.join(p.read(h,ram_base+i,min(1<<20,size-i)) for i in range(0,size,1<<20))
 assert b'Windows 2000' in ram or b'GRUB4DOS' in ram
 second=hashlib.sha256()
 for i in range(0,size,1<<20):second.update(p.read(h,ram_base+i,min(1<<20,size-i)))
 report={'pid':pid,'process':name.value,'module_host_base':hex(base),'cpu_state_rva':'0x419d0c0',
  'guest_ram_host_base':hex(ram_base),'guest_ram_bytes':size,
  'sha256':hashlib.sha256(ram).hexdigest(),'second_sha256':second.hexdigest(),
  'stable_two_reads':hashlib.sha256(ram).hexdigest()==second.hexdigest(),
  'read_only':True,'pause_confirmed':'--paused' in sys.argv,
  'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'samples':samples}
finally:p.k.CloseHandle(h)
import zipfile
with zipfile.ZipFile(out/'guest-ram.zip','x',zipfile.ZIP_DEFLATED,compresslevel=1) as z:z.writestr('guest-ram.bin',ram)
(out/'capture.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
from collections import Counter
print(json.dumps({'report':str(out),'stable_two_reads':report['stable_two_reads'],
 'pc_counts':dict(Counter(x['pc'] for x in samples)),'oldpc_counts':dict(Counter(x['oldpc'] for x in samples)),
 'first_sample':samples[0],'last_sample':samples[-1]},indent=2))

