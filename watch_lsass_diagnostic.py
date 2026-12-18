"""Read-only wait for an offline-inserted diagnostic stop in LSASS."""
from pathlib import Path
import sys,json,time,struct,ctypes as C,subprocess,collections
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid'))
import probe_guest_memory as p
pid=int(sys.argv[1]);label=sys.argv[2];seconds=int(sys.argv[3])
cap=json.loads((R/'reports'/label/'capture.json').read_text());assert cap['pid']==pid
base=int(cap['module_host_base'],16);h=p.k.OpenProcess(0x410,False,pid)
assert h
try:
 name=C.create_unicode_buffer(32768);n=p.W.DWORD(32768)
 assert p.k.QueryFullProcessImageNameW(h,0,name,C.byref(n))
 assert Path(name.value).resolve()==(R/'emulator52/86Box.exe').resolve()
 start=last=time.monotonic();counts=collections.Counter()
 while time.monotonic()-start<seconds:
  b=p.read(h,base+0x419d0c0,416);pc=struct.unpack_from('<I',b,0x44)[0];counts[pc]+=1
  if pc in [0x10012af,0x10012f2,0x10015b6] and struct.unpack_from('<H',b,0x106)[0]==0x1b:
   print('LSASS DIAGNOSTIC STOP',hex(pc),flush=True)
   subprocess.run([sys.executable,str(R/'capture_startup.py'),str(pid),label+'-hit'],check=True);break
  now=time.monotonic()
  if now-last>=30:
   print('elapsed',round(now-start),'top PCs',[(hex(a),c) for a,c in counts.most_common(5)],flush=True);counts.clear();last=now
  time.sleep(.01)
 else: print('No LSASS stop before observation deadline',flush=True)
finally:p.k.CloseHandle(h)
