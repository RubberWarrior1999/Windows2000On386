"""Read-only bounded UART/CPU sampling for the independent serial clone."""
from pathlib import Path
import sys,json,time,struct,ctypes as C,datetime
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid'));import probe_guest_memory as p
pid=int(sys.argv[1]);label=sys.argv[2];ref=json.loads((R/'reports/serial-diag-host-third/host-uart.json').read_text())
assert pid==ref['pid'];a=int(ref['candidates'][0]['address'],16)
base=int(json.loads((R/'reports/serial-diag-capture-third/capture.json').read_text())['module_host_base'],16)
h=p.k.OpenProcess(0x410,False,pid);assert h
name=C.create_unicode_buffer(32768);n=p.W.DWORD(32768)
assert p.k.QueryFullProcessImageNameW(h,0,name,C.byref(n));assert Path(name.value).resolve()==(R/'emulator52/86Box.exe').resolve()
events=[];last=None
try:
 for i in range(6000):
  b=p.read(h,a,240);assert int.from_bytes(b[26:28],'little')==0x3f8
  f=p.read(h,int.from_bytes(b[32:40],'little'),48);c=p.read(h,base+0x419d0c0,0x50)
  state=(b[:32].hex(),f.hex());pc=int.from_bytes(c[0x44:0x48],'little')
  if state!=last or i%100==0:
   events.append(dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),i=i,uart=state[0],fifo=state[1],pc=hex(pc),eax=hex(int.from_bytes(c[:4],'little')),edx=hex(int.from_bytes(c[8:12],'little'))));last=state
  time.sleep(.01)
finally:p.k.CloseHandle(h)
out=R/'reports'/label;out.mkdir(exist_ok=True)
(out/'uart-timeline.json').write_text(json.dumps(dict(pid=pid,address=hex(a),read_only=True,non_atomic=True,events=events),indent=2))
print(json.dumps(dict(events=len(events),last=events[-1]),indent=2))
