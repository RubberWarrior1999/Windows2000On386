"""Read-only sampling of known v16 boot/DPC state from the exact emulator."""
from pathlib import Path
import sys,json,struct,time,ctypes as C
from datetime import datetime,timezone
R=Path(__file__).resolve().parent;label=sys.argv[1];out=R/'reports'/label
sys.path.insert(0,str(R.parent/'xp486-cpuid'));import probe_guest_memory as p
cap=json.loads((out/'capture.json').read_text());ram=(out/'guest-ram.bin').read_bytes()
base=int(cap['guest_ram_host_base'],16);module=int(cap['module_host_base'],16)
def phys(v):
 d=struct.unpack_from('<I',ram,0x30000+4*(v>>22))[0];assert d&1 and not d&128
 t=struct.unpack_from('<I',ram,(d&~4095)+4*((v>>12)&1023))[0];assert t&1
 return (t&~4095)+(v&4095)
keys={'irql':(0xffdff024,1),'dpc_active':(0xffdff7e0,4),'dpc_queue_depth':(0xffdff808,4),
 'animation_position':(0x8047600c,4),'interrupt_time_low':(0xffdf0008,4),
 'dpc_stack_row_remaining':(0xfc81fe24,4),'dpc_stack_pixel_remaining':(0xfc81fe38,4)}
h=p.k.OpenProcess(0x410,False,cap['pid']);assert h
try:
 name=C.create_unicode_buffer(32768);n=p.W.DWORD(32768);assert p.k.QueryFullProcessImageNameW(h,0,name,C.byref(n))
 assert Path(name.value).resolve()==(R/'emulator52/86Box.exe').resolve()
 samples=[]
 for k in range(120):
  row={'monotonic':time.monotonic()}
  b=p.read(h,module+0x419d0c0,0x4c);row['pc']=hex(struct.unpack_from('<I',b,0x44)[0]);row['esp']=hex(struct.unpack_from('<I',b,0x10)[0])
  for key,(v,n) in keys.items():row[key]=int.from_bytes(p.read(h,base+phys(v),n),'little')
  samples.append(row);time.sleep(.1)
finally:p.k.CloseHandle(h)
report=dict(utc=datetime.now(timezone.utc).isoformat(),pid=cap['pid'],read_only=True,non_atomic=True,samples=samples)
assert not (out/'live-bootvid-samples.json').exists()
(out/'live-bootvid-samples.json').write_text(json.dumps(report,indent=2))
summary={key:sorted(set(str(row[key]) for row in samples))[:30] for key in samples[0] if key!='monotonic'}
summary['duration_s']=samples[-1]['monotonic']-samples[0]['monotonic']
summary['bootvid_pc_samples']=sum(0xfc810000<=int(row['pc'],16)<0xfc813000 for row in samples)
print(json.dumps(summary,indent=2))
