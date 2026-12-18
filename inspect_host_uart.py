"""Read-only host UART candidates, validated by serial_device back pointer."""
from pathlib import Path
import sys,ctypes as C,struct,json,datetime,hashlib
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid'))
import probe_guest_memory as p
pid=int(sys.argv[1]);label=sys.argv[2]
assert label.replace('-','').isalnum()
assert hashlib.sha256((R/'emulator52/86Box.exe').read_bytes()).hexdigest()=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9'
h=p.k.OpenProcess(0x410,False,pid);assert h
try:
 name=C.create_unicode_buffer(32768);n=p.W.DWORD(32768)
 assert p.k.QueryFullProcessImageNameW(h,0,name,C.byref(n))
 assert Path(name.value).resolve()==(R/'emulator52/86Box.exe').resolve()
 regions=list(p.regions(h));found=[];scanned=0
 for r in regions:
  if r.Type!=0x20000 or r.Protect!=4:continue
  for off in range(0,r.RegionSize,1<<20):
   sz=min((1<<20)+512,r.RegionSize-off)
   try:b=p.read(h,r.BaseAddress+off,sz)
   except OSError:continue
   scanned+=sz;pos=0
   while True:
    pos=b.find(b'\xf8\x03',pos)
    if pos<0:break
    start=pos-26;pos+=1
    if start<0 or start+256>len(b):continue
    a=r.BaseAddress+off+start;v=b[start:start+256]
    if a%8 or v[12]!=4 or v[13]>8 or v[14]!=0 or v[16]>1:continue
    pointers=[]
    for at in range(48,256,8):
     ptr=struct.unpack_from('<Q',v,at)[0]
     if ptr<0x10000 or ptr>0x7fffffffffff:continue
     try:sd=p.read(h,ptr,56)
     except OSError:continue
     if struct.unpack_from('<Q',sd,48)[0]==a:
      pointers.append(dict(offset=at,sd=hex(ptr),sd_bytes=sd.hex()))
    if not pointers:continue
    fields=dict(zip(['lsr','thr','mctrl','rcr','iir','ier','lcr','msr','dat','int_status','scratch','fcr','irq','type','inst','transmit_enabled','fifo_enabled','bits','data_bits','baud_cycles','txsr','txsr_empty','msr_set','irq_state'],v[:24]))
    fields.update(dlab=struct.unpack_from('<H',v,24)[0],base=hex(struct.unpack_from('<H',v,26)[0]),dlab_selected=bool(v[6]&128),rcvr_fifo=hex(struct.unpack_from('<Q',v,32)[0]))
    fifo=p.read(h,struct.unpack_from('<Q',v,32)[0],216)
    ff=dict(zip(['start','end','trigger_len','len','empty','overrun','full','ready','d_empty','d_overrun','d_full','d_ready'],struct.unpack_from('<12i',fifo)))
    ff['bytes']=fifo.hex()
    found.append(dict(address=hex(a),fields=fields,fifo=ff,back_pointer=pointers,bytes=v.hex()))
 report=dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),pid=pid,process=name.value,candidates=found,scanned_bytes=scanned,read_only=True,non_atomic=True)
finally:p.k.CloseHandle(h)
out=R/'reports'/label;out.mkdir(exist_ok=True)
(out/'host-uart.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2))
