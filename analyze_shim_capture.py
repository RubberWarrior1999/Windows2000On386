"""Offline guest-only diagnostics: shim counters, video text, modules and fault."""
from pathlib import Path
import sys,struct,json
import build_kernel_386 as core
import pefile
R=Path(__file__).resolve().parent;label=sys.argv[1];iteration=int(sys.argv[2]);ram=(R/'reports'/label/'guest-ram.bin').read_bytes()
u=lambda x:struct.unpack_from('<I',ram,x)[0]
man=json.loads((R/f'installer-v{iteration}/ntkrnlmp.exe.manifest.json').read_text())
stats=dict(zip(man['stats_fields'],struct.unpack_from('<11I',ram,0x400000+man['stats_rva'])))
print('STATS',json.dumps({k:hex(v) if 'eip' in k or 'address' in k or 'frame' in k else v for k,v in stats.items()}))
text='\n'.join(bytes(ram[0xb8000+y*160:0xb8000+(y+1)*160:2]).decode('cp437').rstrip() for y in range(25))
if text.count('\x00')<100:print('GUEST VGA TEXT\n'+text)
else:print('Guest VGA text not represented in ordinary RAM (device aperture)')
# Setup loader's directory commonly stays at physical 0x30000; derive each
# mapping independently and never assume a kernel virtual address is physical.
def phys(v):
 d=u(0x30000+4*(v>>22));assert d&1
 t=u((d&0xfffff000)+4*((v>>12)&1023));assert t&1
 return (t&0xfffff000)+(v&4095)
def readv(v,n):return b''.join(ram[phys(v+i):phys(v+i)+1] for i in range(n))
def uv(v):return int.from_bytes(readv(v,4),'little')
def walk(head):
 entries=[];at=uv(head)
 for _ in range(512):
  if at==head:break
  if any(x['entry']==at for x in entries):break
  b=readv(at,0x44);length=int.from_bytes(b[0x2c:0x2e],'little');buf=int.from_bytes(b[0x30:0x34],'little')
  assert length<512
  name=readv(buf,length).decode('utf-16le')
  entries.append(dict(entry=at,name=name,base=int.from_bytes(b[0x18:0x1c],'little'),size=int.from_bytes(b[0x20:0x24],'little'),checksum=int.from_bytes(b[0x40:0x44],'little')))
  at=int.from_bytes(b[:4],'little')
 return entries
entries=[]
for head in [0x80485bc0,0x80085000]:
 try:
  found=walk(head);print('MODULE LIST',hex(head),len(found),'entries');entries.extend(found)
 except (AssertionError,struct.error,UnicodeError,IndexError) as e:print('Module list unavailable',hex(head),type(e).__name__)
fault=stats.get('first_native_eip',0)
if fault:
 try:print('FIRST UNHANDLED',hex(fault),readv(fault,16).hex())
 except (AssertionError,struct.error):pass
 for entry in entries:
  if entry['base']<=fault<entry['base']+entry['size']:
   rva=fault-entry['base'];print('FAULT MODULE',entry['name'],'RVA',hex(rva))
   source=R/'expanded'/entry['name']
   if source.exists():
    p=pefile.PE(str(source));md=core.Cs(core.CS_ARCH_X86,core.CS_MODE_32)
    for i in md.disasm(p.get_data(rva,30),fault):print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
report=dict(stats=stats,guest_text=text,modules=entries,first_unhandled=fault)
(R/'reports'/label/'shim-analysis.json').write_text(json.dumps(report,indent=2))
