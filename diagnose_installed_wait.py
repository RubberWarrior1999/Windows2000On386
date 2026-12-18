"""Read-only saved-RAM module mapping and disassembly for installed UP boot."""
from pathlib import Path
import sys,struct,json
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
label=sys.argv[1];out=R/'reports'/label
ram=(out/'guest-ram.bin').read_bytes()
u=lambda a:struct.unpack_from('<I',ram,a)[0]
def phys(v):
 d=u(0x30000+4*(v>>22));assert d&1 and not d&0x80
 t=u((d&0xfffff000)+4*((v>>12)&1023));assert t&1
 return (t&0xfffff000)+(v&4095)
def read(v,n):
 b=bytearray()
 while n:
  k=min(n,4096-(v&4095));a=phys(v);b.extend(ram[a:a+k]);v+=k;n-=k
 return bytes(b)
uv=lambda v:int.from_bytes(read(v,4),'little')
p=pefile.PE(str(R/'installer-v7/ntoskrnl.exe'))
ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
head=0x804815c0;at=uv(head);entries=[]
while at!=head and len(entries)<200:
 b=read(at,0x44);length=int.from_bytes(b[0x2c:0x2e],'little');buf=int.from_bytes(b[0x30:0x34],'little');assert length<512
 entries.append(dict(entry=at,name=read(buf,length).decode('utf-16le'),base=int.from_bytes(b[0x18:0x1c],'little'),size=int.from_bytes(b[0x20:0x24],'little')))
 at=int.from_bytes(b[:4],'little')
print('MODULES',json.dumps([dict(name=x['name'],base=hex(x['base']),size=hex(x['size'])) for x in entries]))
cap=json.loads((out/'capture.json').read_text());samples=cap['samples']
def owner(v):return next((dict(name=e['name'],rva=hex(v-e['base'])) for e in entries if e['base']<=v<e['base']+e['size']),None)
md=Cs(CS_ARCH_X86,CS_MODE_32)
pcs=sorted(set(int(s['pc'],16) for s in samples))
print('SAMPLED MODULES',json.dumps({hex(v):owner(v) for v in pcs}))
start=0xfc8110b0
print('HOT CODE')
for i in md.disasm(read(start,0x140),start):print(hex(i.address),i.mnemonic,i.op_str)
frames=[];ebp=int(samples[-1]['registers']['ebp'],16)
for _ in range(20):
 try:
  nxt=uv(ebp);ret=uv(ebp+4);frames.append(dict(ebp=hex(ebp),ret=hex(ret),owner=owner(ret)))
  if nxt<=ebp or nxt-ebp>0x10000:break
  ebp=nxt
 except (AssertionError,struct.error):break
print('FRAMES',json.dumps(frames))
report=dict(modules=entries,sampled_pcs={hex(v):owner(v) for v in pcs},frames=frames)
(out/'wait-analysis.json').write_text(json.dumps(report,indent=2))
