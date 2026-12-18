"""Read-only Winlogon loader modules from one saved control-VM RAM snapshot."""
from pathlib import Path
import json,struct,sys
R=Path(__file__).resolve().parent
folder=R/'reports'/sys.argv[1]
ram=(folder/sys.argv[2]).read_bytes()
assert len(ram)==32<<20
pd=0x15cb000;ep=0xff03f4a0
def read(v,n):
 result=b''
 while n:
  d=struct.unpack_from('<I',ram,pd+4*(v>>22))[0]
  assert d&1 and not d&128,('PDE',hex(v))
  t=struct.unpack_from('<I',ram,(d&~4095)+4*((v>>12)&1023))[0]
  assert t&1 or (t&0xc01)==0x800,('PTE',hex(v))
  k=min(n,4096-(v&4095));at=(t&~4095)+(v&4095)
  result+=ram[at:at+k];v+=k;n-=k
 return result
def u(v):return struct.unpack('<I',read(v,4))[0]
assert read(ep+0x1fc,16).split(b'\0')[0]==b'winlogon.exe'
peb=u(ep+0x1b0);ldr=u(peb+0xc);head=ldr+0xc;node=u(head);seen=set();mods=[]
while node!=head and node not in seen and len(seen)<80:
 seen.add(node)
 length=int.from_bytes(read(node+0x2c,2),'little')
 name=read(u(node+0x30),length).decode('utf-16le','replace')
 mods.append(dict(name=name,base=hex(u(node+0x18))))
 node=u(node)
report=dict(snapshot=str(folder/sys.argv[2]),read_only=True,winlogon_eprocess=hex(ep),pd=hex(pd),peb=hex(peb),modules=mods)
out=folder/(sys.argv[2]+'.modules.json');out.write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2))
