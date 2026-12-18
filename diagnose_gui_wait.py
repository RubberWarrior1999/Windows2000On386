"""Read-only guest disk and saved-RAM diagnosis. Never edits the running VM."""
from pathlib import Path
import sys,struct,json,hashlib,re
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'nt4-386-audit'),str(R.parent/'xp486-cpuid/tools/python')]
from inspect_installed_boot import FAT16
import pefile,capstone
label=sys.argv[1];out=R/'reports'/label
cap=json.loads((out/'capture.json').read_text());ram=(out/'guest-ram.bin').read_bytes()
iteration=int(sys.argv[2]) if len(sys.argv)>2 else 10
fs=FAT16(R/f'vm/windows2000-386-v{iteration}/windows2000-v{iteration}-2gb.img')
modules=[];logs={};md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
for name,e in fs.files.items():
 if name.startswith('/WINNT.1/') and name.endswith('.LOG') and any(x in name for x in ['SETUP','DEBUG']):
  b=fs.content(name);s=b.decode('utf-16' if b.startswith(b'\xff\xfe') else 'cp1252',errors='replace')
  s=re.sub(r'(?i)\b[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}\b','[REDACTED]',s)
  s=re.sub(r'(?im)^.*(?:ProductKey|Product Key|ProductID|Product ID).*$', '[REDACTED]',s)
  logs[name]=dict(size=len(b),sha256=hashlib.sha256(b).hexdigest(),tail=s.splitlines()[-25:])
 if name.startswith('/WINNT.1/SYSTEM32/') and name.count('/')==3 and name.endswith(('.DLL','.EXE')) and e['size']>4096:
  head=fs.read(fs.dataat+(e['cluster']-2)*fs.spc*fs.bps,4096)
  try:
   p=pefile.PE(data=head,fast_load=True)
   modules.append(dict(name=name,base=p.OPTIONAL_HEADER.ImageBase,size=p.OPTIONAL_HEADER.SizeOfImage))
  except pefile.PEFormatError:pass
print('LOGS',json.dumps(logs,indent=2))
pcs=sorted(set(int(s['pc'],16) for s in cap['samples']))
owners={hex(pc):[m['name'] for m in modules if m['base']<=pc<m['base']+m['size']] for pc in pcs}
print('PC OWNERS (preferred bases)',json.dumps(owners,indent=2))
u=lambda a:struct.unpack_from('<I',ram,a)[0]
def read(pd,v,n):
 result=b''
 while n:
  d=u(pd+4*(v>>22));assert d&1 and not d&128
  t=u((d&0xfffff000)+4*((v>>12)&1023));assert t&1
  k=min(n,4096-(v&4095));a=(t&0xfffff000)+(v&4095);assert a+k<=len(ram)
  result+=ram[a:a+k];v+=k;n-=k
 return result
# NT's page-directory self mapping plus the sampled TEB self pointer identifies
# the sampled user address space, without assuming the old boot CR3.
teb=int(cap['samples'][-1]['fs_base'],16);pds=[]
for pd in range(0,len(ram),4096):
 if u(pd+0xc00)&0xfffff001!=pd|1:continue
 try:
  if int.from_bytes(read(pd,teb+0x18,4),'little')==teb:pds.append(pd)
 except (AssertionError,struct.error):pass
print('PAGE DIRECTORIES',list(map(hex,pds)))
details=[]
for pd in pds:
 uv=lambda v:int.from_bytes(read(pd,v,4),'little')
 try:
  peb=uv(teb+0x30);ldr=uv(peb+12);head=ldr+12;at=uv(head);loaded=[]
  for _ in range(150):
   if at==head:break
   b=read(pd,at,0x34);base=int.from_bytes(b[0x18:0x1c],'little');size=int.from_bytes(b[0x20:0x24],'little')
   length=int.from_bytes(b[0x2c:0x2e],'little');buf=int.from_bytes(b[0x30:0x34],'little');assert length<1000
   loaded.append(dict(name=read(pd,buf,length).decode('utf-16le'),base=base,size=size));at=int.from_bytes(b[:4],'little')
  def owner(v):return next((dict(name=m['name'],rva=hex(v-m['base'])) for m in loaded if m['base']<=v<m['base']+m['size']),None)
  frames=[];ebp=int(cap['samples'][-1]['registers']['ebp'],16)
  for _ in range(25):
   nxt=uv(ebp);ret=uv(ebp+4);frames.append(dict(ebp=hex(ebp),ret=hex(ret),owner=owner(ret)))
   if nxt<=ebp or nxt-ebp>0x10000:break
   ebp=nxt
  code={}
  for a in sorted(set([int(cap['samples'][-1]['pc'],16)]+[int(f['ret'],16)-16 for f in frames])):
   try:code[hex(a)]=[f'{i.address:08x}: {i.mnemonic} {i.op_str}' for i in md.disasm(read(pd,a,80),a)]
   except (AssertionError,struct.error):pass
  detail=dict(pd=hex(pd),loaded=loaded,frames=frames,code=code);details.append(detail)
  print('STACK AND CODE',json.dumps(dict(pd=hex(pd),frames=frames,code=code),indent=2))
 except (AssertionError,struct.error) as exc:print('Unstable address space',hex(pd),str(exc))
report=dict(read_only=True,live_disk_not_atomic=True,logs=logs,preferred_owners=owners,address_spaces=details)
(out/'gui-diagnosis.json').write_text(json.dumps(report,indent=2))
fs.close()
