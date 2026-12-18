"""Resolve sampled live guest PCs using saved RAM, resident loader and exact disk exports."""
from pathlib import Path
import sys,json,struct,collections,hashlib
R=Path(__file__).resolve().parent;sys.path[:0]=[str(R.parent/'xp486-cpuid/tools/python'),str(R.parent/'nt4-386-audit')]
import pefile
from inspect_installed_boot import FAT16
label=sys.argv[1];O=R/'reports'/label
ram=(O/'guest-ram.bin').read_bytes();cap=json.loads((O/'capture.json').read_text());rt=json.loads((O/'runtime-v17.json').read_text())
def u(a):return struct.unpack_from('<I',ram,a)[0]
def read(v,n,pd=0x30000):
 b=b''
 while n:
  d=u(pd+4*(v>>22));assert d&1 and not d&128
  t=u((d&~4095)+4*((v>>12)&1023));assert t&1 or (t&0xc01)==0x800
  k=min(n,4096-(v&4095));a=(t&~4095)+(v&4095);assert a+k<=len(ram)
  b+=ram[a:a+k];v+=k;n-=k
 return b
def uv(v,pd=0x30000):return int.from_bytes(read(v,4,pd),'little')
proc=next(p for p in rt['processes'] if p['name']=='setup.exe');pd=int(proc['pd'],16);ep=int(proc['eprocess'],16)
peb=uv(ep+0x1b0);ldr=uv(peb+12,pd);head=ldr+12;at=uv(head,pd);modules=[]
for _ in range(150):
 if at==head:break
 b=read(at,0x34,pd);base=int.from_bytes(b[0x18:0x1c],'little');size=int.from_bytes(b[0x20:0x24],'little');n=int.from_bytes(b[0x2c:0x2e],'little');buf=int.from_bytes(b[0x30:0x34],'little');assert n<1000
 modules.append({'name':read(buf,n,pd).decode('utf-16le'),'base':base,'size':size});at=int.from_bytes(b[:4],'little')
f=FAT16(R/'vm/windows2000-386-v17/windows2000-v17-2gb.img');exports={};identities={}
try:
 for m in modules:
  path='/WINNT.1/SYSTEM32/'+m['name'].upper()
  if path not in f.files:continue
  raw=f.content(path)
  try:p=pefile.PE(data=raw)
  except pefile.PEFormatError:continue
  exports[m['name']]=sorted((s.address,s.name.decode(errors='replace')) for s in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if s.name and not s.forwarder)
  identities[m['name']]={'path':path,'sha256':hashlib.sha256(raw).hexdigest(),'size_of_image':p.OPTIONAL_HEADER.SizeOfImage,'resident_size_match':m['size']==p.OPTIONAL_HEADER.SizeOfImage}
finally:f.close()
def owner(v):
 for m in modules:
  if m['base']<=v<m['base']+m['size']:
   rva=v-m['base'];before=[(a,n) for a,n in exports.get(m['name'],[]) if a<=rva]
   a,n=before[-1] if before else (0,None)
   return {'module':m['name'],'rva':hex(rva),'nearest_preceding_export':n,'offset_from_export':hex(rva-a),'note':'Nearest export alone does not establish function bounds.'}
 return None
samples=[];frames=[]
for s in cap['samples']:
 row={'pc':s['pc'],'owner':owner(int(s['pc'],16))}
 if int(s['fs_base'],16)!=0xffdff000:
  try:row['teb_pid']=uv(int(s['fs_base'],16)+0x20,pd);row['teb_tid']=uv(int(s['fs_base'],16)+0x24,pd)
  except AssertionError:pass
 samples.append(row)
for s in reversed(cap['samples']):
 if s['cs_selector']!='0x1b':continue
 ebp=int(s['registers']['ebp'],16)
 try:
  trace=[]
  for _ in range(30):
   nxt=uv(ebp,pd);ret=uv(ebp+4,pd);trace.append({'ebp':hex(ebp),'ret':hex(ret),'owner':owner(ret)})
   if nxt<=ebp or nxt-ebp>0x10000:break
   ebp=nxt
  frames.append({'sample':s['index'],'frames':trace})
 except (AssertionError,struct.error):continue
 if len(frames)>=3:break
stack_candidates=[]
lastuser=next(s for s in reversed(cap['samples']) if s['cs_selector']=='0x1b')
esp=int(lastuser['registers']['esp'],16)
for slot in range(esp&~3,(esp&~4095)+0x6000,4):
 try:
  ret=uv(slot,pd);o=owner(ret)
  if not o:continue
  call=read(ret-6,6,pd)
  if call[1]==0xe8 or call[:2]==b'\xff\x15':
   stack_candidates.append({'slot':hex(slot),'ret':hex(ret),'owner':o,'preceding_bytes':call.hex(),'note':'Stack word consistent with return after CALL, not a proven frame.'})
 except (AssertionError,struct.error):continue
report={'capture':label,'utc':cap['utc'],'process':proc,'peb':hex(peb),'modules':modules,'identities':identities,'samples':samples,'stacks':frames,'stack_call_return_candidates':stack_candidates,'read_only':True,'live_nonatomic':True}
(O/'sample-resolution.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
print(json.dumps({'utc':cap['utc'],'samples':samples,'stacks':frames,'stack_call_return_candidates':stack_candidates},indent=2))
