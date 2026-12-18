from pathlib import Path
import json,sys,struct,hashlib,collections
O=Path(__file__).resolve().parent;R=O.parents[1]
sys.path[:0]=[str(R.parent/'nt4-386-audit'),str(R.parent/'xp486-cpuid/tools/python')]
from inspect_installed_boot import FAT16
import pefile,capstone
ram=(O/'guest-ram.bin').read_bytes();cap=json.loads((O/'capture.json').read_text());rt=json.loads((O/'runtime-v17.json').read_text())
def u(a):return struct.unpack_from('<I',ram,a)[0]
def read(v,n,pd=0x30000):
 b=b''
 while n:
  d=u(pd+4*(v>>22));assert d&1 and not d&128
  t=u((d&~4095)+4*((v>>12)&1023));assert t&1 or (t&0xc01)==0x800
  a=(t&~4095)+(v&4095);k=min(n,4096-(v&4095));assert a+k<=len(ram)
  b+=ram[a:a+k];v+=k;n-=k
 return b
def uv(v,pd=0x30000):return int.from_bytes(read(v,4,pd),'little')
proc=next(p for p in rt['processes'] if p['name']=='setup.exe');pd=int(proc['pd'],16);ep=int(proc['eprocess'],16)
peb=uv(ep+0x1b0);ldr=uv(peb+12,pd);head=ldr+12;at=uv(head,pd);mods=[]
for _ in range(200):
 if at==head:break
 b=read(at,0x34,pd);base=int.from_bytes(b[0x18:0x1c],'little');size=int.from_bytes(b[0x20:0x24],'little');length=int.from_bytes(b[0x2c:0x2e],'little');buf=int.from_bytes(b[0x30:0x34],'little');assert length<1000
 mods.append(dict(name=read(buf,length,pd).decode('utf-16le'),base=base,size=size));at=int.from_bytes(b[:4],'little')
fs=FAT16(R/'vm/windows2000-386-v17/windows2000-v17-2gb.img');binaries={};md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
def owner(v):
 m=next((m for m in mods if m['base']<=v<m['base']+m['size']),None)
 if not m:return None
 if m['name'] not in binaries:
  path='/WINNT.1/SYSTEM32/'+m['name'].upper();data=fs.content(path);pe=pefile.PE(data=data)
  binaries[m['name']]=(pe,data);(O/m['name']).write_bytes(data)
 pe,data=binaries[m['name']];rva=v-m['base'];exports=[e for e in getattr(getattr(pe,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if e.address<=rva and not e.forwarder and e.name]
 near=max(exports,key=lambda e:e.address) if exports else None
 return dict(module=m['name'],base=hex(m['base']),rva=hex(rva),nearest_export=near.name.decode(errors='replace') if near else None,offset_from_nearest_export=hex(rva-near.address) if near else None,sha256=hashlib.sha256(data).hexdigest())
sample=cap['samples'][-1];teb=int(sample['fs_base'],16)
try:sample_identity=dict(pid=uv(teb+0x20,pd),tid=uv(teb+0x24,pd),peb=hex(uv(teb+0x30,pd)))
except AssertionError:sample_identity=None
frames=[];frame=int(sample['registers']['ebp'],16)
for _ in range(40):
 try:
  nxt=uv(frame,pd);ret=uv(frame+4,pd);frames.append(dict(ebp=hex(frame),ret=hex(ret),owner=owner(ret)))
  if nxt<=frame or nxt-frame>0x10000:break
  frame=nxt
 except AssertionError:break
samples=[dict(pc=s['pc'],oldpc=s['oldpc'],owner=owner(int(s['pc'],16))) for s in cap['samples']]
contexts=[]
for a in sorted({int(s['pc'],16) for s in cap['samples'] if int(s['pc'],16)<0x80000000}|{int(f['ret'],16)-8 for f in frames if f['owner']}):
 try:contexts.append(dict(address=hex(a),owner=owner(a),code=[dict(address=hex(i.address),bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for i in md.disasm(read(a,80,pd),a)]))
 except AssertionError:pass
fs.close()
report=dict(process=proc,sample_identity=sample_identity,loaded_modules=mods,samples=samples,frames=frames,contexts=contexts,read_only=True,live_nonatomic=True)
(O/'final-tasks-analysis.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
print(json.dumps(dict(sample_identity=sample_identity,sample_owners=dict(collections.Counter(s['owner']['module'] if s['owner'] else 'kernel/unmapped' for s in samples)),frames=frames),indent=2))
