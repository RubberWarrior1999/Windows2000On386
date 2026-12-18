"""Identify active boot modules and stack from saved v16 RAM, read-only."""
from pathlib import Path
import sys,json,struct
R=Path(__file__).resolve().parent
label=sys.argv[1]; out=R/'reports'/label
g={'__file__':str(R/'investigate_wait_threads.py')}
code=(R/'investigate_wait_threads.py').read_text().split('ep=uv(')[0].replace('installer-v10/ntoskrnl.exe','installer-v16/ntoskrnl.exe')
exec(compile(code,'helper','exec'),g)
read=g['read']; u=g['uv']; md=g['md']
cap=json.loads((out/'capture.json').read_text())
modules=[];head=0x804815c0;at=u(head);seen=set()
while at!=head and at not in seen:
 seen.add(at);assert len(seen)<512
 n=int.from_bytes(read(at+0x2c,2),'little');assert n<1024
 modules.append(dict(name=read(u(at+0x30),n).decode('utf-16le'),base=u(at+0x18),size=u(at+0x20)))
 at=u(at)
def owner(v):
 return next((dict(name=m['name'],base=hex(m['base']),rva=hex(v-m['base'])) for m in modules if m['base']<=v<m['base']+m['size']),None)
pcs=sorted(set(int(s['pc'],16) for s in cap['samples']))
owners={hex(v):owner(v) for v in pcs}
sample=cap['samples'][-1]; ebp=int(sample['registers']['ebp'],16); frames=[]
for _ in range(20):
 try:
  nxt=u(ebp);ret=u(ebp+4);frames.append(dict(ebp=hex(ebp),ret=hex(ret),owner=owner(ret)))
  if nxt<=ebp or nxt-ebp>0x10000:break
  ebp=nxt
 except Exception:break
dis={}
for v in pcs:
 try:dis[hex(v)]=[hex(i.address)+' '+i.mnemonic+' '+i.op_str for i in md.disasm(read(v,64),v)]
 except Exception:pass
report=dict(utc=cap['utc'],owners=owners,frames=frames,code=dis,modules=modules,read_only=True)
(out/'boot-stage.json').write_text(json.dumps(report,indent=2))
print(json.dumps({k:report[k] for k in ['utc','owners','frames']},indent=2))
