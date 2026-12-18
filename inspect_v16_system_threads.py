"""Read-only System KTHREAD and saved stack analysis for v16 captures."""
from pathlib import Path
import sys,json,struct
R=Path(__file__).resolve().parent;label=sys.argv[1];out=R/'reports'/label
g={'__file__':str(R/'investigate_wait_threads.py')}
exec(compile((R/'investigate_wait_threads.py').read_text().split('ep=uv(')[0].replace('installer-v10/ntoskrnl.exe','installer-v16/ntoskrnl.exe'),'helper','exec'),g)
read=g['read'];u=g['uv'];p=g['p'];md=g['md'];ex=g['ex']
modules=json.loads((out/'boot-stage.json').read_text())['modules']
def owner(v):
 return next((dict(name=m['name'],rva=hex(v-m['base'])) for m in modules if m['base']<=v<m['base']+m['size']),None)
ep=u(ex['PsInitialSystemProcess']);head=ep+0x50;at=u(head);seen=set();threads=[]
prcb=u(0xffdff020);current=u(prcb+4)
while at!=head and at not in seen:
 seen.add(at);assert len(seen)<150;th=at-0x1a4
 assert read(th,1)==b'\x06' and u(th+0x44)==ep
 top=u(th+0x18);ks=u(th+0x28)
 row=dict(thread=hex(th),current=th==current,state=read(th+0x2d,1)[0],kernel_stack=hex(ks),stack_top=hex(top),wait_reason=read(th+0x5b,1)[0])
 if 0<top-ks<0x10000:
  words=struct.unpack('<'+'I'*((top-ks)//4),read(ks,(top-ks)//4*4))
  row['stack_code_candidates']=[dict(at=hex(ks+i*4),value=hex(v),owner=owner(v)) for i,v in enumerate(words) if owner(v)]
  row['stack_words']=[hex(v) for v in words]
 wb=u(th+0x58)
 if row['state']==5 and wb:
  obj=u(wb+12);row['wait']=dict(block=hex(wb),object=hex(obj),type=read(obj,1)[0],signal=u(obj+4))
 threads.append(row);at=u(at)
report=dict(system=hex(ep),current=hex(current),threads=threads,read_only=True)
(out/'system-threads.json').write_text(json.dumps(report,indent=2))
print(json.dumps({**report,'threads':[{k:v for k,v in t.items() if k!='stack_words'} for t in threads]},indent=2))
