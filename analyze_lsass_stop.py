"""Decode LSASS diagnostic stops from a read-only RAM capture."""
from pathlib import Path
import sys,struct,json
R=Path(__file__).resolve().parent
label=sys.argv[1];out=R/'reports'/label
g={'__file__':str(R/'investigate_wait_threads.py')}
exec(compile((R/'investigate_wait_threads.py').read_text().split('ep=uv(')[0],'helper','exec'),g)
ram=g['ram'];read=g['read'];uv=g['uv'];md=g['md'];cap=json.loads((out/'capture.json').read_text())
sample=next(s for s in cap['samples'] if int(s['pc'],16) in [0x10012af,0x10012f2,0x10015b6])
ep=uv(g['ex']['PsInitialSystemProcess']);head=ep+0xa0;node=head;seen=set();found=[]
while node not in seen:
 seen.add(node);ep=node-0xa0
 if read(ep,1)!=b'\x03':break
 name=read(ep+0x1fc,16).split(b'\0')[0].decode()
 if name=='lsass.exe':found.append((ep,uv(ep+0x18)))
 node=uv(node)
assert len(found)==1;ep,pd=found[0]
u=lambda a:uv(a,pd);rd=lambda a,n:read(a,n,pd)
peb=u(int(sample['fs_base'],16)+0x30);ldr=u(peb+12);head=ldr+12;node=u(head);mods=[]
while node!=head:
 length=int.from_bytes(rd(node+0x2c,2),'little');name=rd(u(node+0x30),length).decode('utf-16le')
 mods.append({'name':name,'base':u(node+0x18),'size':u(node+0x20)});node=u(node)
def owner(a):return next(({'name':m['name'],'rva':hex(a-m['base'])} for m in mods if m['base']<=a<m['base']+m['size']),None)
report={'sample':sample,'eprocess':hex(ep),'pid':uv(ep+0x9c),'pd':hex(pd),'modules':mods}
pc=int(sample['pc'],16);ebp=int(sample['registers']['ebp'],16)
if pc in [0x10012af,0x10012f2]:
 pointers=u(ebp-0x14);er=u(pointers);ctx=u(pointers+4)
 report['exception']={'record':hex(er),'context':hex(ctx),'code':hex(u(er)),'flags':hex(u(er+4)),'address':hex(u(er+12)),'owner':owner(u(er+12)),'parameters':[hex(u(er+20+4*i)) for i in range(min(u(er+16),15))]}
 regs={name:hex(u(ctx+off)) for name,off in [('edi',0x9c),('esi',0xa0),('ebx',0xa4),('edx',0xa8),('ecx',0xac),('eax',0xb0),('ebp',0xb4),('eip',0xb8),('eflags',0xc0),('esp',0xc4)]};report['exception']['registers']=regs;ebp=int(regs['ebp'],16);fault=u(er+12)
 report['exception']['code_bytes']=rd(fault,32).hex();report['exception']['disassembly']=[f'{i.address:08x} {i.mnemonic} {i.op_str}' for i in md.disasm(rd(fault,64),fault)]
else:report['initializer_return_esi']=sample['registers']['esi']
frames=[]
for _ in range(30):
 try:
  nxt=u(ebp);ret=u(ebp+4);frames.append({'ebp':hex(ebp),'return':hex(ret),'owner':owner(ret),'args':[hex(u(ebp+8+4*i)) for i in range(4)]})
  if nxt<=ebp or nxt-ebp>0x10000:break
  ebp=nxt
 except (AssertionError,struct.error):break
report['frames']=frames
(out/'lsass-stop.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
