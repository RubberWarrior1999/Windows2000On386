"""Offline W2K process/thread wait inspection with structural validation."""
from pathlib import Path
import sys,struct,json
R=Path(__file__).resolve().parent;sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile,capstone
label=sys.argv[1];out=R/'reports'/label;ram=(out/'guest-ram.bin').read_bytes()
def read(v,n,pd=0x30000):
 result=b''
 while n:
  d=struct.unpack_from('<I',ram,pd+4*(v>>22))[0];assert d&1 and not d&128
  t=struct.unpack_from('<I',ram,(d&~4095)+4*((v>>12)&1023))[0];assert t&1 or (t&0xc01)==0x800
  k=min(n,4096-(v&4095));a=(t&~4095)+(v&4095);assert a+k<=len(ram)
  result+=ram[a:a+k];v+=k;n-=k
 return result
def uv(v,pd=0x30000):return int.from_bytes(read(v,4,pd),'little')
p=pefile.PE(str(R/'installer-v10/ntoskrnl.exe'));p.relocate_image(0x80400000);ex={s.name.decode():s.address+0x80400000 for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name};md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
ep=uv(ex['PsInitialSystemProcess']);start=ep+0xa0;node=start;seen=set();processes=[]
while node not in seen:
 seen.add(node);ep=node-0xa0
 if read(ep,1)!=b'\x03':
  assert uv(node)==start, 'Unexpected process list terminator'
  break
 name=read(ep+0x1fc,16).split(b'\0')[0].decode('ascii');pd=uv(ep+0x18)
 proc=dict(address=hex(ep),name=name,pid=uv(ep+0x9c),pd=hex(pd));print('PROCESS',proc,flush=True)
 if name.lower() in ['setup.exe','winlogon.exe','csrss.exe','services.exe']:
  head=ep+0x50;at=uv(head);threads=[];visited=set()
  while at!=head and at not in visited:
   visited.add(at);assert len(visited)<150
   choices=[]
   for off in range(0x100,0x240,4):
    th=at-off
    try:
     if read(th,1)==b'\x06' and uv(th+0x44)==ep:choices.append((th,off))
    except (AssertionError,struct.error):pass
   assert len(choices)==1,(hex(at),choices)
   th,off=choices[0];data=read(th,0x240);end=uv(th+0x18);ks=uv(th+0x28)
   row=dict(address=hex(th),thread_list_offset=hex(off),state=data[0x2d],kernel_stack=hex(ks),stack_top=hex(end),structure_dwords={hex(i):hex(int.from_bytes(data[i:i+4],'little')) for i in range(0x20,0x90,4)})
   try:
    stack=read(ks,min(end-ks,8192),pd) if 0<end-ks<0x10000 else b''
    row['kernel_stack_words']=[hex(x) for x in struct.unpack('<'+'I'*(len(stack)//4),stack[:len(stack)//4*4])]
    row['trap_tail']=[hex(x) for x in struct.unpack('<40I',read(end-160,160,pd))]
   except (AssertionError,struct.error):row['stack_not_resident']=True
   threads.append(row);print('THREAD',json.dumps({k:v for k,v in row.items() if k!='kernel_stack_words'}),flush=True);at=uv(at)
  proc['threads']=threads
 processes.append(proc);node=uv(node)
report=dict(processes=processes,read_only=True,notes='Image/pid offsets derived from this kernel getters; thread list offset checked by dispatcher type and owning KPROCESS. Transition pages accepted for offline stack forensics.')
(out/'threads.json').write_text(json.dumps(report,indent=2))
print('WAIT CODE')
for i in md.disasm(p.get_data(ex['KeWaitForSingleObject']-0x80400000,580),ex['KeWaitForSingleObject']):print(hex(i.address),i.mnemonic,i.op_str)
