"""Independent real W2K #UD-entry/IRETD differential tests for user atomics.

Actual final kernel bytes build and restore KTRAP_FRAME. Hardware delivery is
supplied as a CPU exception stack; PTE admission is modeled, with no paging.
No VM mutation. Compare final user state to native instruction execution.
"""
from pathlib import Path
import sys,json,struct,hashlib
R=Path(__file__).resolve().parent
N=int(next((x.split('=')[1] for x in sys.argv if x.startswith('--iteration=')),'10'))
sys.path[:0]=[str(R.parent/'xp486-cpuid'),str(R.parent/'xp486-cpuid/tools/python')]
from test_trap_entry import descriptor
import pefile
from unicorn_page_mapping import map_unmapped_pages
from unicorn import *
from unicorn.x86_const import *
BASE=0x80400000
regs=dict(eax=UC_X86_REG_EAX,ecx=UC_X86_REG_ECX,edx=UC_X86_REG_EDX,ebx=UC_X86_REG_EBX,esp=UC_X86_REG_ESP,ebp=UC_X86_REG_EBP,esi=UC_X86_REG_ESI,edi=UC_X86_REG_EDI)
raw=(R/f'installer-v{N}/ntoskrnl.exe').read_bytes();m=json.loads((R/f'installer-v{N}/ntoskrnl.exe.manifest.json').read_text())
assert hashlib.sha256(raw).hexdigest()==m['output_sha256']
p=pefile.PE(data=raw);ex={s.name.decode():s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name};p.relocate_image(BASE);payload=p.get_memory_mapped_image()
ram=(R/'reports/v10-indirect-oct08-a/guest-ram.bin').read_bytes();pd=0x18ab000
def rv(v,n):
 d=struct.unpack_from('<I',ram,pd+(v>>22)*4)[0];assert d&1
 t=struct.unpack_from('<I',ram,(d&~4095)+((v>>12)&1023)*4)[0];assert t&1 and (v&4095)+n<=4096
 a=(t&~4095)+(v&4095);return ram[a:a+n]
idt=int.from_bytes(rv(0xffdff038,4),'little');lo,sel,attr,hi=struct.unpack('<4H',rv(idt+48,8));entry=lo|(hi<<16);assert sel==8 and BASE<=entry<BASE+len(payload)
print('Real guest #UD entry',hex(entry),flush=True)
items=[x for x in m['items'] if x.get('domain')=='user' and x.get('module_name') in ['ntdll.dll','kernel32.dll']+(['shlwapi.dll','shell32.dll','ole32.dll','comctl32.dll','syssetup.dll','setupapi.dll'] if N>=14 else []) and not x.get('instruction_relocations')]
if N>=15:items += [x for x in m['items'] if x.get('module_name')=='esent.dll' and x['rva']==0x60f4d]
if N>=16:
 items += [x for x in m['items'] if x.get('module_name')=='afd.sys' and x['rva'] in [0x1166d,0x125e6]]
if N>=18:items += [x for x in m['items'] if x.get('source_path','').startswith('v18-audit/') and not x.get('instruction_relocations')]
rows=[]
for item in items:
 for seed in range(8):
  driver=item.get('domain')=='driver';driver_base=0xfec41000
  ip=(driver_base if driver else item['preferred_base'])+item['rva'];code=bytes.fromhex(item['bytes'])
  cx8=item['op']=='cmpxchg8b';width=8 if cx8 else 4;oldhi=0x76543210^seed
  stack,gdt,kpcr,ustack,teb,thread,data=0x30000000,0x32000000,0xffdff000,0x34000000,0x35000000,0x36000000,0x37000128
  values=dict(eax=0x12345678,ecx=0x89123456,edx=0x23456789,ebx=0xabcdef01,esp=ustack+0xf000,ebp=0x13572468,esi=0x24681357,edi=0x98765432)
  if driver:values['esp']=stack+0xf000
  values[item.get('source_register','eax')]=[0,1,0xffffffff,0x7fffffff,0x80000000,17,0x12345678,0xff][seed]
  ea=None;old=[0,0xffffffff,1,0x80000000,0x7fffffff,0xfffffffe,0x12345678,0x100][seed]
  if 'memory' in item:
   mem=item['memory'];b=mem['base'];idx=mem['index'];disp=mem['displacement'];scale=mem['scale']
   if idx and idx!='esp':values[idx]=0
   if b and b!='esp':values[b]=((data-disp)//(scale+1) if b==idx else data-disp-(values.get(idx,0)*scale if idx else 0))&0xffffffff
   ea=(disp+(values[b] if b else 0)+(values[idx]*scale if idx else 0))&0xffffffff
   if cx8:
    values['eax']=old^(0x80000000 if seed%4 in [1,3] else 0)
    values['edx']=oldhi^(0x80000000 if seed%4 in [2,3] else 0)
   if item['op']=='cmpxchg':
    if b=='eax' or idx=='eax':old=values['eax'] if seed%2==0 else values['eax']^0x80000000
    else:values['eax']=old if seed%2==0 else old^0x80000000
  elif item['op']=='cmpxchg':
   old=values[item['dest_register']];values['eax']=old if seed%2==0 else old^0x80000000
  flags=0x202|([0,0x8d5,0x400,0xcd5,0x40,0x800,0x15,0x490][seed])
  def fresh(patched=False):
   u=Uc(UC_ARCH_X86,UC_MODE_32);mapped=set()
   if patched:u.ctl_set_cpu_model(UC_CPU_X86_486)
   def mapping(at,n):
    map_unmapped_pages(u,mapped,at,n)
   mapping(ip,len(code));u.mem_write(ip,code);mapping(stack if driver else ustack,65536)
   if ea is not None:
    mapping(ea,width);u.mem_write(ea,struct.pack('<II',old,oldhi) if cx8 else struct.pack('<I',old))
   for n,r in regs.items():u.reg_write(r,values[n])
   u.reg_write(UC_X86_REG_EFLAGS,flags)
   return u,mapping
  reference,_=fresh();reference.emu_start(ip,ip+len(code),count=1)
  expected={n:reference.reg_read(r) for n,r in regs.items()};wantedflags=reference.reg_read(UC_X86_REG_EFLAGS)
  wantedmem=bytes(reference.mem_read(ea,width)) if ea is not None else None
  u,mapping=fresh(True)
  mapping(BASE,len(payload));u.mem_write(BASE,payload)
  for a,n in [(stack,65536),(gdt,4096),(kpcr,4096),(teb,4096),(thread,4096)]:mapping(a,n)
  for a,b in {8:descriptor(0,0x9a),16:descriptor(0,0x92),24:descriptor(0,0xfa),32:descriptor(0,0xf2),48:descriptor(kpcr,0x92),56:descriptor(teb,0xf2)}.items():u.mem_write(gdt+a,b)
  u.reg_write(UC_X86_REG_GDTR,(0,gdt,4095,0))
  for r,v in [(UC_X86_REG_CS,8),(UC_X86_REG_SS,16),(UC_X86_REG_DS,0x10 if driver else 0x23),(UC_X86_REG_ES,0x10 if driver else 0x23),(UC_X86_REG_FS,0x30 if driver else 0x3b),(UC_X86_REG_GS,0)]:u.reg_write(r,v)
  u.mem_write(kpcr,struct.pack('<III',0xffffffff,stack+65536,stack));u.mem_write(kpcr+0x124,struct.pack('<I',thread));u.mem_write(kpcr+0x138,b'\x03')
  u.mem_write(BASE+ex['KeNumberProcessors'],b'\x01');u.mem_write(BASE+ex['MmUserProbeAddress'],struct.pack('<I',0x7fff0000))
  for va in [ip]+([ea] if ea is not None else []):
   pde=0xc0300000+(va>>22)*4;pte=0xc0000000+((va>>10)&0x3ffffc);mapping(pde,4);mapping(pte,4)
   u.mem_write(pde,struct.pack('<I',0x01000007));u.mem_write(pte,struct.pack('<I',0x01100007))
  if item.get('header_guard'):
   va=item['preferred_base'];mapping(va,4096);u.mem_write(va,(R/'expanded'/item['source_path']).read_bytes()[:4096])
   pde=0xc0300000+(va>>22)*4;pte=0xc0000000+((va>>10)&0x3ffffc);mapping(pde,4);mapping(pte,4)
   u.mem_write(pde,struct.pack('<I',0x01000007));u.mem_write(pte,struct.pack('<I',0x01100005))
  if driver:
   head=BASE+0x815c0
   loader=0xff0ba000 if N>=19 else thread+0x1000
   buf=0xff0bc000 if N>=19 else thread+0x2000
   mapping(loader,4096);mapping(buf,4096)
   def put(a,v):u.mem_write(a,struct.pack('<I',v))
   put(BASE+ex['KeLoaderBlock'],0);put(head,loader);put(head+4,loader);put(loader,head);put(loader+4,head)
   put(loader+0x18,driver_base);put(loader+0x20,(item['module']['image_size']+4095)&~4095);put(loader+0x40,item['module']['checksum'])
   name=item['module_name'].upper().encode('utf-16le');put(loader+0x2c,len(name));put(loader+0x30,buf);u.mem_write(buf,name)
  frame=struct.pack('<3I',ip,8,flags) if driver else struct.pack('<5I',ip,0x1b,flags,values['esp'],0x23)
  ksp=stack+0xf000-len(frame);u.mem_write(ksp,frame)
  u.reg_write(UC_X86_REG_ESP,ksp);u.reg_write(UC_X86_REG_EFLAGS,flags&~0x300)
  try:u.emu_start(entry,ip+len(code),count=20000)
  except UcError as exc:raise AssertionError((item,seed,hex(u.reg_read(UC_X86_REG_EIP)),str(exc)))
  got={n:u.reg_read(r) for n,r in regs.items()}
  assert got==expected,(item,seed,got,expected)
  assert u.reg_read(UC_X86_REG_EFLAGS)==wantedflags,(item,seed,'flags',hex(u.reg_read(UC_X86_REG_EFLAGS)),hex(wantedflags))
  assert u.reg_read(UC_X86_REG_EIP)==ip+len(code) and u.reg_read(UC_X86_REG_CS)==(8 if driver else 0x1b) and u.reg_read(UC_X86_REG_FS)==(0x30 if driver else 0x3b)
  if ea is not None:assert bytes(u.mem_read(ea,width))==wantedmem,(item,seed,'memory')
  rows.append(dict(module=item['module_name'],rva=hex(item['rva']),op=item['op'],seed=seed,passed=True))
assert len(rows)==len(items)*8
report=dict(status='PASS',kernel_sha256=m['output_sha256'],native_trap_entry=hex(entry),cases=len(rows),instruction_sites=len({(x['module'],x['rva']) for x in rows}),results=rows,limits='Real W2K exception entry and IRETD, supplied hardware frame and modeled PTE admission; no live VM mutation or complete MM test.')
(R/f'reports/iteration{N}-indirect-native-trap-tests.json').write_text(json.dumps(report,indent=2))
print(json.dumps({k:v for k,v in report.items() if k!='results'},indent=2))
