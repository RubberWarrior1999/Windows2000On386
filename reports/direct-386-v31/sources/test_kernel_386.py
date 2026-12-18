"""Execute shim and original instructions independently, compare registers/flags/RAM."""
from pathlib import Path
import sys,json,struct,random
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'xp486-cpuid/tools/python'),str(R)]
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.x86_const import *
import pefile,build_kernel_386 as core
BASE=0x80400000;FRAME=0x82001000
ITERATION=core.ITERATION
REGS={'eax':UC_X86_REG_EAX,'ecx':UC_X86_REG_ECX,'edx':UC_X86_REG_EDX,'ebx':UC_X86_REG_EBX,'esp':UC_X86_REG_ESP,'ebp':UC_X86_REG_EBP,'esi':UC_X86_REG_ESI,'edi':UC_X86_REG_EDI}
HEADER_CACHE={}
def put(u,a,x):u.mem_write(a,struct.pack('<I',x&0xffffffff))
def get(u,a):return int.from_bytes(u.mem_read(a,4),'little')
def trial(man,payload,ex,item,seed,guard=None,driver_base=0xfc400000,target_ea=None):
 domain=item.get('domain','kernel');user=domain=='user';ip=(item['preferred_base'] if user else driver_base if domain=='driver' else BASE)+item['rva']
 if guard=='moved_user_base':assert user;ip+=0x2000000
 rng=random.Random(seed);values={r:rng.getrandbits(32) for r in REGS};values['esp']=0x12001000 if user else FRAME+0x74
 edge=[0,1,0x7fffffff,0x80000000,0xffffffff,0x12345678,0x000000ff,0xffffff00]
 old=edge[seed%len(edge)];ea=None
 cx8=item['op']=='cmpxchg8b';width=8 if cx8 else 4;oldhi=edge[(seed+2)%len(edge)]
 if item['op'] not in ['bswap','invlpg','cmpxchg8b']:values[item['source_register']]=edge[(seed+3)%len(edge)]
 if 'memory' in item:
  mem=item['memory'];b=mem['base'];idx=mem['index'];disp=mem['displacement'];s=mem['scale']
  if idx and idx!='esp':values[idx]=0
  target=0x11000040 if user else 0x81000040
  if target_ea is not None:target=target_ea
  if b and b!='esp':
   if b==idx:values[b]=((target-disp)//(s+1))&0xffffffff
   else:values[b]=(target-disp-(values.get(idx,0)*s if idx else 0))&0xffffffff
  def addr():return (disp+(values[b] if b else 0)+(values[idx]*s if idx else 0))&0xffffffff
  # EAX is also allowed as an address register. In those cases don't move it
  # to force the comparison; select the operand value around the existing EAX.
  if item['op']=='cmpxchg':
   if b=='eax' or idx=='eax':old=values['eax'] if seed%2==0 else values['eax']^0x80000000
   else:values['eax']=old if seed%2==0 else old^0x80000000
  ea=addr()
  if cx8:
   address_regs={b,idx}
   if 'eax' in address_regs:old=values['eax']^(0x80000000 if seed%4 in [1,3] else 0)
   else:values['eax']=old^(0x80000000 if seed%4 in [1,3] else 0)
   if 'edx' in address_regs:oldhi=values['edx']^(0x80000000 if seed%4 in [2,3] else 0)
   else:values['edx']=oldhi^(0x80000000 if seed%4 in [2,3] else 0)
   if 'ebx' not in address_regs:values['ebx']=edge[(seed+3)%8]
   if 'ecx' not in address_regs:values['ecx']=edge[(seed+5)%8]
  if guard in ['cross_page','low_address','user_page']:
   assert b in core.REG and not idx
   wanted=(ea&~4095)+0xffd if guard=='cross_page' else 0x70000040 if guard=='low_address' else 0x11000040
   values[b]=(wanted-disp)&0xffffffff;ea=addr()
 elif item['op']=='cmpxchg':
  old=values[item['dest_register']];values['eax']=old if seed%2==0 else old^0x80000000
 flags=0x202|(rng.getrandbits(16)&core.FLAGMASK)|(0x400 if seed%2 else 0)
 u=Uc(UC_ARCH_X86,UC_MODE_32);mapped=set()
 def mapping(addr,n):
  for page in range(addr&~4095,(addr+n+4095)&~4095,4096):
   if page not in mapped:u.mem_map(page,4096);mapped.add(page)
 size=(len(payload)+4095)&~4095;u.mem_map(BASE,size);mapped.update(range(BASE,BASE+size,4096));u.mem_write(BASE,payload);mapping(0,4096);u.mem_write(0x138,bytes([4 if guard=='cpu' else 3]))
 mapping(FRAME-4096,8192);u.mem_write(BASE+ex['KeNumberProcessors'],bytes([2 if guard=='smp' else 1]));put(u,BASE+ex['MmUserProbeAddress'],0x7fff0000)
 for r,o in core.REG.items():put(u,FRAME+o,values[r])
 cs=0x1b if user or guard=='user' else 8
 put(u,FRAME+0x68,ip);put(u,FRAME+0x6c,cs);put(u,FRAME+0x70,flags);put(u,FRAME+0x74,values['esp'])
 if domain!='kernel':mapping(ip,item['size']);u.mem_write(ip,bytes.fromhex(item['bytes']))
 if user:
  pd=0xc0300000+(ip>>22)*4;pt=0xc0000000+((ip>>10)&0x3ffffc);mapping(pd,4);mapping(pt,4)
  put(u,pd,0 if guard=='fetch_missing' else 0x01000007);put(u,pt,0x01000001 if guard=='fetch_supervisor' else 0x01000005)
 if user and item.get('header_guard'):
  base=item['preferred_base'];hg=item['header_guard'];key=item['source_path']
  if key not in HEADER_CACHE:HEADER_CACHE[key]=(R/'expanded'/key).read_bytes()[:4096]
  mapping(base,4096);u.mem_write(base,HEADER_CACHE[key])
  hpde=0xc0300000+(base>>22)*4;hpte=0xc0000000+((base>>10)&0x3ffffc);mapping(hpde,4);mapping(hpte,4)
  if guard!='fetch_missing':put(u,hpde,0x01000007)
  put(u,hpte,0 if guard=='module_header_missing' else 0x01002005)
  for trigger,offset in [('module_checksum',hg['nt_offset']+0x58),('module_size',hg['nt_offset']+0x50),('module_timestamp',hg['nt_offset']+8),('module_name',0)]:
   if guard==trigger:put(u,base+offset,get(u,base+offset)^1)
 if domain=='driver':
  head=BASE+(0x85bc0 if man['name']=='ntkrnlmp.exe' else 0x815c0);entry=FRAME+0x3000;buf=FRAME+0x4000;mapping(entry,0x80);mapping(buf,256)
  put(u,BASE+ex['KeLoaderBlock'],0);put(u,head,entry);put(u,head+4,entry);put(u,entry,head);put(u,entry+4,head)
  put(u,entry+0x18,driver_base);put(u,entry+0x20,((item['module']['image_size']+4095)&~4095)+(4096 if guard=='module_size' else 0));put(u,entry+0x40,item['module']['checksum']+(1 if guard=='module_checksum' else 0))
  name=item['module_name'].upper().encode('utf-16le');put(u,entry+0x2c,len(name));put(u,entry+0x30,buf);u.mem_write(buf,name if guard!='module_name' else bytes(len(name)))
 if guard=='bytes':u.mem_write(ip,b'\x90')
 if guard=='relocated_bytes':
  assert user and item['instruction_relocations']
  off=item['instruction_relocations'][0]-item['rva'];assert 0<=off<=item['size']-4
  put(u,ip+off,get(u,ip+off)+0x1000)
 if ea is not None:
  mapping(ea,width);put(u,ea,old)
  if cx8:put(u,ea+4,oldhi)
  pde=0xc0300000+(ea>>22)*4;pte=0xc0000000+((ea>>10)&0x3ffffc);mapping(pde,4);mapping(pte,4)
  bits=7 if user or guard=='user_page' else 3
  put(u,pde,0 if guard=='pde_missing' else 0x01000083 if guard=='large' else 0x01000000|bits)
  put(u,pte,0 if guard=='pte_missing' else 0x01000205 if guard=='cow' else 0x01000000|(bits&~2) if guard=='readonly' else 0x000b8000|bits if guard=='vga' else 0x02000000|bits if guard=='outside_ram' else 0x01000000|bits)
  special={'mp_dirty_write':0x861,'mp_clean_write':0x821,
   'mp_dirty_readonly':0x61,'mp_dirty_cow':0xa61,
   'mp_dirty_prototype':0xc61,'mp_dirty_user':0x865}
  if guard in special:put(u,pte,0x003e6000|special[guard])
  pte_before=get(u,pte);pde_before=get(u,pde)
 u.reg_write(UC_X86_REG_EBP,FRAME);u.reg_write(UC_X86_REG_ESP,FRAME-0x100);u.reg_write(UC_X86_REG_EFLAGS,2);u.reg_write(UC_X86_REG_CR3,0x123000)
 cfg=man['config'];targets={k:BASE+cfg[k] for k in ['ret','fallback','fallthrough','pf']}
 def stop(cpu,address,size,data):
  if address in targets.values():cpu.emu_stop()
 writes=[];track_atomic=ea is not None and item['op'] in ['xadd','cmpxchg','cmpxchg8b']
 def record_write(cpu,access,address,size,value,data):
  if track_atomic and ea<=address<ea+width:
   assert not cpu.reg_read(UC_X86_REG_EFLAGS)&0x200
   writes.extend(range(address,address+size))
 u.hook_add(UC_HOOK_MEM_WRITE,record_write)
 u.hook_add(UC_HOOK_CODE,stop);u.emu_start(BASE+man['shim_rva'],BASE+len(payload),count=10000);got=u.reg_read(UC_X86_REG_EIP)
 if ea is not None:assert get(u,pte)==pte_before and get(u,pde)==pde_before
 mp_write_ok=guard=='mp_dirty_write' and not user and ITERATION>=7 and man['name']=='ntkrnlmp.exe'
 if guard and guard!='user_page' and not mp_write_ok:
  pf=guard in ['pde_missing','pte_missing','cow','readonly','module_header_missing'] or guard.startswith('mp_');assert got==(targets['pf'] if pf else targets['fallthrough'] if cs==0x1b else targets['fallback']),(guard,item,hex(got))
  assert get(u,FRAME+0x68)==ip and get(u,FRAME+0x70)==flags
  for r,o in core.REG.items():assert get(u,FRAME+o)==values[r]
  if ea is not None:
   assert get(u,ea)==old
   if cx8:assert get(u,ea+4)==oldhi
  if cx8:assert not writes
  if pf:
   assert u.reg_read(UC_X86_REG_CR2)==(item['preferred_base'] if guard=='module_header_missing' else ea)
   assert get(u,FRAME+0x64)==(4 if guard=='module_header_missing' else (2 if guard.endswith('missing') else 3)+(4 if user else 0))
   assert u.reg_read(UC_X86_REG_ESP)==FRAME
  return
 assert got==targets['ret'],(item,seed,hex(got))
 assert u.reg_read(UC_X86_REG_ESP)==FRAME
 assert get(u,FRAME+0x68)==ip+item['size']
 if item['op']=='invlpg':assert u.reg_read(UC_X86_REG_CR3)==0x123000 and get(u,FRAME+0x70)==flags;return
 ref=Uc(UC_ARCH_X86,UC_MODE_32);ref.mem_map(0x10000,4096);ref.mem_write(0x10000,bytes.fromhex(item['bytes']))
 if ea is not None:
  ref.mem_map(ea&~4095,4096);put(ref,ea,old)
  if cx8:put(ref,ea+4,oldhi)
 for r,c in REGS.items():ref.reg_write(c,values[r])
 reference_writes=[]
 if track_atomic:ref.hook_add(UC_HOOK_MEM_WRITE,lambda cpu,access,address,size,value,data:reference_writes.extend(range(address,address+size)))
 ref.reg_write(UC_X86_REG_EFLAGS,flags);ref.emu_start(0x10000,0x10000+item['size'],count=1)
 for r,o in core.REG.items():assert get(u,FRAME+o)==ref.reg_read(REGS[r]),(item,seed,r,hex(get(u,FRAME+o)),hex(ref.reg_read(REGS[r])))
 assert get(u,FRAME+0x70)==ref.reg_read(UC_X86_REG_EFLAGS),(item,seed,'flags',hex(get(u,FRAME+0x70)),hex(ref.reg_read(UC_X86_REG_EFLAGS)))
 if ea is not None:assert bytes(u.mem_read(ea,width))==bytes(ref.mem_read(ea,width)),(item,seed,'memory')
 if track_atomic:assert writes==reference_writes==list(range(ea,ea+width)),(item,seed,'write cycle',writes,reference_writes)
results=[]
for name in core.CONFIG:
 man=json.loads((core.OUT/(name+'.manifest.json')).read_text());payload=(core.OUT/name).read_bytes();p=pefile.PE(data=payload);ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name};cases=0
 for k,item in enumerate(man['items']):
  if item['op']=='native_ud_alias':continue  # Tested separately: redirects native fault, not arithmetic emulation.
  for seed in range(8):trial(man,payload,ex,item,seed);cases+=1
  if k%100==0:print(name,k,'instruction sites verified',flush=True)
 memory=next(x for x in man['items'] if x.get('domain','kernel')=='kernel' and x['op']=='xadd' and x.get('memory',{}).get('base') in core.REG and not x['memory']['index'])
 for guard in ['cpu','smp','user','bytes','pde_missing','pte_missing','cow','readonly','large','vga','outside_ram','cross_page','low_address','user_page']:
  trial(man,payload,ex,memory,1,guard);cases+=1
 if ITERATION>=7:
  for op in ['xadd','cmpxchg']:
   sample=next(x for x in man['items'] if x.get('domain','kernel')=='kernel' and x['op']==op and x.get('memory',{}).get('base') in core.REG and not x['memory']['index'])
   for guard in ['mp_dirty_write','mp_clean_write','mp_dirty_readonly','mp_dirty_cow','mp_dirty_prototype','mp_dirty_user']:
    for seed in range(8):trial(man,payload,ex,sample,seed,guard);cases+=1
  if name=='ntkrnlmp.exe':
   observed=next(x for x in man['items'] if x['rva']==0xdb57b)
   for seed in range(8):trial(man,payload,ex,observed,seed,'mp_dirty_write');cases+=1
 if ITERATION>=4:
  memory=next(x for x in man['items'] if x.get('domain')=='user' and x['op']=='xadd' and x.get('memory',{}).get('base') in core.REG and not x['memory']['index'])
  for guard in ['pde_missing','pte_missing','cow','readonly','bytes','fetch_missing','fetch_supervisor']:
   trial(man,payload,ex,memory,1,guard);cases+=1
  if ITERATION>=7:
   for guard in ['mp_dirty_write','mp_clean_write','mp_dirty_readonly','mp_dirty_cow','mp_dirty_prototype','mp_dirty_user']:
    trial(man,payload,ex,memory,1,guard);cases+=1
  driver=next(x for x in man['items'] if x.get('domain')=='driver')
  for guard in ['module_checksum','module_name']:
   trial(man,payload,ex,driver,1,guard);cases+=1
 if ITERATION>=6:
  checker=next(x for x in man['items'] if x.get('module_name')=='autochk.exe' and x['op']=='cmpxchg')
  trial(man,payload,ex,checker,1,'moved_user_base');cases+=1
  for item in man['items']:
   if item.get('instruction_relocations'):
    for guard in ['relocated_bytes','moved_user_base']:
     trial(man,payload,ex,item,1,guard);cases+=1
 if ITERATION>=8:
  ksec=[x for x in man['items'] if x.get('module_name')=='ksecdd.sys']
  assert len(ksec)>=2 and any(x['rva']==0xa013 and x['bytes']=='0fb111' for x in ksec)
  for item in ksec:
   for seed in range(8):
    for guard in [None,'module_name','module_checksum','module_size','bytes','pde_missing','pte_missing','cow','readonly','large','vga','outside_ram','cross_page']:
     trial(man,payload,ex,item,seed,guard,driver_base=0xfef0c000,target_ea=0xfef133e0);cases+=1
 if ITERATION>=9:
  graphics=[x for x in man['items'] if x.get('module_name')=='win32k.sys']
  assert len(graphics)>=48
  for item in graphics:
   for seed in range(8):
    trial(man,payload,ex,item,seed,driver_base=0xa0000000);cases+=1
  observed=next(x for x in graphics if x['rva']==0x73d63)
  for seed in range(8):
   for guard in [None,'module_name','module_checksum','module_size','bytes','pde_missing','pte_missing','cow','readonly','large','vga','outside_ram','cross_page','user_page']:
     trial(man,payload,ex,observed,seed,guard,driver_base=0xa0000000,target_ea=0xff0ad488);cases+=1
 if ITERATION>=11:
  cx8sites=[x for x in man['items'] if x['op']=='cmpxchg8b'];assert len(cx8sites)>=3
  for item in cx8sites:
   if ITERATION>=14 and (item.get('module_name')!='ntdll.dll' or item.get('memory',{}).get('base')!='ebp' or item.get('memory',{}).get('index')):continue
   for seed in range(8):
    for guard in ['cpu','smp','bytes','fetch_missing','fetch_supervisor','pde_missing','pte_missing','cow','readonly','large','vga','outside_ram','cross_page']:
     trial(man,payload,ex,item,seed,guard);cases+=1
    for address in [0x76dd0,0x11000ff8,0x11000043]:
     trial(man,payload,ex,item,seed,target_ea=address);cases+=1
 results.append(dict(kernel=name,sites=len(man['items']),cases=cases,passed=True));print(results[-1],flush=True)
(R/f'reports/iteration{ITERATION}-shim-tests.json').write_text(json.dumps(results,indent=2))
