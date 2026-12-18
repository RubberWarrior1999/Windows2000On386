"""Execute shim and original instructions independently, compare registers/flags/RAM."""
from pathlib import Path
import sys,json,struct,random
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'xp486-cpuid/tools/python'),str(R)]
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
import pefile,build_kernel_386 as core
BASE=0x80400000;FRAME=0x82001000
ITERATION=core.ITERATION
REGS={'eax':UC_X86_REG_EAX,'ecx':UC_X86_REG_ECX,'edx':UC_X86_REG_EDX,'ebx':UC_X86_REG_EBX,'esp':UC_X86_REG_ESP,'ebp':UC_X86_REG_EBP,'esi':UC_X86_REG_ESI,'edi':UC_X86_REG_EDI}
def put(u,a,x):u.mem_write(a,struct.pack('<I',x&0xffffffff))
def get(u,a):return int.from_bytes(u.mem_read(a,4),'little')
def trial(man,payload,ex,item,seed,guard=None):
 domain=item.get('domain','kernel');user=domain=='user';ip=(item['preferred_base'] if user else 0xfc400000 if domain=='driver' else BASE)+item['rva']
 if guard=='moved_user_base':assert user;ip+=0x2000000
 rng=random.Random(seed);values={r:rng.getrandbits(32) for r in REGS};values['esp']=0x12001000 if user else FRAME+0x74
 edge=[0,1,0x7fffffff,0x80000000,0xffffffff,0x12345678,0x000000ff,0xffffff00]
 old=edge[seed%len(edge)];ea=None
 if item['op'] not in ['bswap','invlpg']:values[item['source_register']]=edge[(seed+3)%len(edge)]
 if 'memory' in item:
  mem=item['memory'];b=mem['base'];idx=mem['index'];disp=mem['displacement'];s=mem['scale']
  if idx and idx!='esp':values[idx]=0
  target=0x11000040 if user else 0x81000040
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
 if domain=='driver':
  head=BASE+(0x85bc0 if man['name']=='ntkrnlmp.exe' else 0x815c0);entry=FRAME+0x3000;buf=FRAME+0x4000;mapping(entry,0x80);mapping(buf,256)
  put(u,BASE+ex['KeLoaderBlock'],0);put(u,head,entry);put(u,head+4,entry);put(u,entry,head);put(u,entry+4,head)
  put(u,entry+0x18,0xfc400000);put(u,entry+0x20,(item['module']['image_size']+4095)&~4095);put(u,entry+0x40,item['module']['checksum']+(1 if guard=='module_checksum' else 0))
  name=item['module_name'].upper().encode('utf-16le');put(u,entry+0x2c,len(name));put(u,entry+0x30,buf);u.mem_write(buf,name if guard!='module_name' else bytes(len(name)))
 if guard=='bytes':u.mem_write(ip,b'\x90')
 if guard=='relocated_bytes':
  assert user and item['instruction_relocations']
  off=item['instruction_relocations'][0]-item['rva'];assert 0<=off<=item['size']-4
  put(u,ip+off,get(u,ip+off)+0x1000)
 if ea is not None:
  mapping(ea,4);put(u,ea,old)
  pde=0xc0300000+(ea>>22)*4;pte=0xc0000000+((ea>>10)&0x3ffffc);mapping(pde,4);mapping(pte,4)
  bits=7 if user or guard=='user_page' else 3
  put(u,pde,0 if guard=='pde_missing' else 0x01000083 if guard=='large' else 0x01000000|bits)
  put(u,pte,0 if guard=='pte_missing' else 0x01000205 if guard=='cow' else 0x01000000|(bits&~2) if guard=='readonly' else 0x000b8000|bits if guard=='vga' else 0x02000000|bits if guard=='outside_ram' else 0x01000000|bits)
 u.reg_write(UC_X86_REG_EBP,FRAME);u.reg_write(UC_X86_REG_ESP,FRAME-0x100);u.reg_write(UC_X86_REG_EFLAGS,2);u.reg_write(UC_X86_REG_CR3,0x123000)
 cfg=man['config'];targets={k:BASE+cfg[k] for k in ['ret','fallback','fallthrough','pf']}
 def stop(cpu,address,size,data):
  if address in targets.values():cpu.emu_stop()
 u.hook_add(UC_HOOK_CODE,stop);u.emu_start(BASE+man['shim_rva'],BASE+len(payload),count=10000);got=u.reg_read(UC_X86_REG_EIP)
 if guard and guard!='user_page':
  pf=guard in ['pde_missing','pte_missing','cow','readonly'];assert got==(targets['pf'] if pf else targets['fallthrough'] if cs==0x1b else targets['fallback']),(guard,item,hex(got))
  assert get(u,FRAME+0x68)==ip and get(u,FRAME+0x70)==flags
  for r,o in core.REG.items():assert get(u,FRAME+o)==values[r]
  if ea is not None:assert get(u,ea)==old
  if pf:
   assert u.reg_read(UC_X86_REG_CR2)==ea
   assert get(u,FRAME+0x64)==((2 if guard.endswith('missing') else 3)+(4 if user else 0))
   assert u.reg_read(UC_X86_REG_ESP)==FRAME
  return
 assert got==targets['ret'],(item,seed,hex(got))
 assert u.reg_read(UC_X86_REG_ESP)==FRAME
 assert get(u,FRAME+0x68)==ip+item['size']
 if item['op']=='invlpg':assert u.reg_read(UC_X86_REG_CR3)==0x123000 and get(u,FRAME+0x70)==flags;return
 ref=Uc(UC_ARCH_X86,UC_MODE_32);ref.mem_map(0x10000,4096);ref.mem_write(0x10000,bytes.fromhex(item['bytes']))
 if ea is not None:ref.mem_map(ea&~4095,4096);put(ref,ea,old)
 for r,c in REGS.items():ref.reg_write(c,values[r])
 ref.reg_write(UC_X86_REG_EFLAGS,flags);ref.emu_start(0x10000,0x10000+item['size'],count=1)
 for r,o in core.REG.items():assert get(u,FRAME+o)==ref.reg_read(REGS[r]),(item,seed,r,hex(get(u,FRAME+o)),hex(ref.reg_read(REGS[r])))
 assert get(u,FRAME+0x70)==ref.reg_read(UC_X86_REG_EFLAGS),(item,seed,'flags',hex(get(u,FRAME+0x70)),hex(ref.reg_read(UC_X86_REG_EFLAGS)))
 if ea is not None:assert get(u,ea)==get(ref,ea),(item,seed,'memory')
results=[]
for name in core.CONFIG:
 man=json.loads((core.OUT/(name+'.manifest.json')).read_text());payload=(core.OUT/name).read_bytes();p=pefile.PE(data=payload);ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name};cases=0
 for k,item in enumerate(man['items']):
  for seed in range(8):trial(man,payload,ex,item,seed);cases+=1
  if k%100==0:print(name,k,'instruction sites verified',flush=True)
 memory=next(x for x in man['items'] if x.get('domain','kernel')=='kernel' and x['op']=='xadd' and x.get('memory',{}).get('base') in core.REG and not x['memory']['index'])
 for guard in ['cpu','smp','user','bytes','pde_missing','pte_missing','cow','readonly','large','vga','outside_ram','cross_page','low_address','user_page']:
  trial(man,payload,ex,memory,1,guard);cases+=1
 if ITERATION>=4:
  memory=next(x for x in man['items'] if x.get('domain')=='user' and x['op']=='xadd' and x.get('memory',{}).get('base') in core.REG and not x['memory']['index'])
  for guard in ['pde_missing','pte_missing','cow','readonly','bytes','fetch_missing','fetch_supervisor']:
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
 results.append(dict(kernel=name,sites=len(man['items']),cases=cases,passed=True));print(results[-1],flush=True)
(R/f'reports/iteration{ITERATION}-shim-tests.json').write_text(json.dumps(results,indent=2))
