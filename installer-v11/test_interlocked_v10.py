"""Execute actual KERNEL32 exports, routing each #UD through the v10 kernel shim.
Compare full function behavior with native Unicorn XADD/CMPXCHG, including
stdcall cleanup, preserved registers, arithmetic flags and Exchange retry.
"""
from pathlib import Path
import sys,json,struct,random,hashlib
ROOT=Path(__file__).resolve().parent
N=int(next((x.split('=')[1] for x in sys.argv if x.startswith('--iteration=')),'10'))
sys.path[:0]=[str(ROOT.parent/'xp486-cpuid/tools/python'),str(ROOT)]
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
import build_kernel_386 as core
BASE=0x80400000;DLL=0x7c570000;FRAME=0x82001000
DATA=0x21000040;STACK=0x21002000;END=0x22000000
REGS={'eax':UC_X86_REG_EAX,'ecx':UC_X86_REG_ECX,'edx':UC_X86_REG_EDX,
 'ebx':UC_X86_REG_EBX,'esp':UC_X86_REG_ESP,'ebp':UC_X86_REG_EBP,
 'esi':UC_X86_REG_ESI,'edi':UC_X86_REG_EDI}
EXPORT_CACHE={}
def put(u,a,n):u.mem_write(a,struct.pack('<I',n&0xffffffff))
def get(u,a):return int.from_bytes(u.mem_read(a,4),'little')
def run(m,payload,dll,entry,site,initial,args,values,emulated,retry):
 u=Uc(UC_ARCH_X86,UC_MODE_32);mapped=set()
 def mapping(at,size):
  for page in range(at&~4095,(at+size+4095)&~4095,4096):
   if page not in mapped:u.mem_map(page,4096);mapped.add(page)
 mapping(DLL,len(dll));u.mem_write(DLL,dll)
 mapping(DATA,4096);mapping(STACK-4096,8192);mapping(END,4096)
 put(u,DATA,initial);put(u,STACK,END)
 for i,x in enumerate(args):put(u,STACK+4+i*4,x)
 for name,reg in REGS.items():u.reg_write(reg,values[name])
 u.reg_write(UC_X86_REG_ESP,STACK);u.reg_write(UC_X86_REG_EFLAGS,0xad7)
 targets=[]
 if emulated:
  mapping(BASE,len(payload));u.mem_write(BASE,payload)
  mapping(FRAME-4096,8192);mapping(0,4096);u.mem_write(0x138,b'\x03')
  key=m['output_sha256']
  if key not in EXPORT_CACHE:
   kp=pefile.PE(data=payload);EXPORT_CACHE[key]={s.name:s.address for s in kp.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
  exports=EXPORT_CACHE[key]
  u.mem_write(BASE+exports[b'KeNumberProcessors'],b'\x01')
  put(u,BASE+exports[b'MmUserProbeAddress'],0x7fff0000)
  for va,bits in [(DLL+site,5),(DATA,7)]:
   pde=0xc0300000+(va>>22)*4;pte=0xc0000000+((va>>10)&0x3ffffc)
   mapping(pde,4);mapping(pte,4);put(u,pde,0x1100007);put(u,pte,0x1100000|bits)
  targets=[BASE+m['config'][x] for x in ['ret','fallback','fallthrough']]+[BASE+m['config']['pf']]
 mode=['function'];faults=[0];injected=[False]
 def hook(cpu,address,size,opaque):
  if mode[0]=='shim':
   if address in targets:cpu.emu_stop()
   return
  if address==DLL+site:
   faults[0]+=1
   if retry and not injected[0]:put(cpu,DATA,(initial+1)&0xffffffff);injected[0]=True
   if emulated:cpu.emu_stop()
 u.hook_add(UC_HOOK_CODE,hook)
 pc=DLL+entry
 for attempt in range(10):
  mode[0]='function';u.emu_start(pc,END,count=1000)
  pc=u.reg_read(UC_X86_REG_EIP)
  if pc==END:break
  assert emulated and pc==DLL+site,(hex(pc),attempt)
  for reg,off in core.REG.items():put(u,FRAME+off,u.reg_read(REGS[reg]))
  put(u,FRAME+0x74,u.reg_read(UC_X86_REG_ESP))
  put(u,FRAME+0x68,pc);put(u,FRAME+0x6c,0x1b)
  put(u,FRAME+0x70,u.reg_read(UC_X86_REG_EFLAGS))
  u.reg_write(UC_X86_REG_EBP,FRAME);u.reg_write(UC_X86_REG_ESP,FRAME-0x100)
  u.reg_write(UC_X86_REG_EFLAGS,2);mode[0]='shim'
  u.emu_start(BASE+m['shim_rva'],BASE+len(payload),count=10000)
  assert u.reg_read(UC_X86_REG_EIP)==targets[0],hex(u.reg_read(UC_X86_REG_EIP))
  for reg,off in core.REG.items():u.reg_write(REGS[reg],get(u,FRAME+off))
  u.reg_write(UC_X86_REG_ESP,get(u,FRAME+0x74))
  u.reg_write(UC_X86_REG_EFLAGS,get(u,FRAME+0x70));pc=get(u,FRAME+0x68)
 else:raise AssertionError('Function did not return')
 assert faults[0]==(2 if retry else 1)
 return {'registers':{r:u.reg_read(reg) for r,reg in REGS.items()},
  'memory':get(u,DATA),'flags':u.reg_read(UC_X86_REG_EFLAGS)}
results=[]
for kernel in ['ntoskrnl.exe','ntkrnlmp.exe']:
 m=json.loads((ROOT/f'installer-v{N}'/(kernel+'.manifest.json')).read_text())
 payload=(ROOT/f'installer-v{N}'/kernel).read_bytes();cases=0
 for variant in ['cd','up']:
  source='kernel32.dll' if variant=='cd' else 'uniproc/kernel32.dll'
  p=pefile.PE(str(ROOT/'expanded'/source))
  dll=p.get_memory_mapped_image();exports={s.name.decode():s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
  for item in [i for i in m['items'] if i.get('module_name')=='kernel32.dll' and i.get('source_path')==source]:
   candidates=[(addr,name) for name,addr in exports.items() if name in ['InterlockedIncrement','InterlockedDecrement','InterlockedExchange','InterlockedCompareExchange','InterlockedExchangeAdd'] and addr<=item['rva']]
   entry,function=max(candidates);assert item['rva']-entry<32
   for seed in range(25):
    rng=random.Random(seed);values={r:rng.getrandbits(32) for r in REGS}
    initial=[0,1,0xffffffff,0x7fffffff,0x80000000][seed%5]
    value=[0,1,0xffffffff,0x7fffffff,0x80000000][(seed//5)%5]
    args=[DATA]
    if function not in ['InterlockedIncrement','InterlockedDecrement']:args.append(value)
    if function=='InterlockedCompareExchange':args.append(initial if seed%2 else initial^0x80000000)
    a=run(m,payload,dll,exports[function],item['rva'],initial,args,values,True,False)
    b=run(m,payload,dll,exports[function],item['rva'],initial,args,values,False,False)
    assert a==b,(kernel,variant,function,seed,a,b)
    expected_mem=(initial+1)&0xffffffff if function=='InterlockedIncrement' else (initial-1)&0xffffffff if function=='InterlockedDecrement' else value if function=='InterlockedExchange' or function=='InterlockedCompareExchange' and args[2]==initial else (initial+value)&0xffffffff if function=='InterlockedExchangeAdd' else initial
    expected_return=expected_mem if function in ['InterlockedIncrement','InterlockedDecrement'] else initial
    assert a['memory']==expected_mem and a['registers']['eax']==expected_return
    assert a['registers']['esp']==STACK+4+4*len(args)
    assert all(a['registers'][r]==values[r] for r in ['ebx','ebp','esi','edi'])
    cases+=1
   if function=='InterlockedExchange':
    a=run(m,payload,dll,exports[function],item['rva'],initial,args,values,True,True)
    b=run(m,payload,dll,exports[function],item['rva'],initial,args,values,False,True)
    assert a==b and a['memory']==value and a['registers']['eax']==(initial+1)&0xffffffff
    cases+=1
 assert cases==252, 'Both variants must execute all five exports'
 results.append({'kernel':kernel,'kernel_sha256':hashlib.sha256(payload).hexdigest(),'cases':cases,'functions':5,'variants':2,'passed':True})
 print(results[-1],flush=True)
(ROOT/f'reports/iteration{N}-interlocked-tests.json').write_text(json.dumps(results,indent=2))
