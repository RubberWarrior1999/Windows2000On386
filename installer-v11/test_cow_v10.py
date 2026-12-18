"""Exercise the actual page-fault wrapper and its native-manager ABI.

Model a shared read-only user COW page: the original read faults it in; the
second native manager request allocates a private copy. Kernel writes must
then change only that copy. No helper test writes the PTE outside the native
manager mock. Guard cases ensure unrelated pages do not request copying.
"""
from pathlib import Path
import sys,struct,json,random,hashlib
ROOT=Path(__file__).resolve().parent
N=int(next((x.split('=')[1] for x in sys.argv if x.startswith('--iteration=')),'10'))
sys.path[:0]=[str(ROOT.parent/'xp486-cpuid/tools/python'),str(ROOT)]
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
BASE=0x80400000;DATA=0x77df5bb8;STACK=0x82002000;FRAME=0x82003000
CACHE={}
def trial(name,mode,case,seed):
 if name not in CACHE:
  m=json.loads((ROOT/f'installer-v{N}'/(name+'.manifest.json')).read_text())
  p=pefile.PE(str(ROOT/f'installer-v{N}'/name));payload=p.get_memory_mapped_image()
  ex={s.name:s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
  CACHE[name]=(m,payload,ex)
 m,payload,ex=CACHE[name]
 u=Uc(UC_ARCH_X86,UC_MODE_32);pages=set()
 def mapping(at,n):
  for page in range(at&~4095,(at+n+4095)&~4095,4096):
   if page not in pages:u.mem_map(page,4096);pages.add(page)
 def put(at,value):u.mem_write(at,struct.pack('<I',value&0xffffffff))
 def get(at):return int.from_bytes(u.mem_read(at,4),'little')
 mapping(BASE,len(payload));u.mem_write(BASE,payload);mapping(0,4096)
 mapping(STACK-4096,0x5000);u.mem_write(0x138,bytes([4 if case=='cpu' else 3]))
 u.mem_write(BASE+ex[b'KeNumberProcessors'],bytes([2 if case=='smp' else 1]))
 put(BASE+ex[b'MmUserProbeAddress'],0x7fff0000)
 addr=0x1234 if case=='low' else 0x80001000 if case=='kernel' else 0x7fff0100 if case=='probe_limit' else DATA
 pd=0xc0300000+(addr>>22)*4;pt=0xc0000000+((addr>>10)&0x3ffffc)
 mapping(pd,4);mapping(pt,4)
 pde=0 if case=='pde_absent' else 0x1100087 if case=='large' else 0x1100003 if case=='supervisor_pde' else 0x1100005 if case=='pde_readonly' else 0x1100007
 pte=0x15be205
 if case=='writable':pte=0x15be007
 if case=='readonly':pte=0x15be005
 if case=='supervisor_pte':pte=0x15be201
 if case=='absent':pte=0x15be204
 if case=='prototype':pte=0x15be605
 if case=='vga':pte=0x000b8205
 if case=='outside_ram':pte=0x02000205
 put(pd,pde);put(pt,pte)
 put(STACK,0);put(STACK+4,addr);put(STACK+8,mode);put(STACK+12,FRAME)
 initial_ebp=FRAME;u.reg_write(UC_X86_REG_ESP,STACK);u.reg_write(UC_X86_REG_EBP,initial_ebp)
 u.reg_write(UC_X86_REG_EFLAGS,0xad7)
 rnd=random.Random(seed);preserved={reg:rnd.getrandbits(32) for reg in [UC_X86_REG_EBX,UC_X86_REG_ESI,UC_X86_REG_EDI]}
 for reg,val in preserved.items():u.reg_write(reg,val)
 expected_copy=case in ['cow','positive_status','second_failure']
 status=0xc0000005 if case=='first_failure' else 0x100 if case=='positive_status' else 0
 calls=[];shared=bytearray(bytes(rnd.getrandbits(8) for _ in range(4096)));private=[None]
 native=BASE+m['cow_native_mm_rva'];after=BASE+m['cow_pf_call_rva']+5
 def hook(cpu,pc,size,opaque):
  if pc==after:cpu.emu_stop();return
  if pc!=native:return
  esp=cpu.reg_read(UC_X86_REG_ESP);args=[get(esp+4+i*4) for i in range(4)];calls.append(args)
  assert args==[1 if len(calls)==2 else 0,addr,mode,FRAME]
  result=status
  if len(calls)==2:
   if case=='second_failure':result=0xc0000017
   else:
    private[0]=bytearray(shared);put(pt,0x18be007);result=0
  # A stdcall return with representative volatile-register side effects.
  cpu.reg_write(UC_X86_REG_EAX,result);cpu.reg_write(UC_X86_REG_ECX,0x11111111*len(calls));cpu.reg_write(UC_X86_REG_EDX,0x22222222*len(calls))
  cpu.reg_write(UC_X86_REG_ESP,esp+20);cpu.reg_write(UC_X86_REG_EIP,get(esp))
 u.hook_add(UC_HOOK_CODE,hook)
 u.emu_start(BASE+m['cow_pf_call_rva'],BASE+len(payload),count=300)
 assert u.reg_read(UC_X86_REG_EIP)==after
 assert u.reg_read(UC_X86_REG_ESP)==STACK+16 and u.reg_read(UC_X86_REG_EBP)==initial_ebp
 assert u.reg_read(UC_X86_REG_EFLAGS)&0x200
 assert len(calls)==(2 if expected_copy else 1),(name,mode,case,calls)
 expected_status=0xc0000017 if case=='second_failure' else 0 if expected_copy else status
 assert u.reg_read(UC_X86_REG_EAX)==expected_status
 assert u.reg_read(UC_X86_REG_ECX)==0x11111111 and u.reg_read(UC_X86_REG_EDX)==0x22222222
 for reg,val in preserved.items():assert u.reg_read(reg)==val
 assert get(pd)==pde
 if private[0] is not None:
  before=bytes(shared);private[0][DATA&4095: (DATA&4095)+4]=(0x58).to_bytes(4,'little')
  assert bytes(shared)==before and bytes(private[0])!=before
  assert get(pt)==0x18be007
 else:assert get(pt)==pte
results=[]
cases=['cow','cpu','smp','low','kernel','probe_limit','pde_absent','large','supervisor_pde','pde_readonly','writable','readonly','supervisor_pte','absent','first_failure','positive_status','second_failure','prototype','vga','outside_ram']
for name in ['ntoskrnl.exe','ntkrnlmp.exe']:
 count=0
 for mode in [0,1]:
  for case in cases:
   for seed in range(10):trial(name,mode,case,seed);count+=1
 result=dict(kernel=name,kernel_sha256=hashlib.sha256((ROOT/f'installer-v{N}'/name).read_bytes()).hexdigest(),cases=count,native_abi_status_registers_verified=True,shared_page_preserved=True,passed=True)
 results.append(result);print(result,flush=True)
(ROOT/f'reports/iteration{N}-cow-tests.json').write_text(json.dumps(results,indent=2))
