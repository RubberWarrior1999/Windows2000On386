"""Execute exact timer call/trampoline with three load bases and varied state."""
from pathlib import Path
import sys,json,hashlib,random,struct
R=Path(__file__).resolve().parent;sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
N=int(next((x.split('=')[1] for x in sys.argv if x.startswith('--iteration=')),'17'))
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
regs=[UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI]
rows=[]
for name in ['ntoskrnl.exe','ntkrnlmp.exe']:
 raw=(R/f'installer-v{N}'/name).read_bytes();m=json.loads((R/f'installer-v{N}'/(name+'.manifest.json')).read_text());a=m['boot_animation_patch']
 assert hashlib.sha256(raw).hexdigest()==m['output_sha256'];cases=0
 for base in [0x400000,0x80400000,0x90000000]:
  p=pefile.PE(data=raw);p.relocate_image(base);payload=p.get_memory_mapped_image()
  for seed in range(64):
   rng=random.Random(seed);u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base,(len(payload)+4095)&~4095);u.mem_write(base,payload)
   u.mem_map(0x70000000,0x4000);esp=0x70002000;values=[rng.getrandbits(32) for _ in regs]
   for reg,v in zip(regs,values):u.reg_write(reg,v)
   u.reg_write(UC_X86_REG_ESP,esp);u.reg_write(UC_X86_REG_EFLAGS,2|(rng.getrandbits(32)&0x8d5));flags=u.reg_read(UC_X86_REG_EFLAGS)
   args=[rng.getrandbits(32),500000,0,50,rng.getrandbits(32)];u.mem_write(esp,struct.pack('<5I',*args))
   def stop(uc,address,size,_):
    if address==base+a['target_rva']:uc.emu_stop()
   handle=u.hook_add(UC_HOOK_CODE,stop);u.emu_start(base+a['call_rva'],base+a['call_rva']+5,count=20)
   assert u.reg_read(UC_X86_REG_EIP)==base+a['target_rva']
   assert u.reg_read(UC_X86_REG_ESP)==esp-4
   assert [u.reg_read(reg) for reg in regs]==values and u.reg_read(UC_X86_REG_EFLAGS)==flags
   expected=[base+a['call_rva']+5,*args];expected[4]=200
   assert list(struct.unpack('<6I',u.mem_read(esp-4,24)))==expected
   # Execute a stand-in stdcall epilogue to validate original return and cleanup.
   u.hook_del(handle);u.mem_write(base+a['target_rva'],bytes.fromhex('c21400'))
   u.emu_start(base+a['target_rva'],base+a['call_rva']+5,count=2)
   assert u.reg_read(UC_X86_REG_ESP)==esp+20 and u.reg_read(UC_X86_REG_EIP)==base+a['call_rva']+5
   cases+=1
 rows.append(dict(kernel=name,kernel_sha256=m['output_sha256'],cases=cases,period_ms=200,registers_flags_args_return_preserved=True,load_bases_tested=3,passed=True))
(R/f'reports/iteration{N}-animation-tests.json').write_text(json.dumps(rows,indent=2));print(json.dumps(rows,indent=2))
