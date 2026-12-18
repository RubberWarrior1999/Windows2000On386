"""Execute both patched original CALL sites after real PE relocations."""
from pathlib import Path
import sys,struct,json
R=Path(__file__).resolve().parent;sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
N=int(next((x.split('=')[1] for x in sys.argv if x.startswith('--iteration=')),'18'))
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
raw=(R/f'installer-v{N}/sfc.dll').read_bytes();m=json.loads((R/f'installer-v{N}/sfc-policy.json').read_text());rows=[]
for base in [0x76980000,0x60000,0x65000000]:
 p=pefile.PE(data=raw);p.relocate_image(base);image=p.get_memory_mapped_image()
 for site in m['private_call_sites']:
  code=p.get_data(site,6);assert code[0]==0xe8 and code[-1]==0x90
  assert base+site+5+int.from_bytes(code[1:5],'little',signed=True)==base+m['policy_rva']
  u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
  u.mem_map(base,(len(image)+4095)&~4095);u.mem_write(base,image);u.mem_map(0x70000000,0x10000);u.mem_map(0x50000000,4096)
  put=lambda a,x:u.mem_write(a,struct.pack('<I',x))
  esp=0x70008000;u.mem_write(esp,struct.pack('<3I',0x11111111,0x22222222,0x33333333));put(base+m['apis']['WinVerifyTrust'],0x50000000)
  calls=[]
  def native(cpu,address,size,_):
   sp=cpu.reg_read(UC_X86_REG_ESP);args=struct.unpack('<3I',cpu.mem_read(sp+4,12));assert args==(0x11111111,0x22222222,0x33333333);calls.append(args)
   ret=int.from_bytes(cpu.mem_read(sp,4),'little');cpu.reg_write(UC_X86_REG_EAX,0);cpu.reg_write(UC_X86_REG_ESP,sp+16);cpu.reg_write(UC_X86_REG_EIP,ret)
  u.hook_add(UC_HOOK_CODE,native,begin=0x50000000,end=0x50000000);u.reg_write(UC_X86_REG_ESP,esp);u.reg_write(UC_X86_REG_EBP,0x12345678)
  u.emu_start(base+site,base+site+6,count=10000)
  assert len(calls)==1 and u.reg_read(UC_X86_REG_ESP)==esp+12 and u.reg_read(UC_X86_REG_EBP)==0x12345678 and u.reg_read(UC_X86_REG_EAX)==0
  rows.append(dict(base=hex(base),call_rva=hex(site),passed=True))
report=dict(status='PASS',sfc_sha256=m['output_sha256'],cases=len(rows),results=rows,wintrust_success_modeled=True,guest_native_trust_tested=False)
(R/f'reports/iteration{N}-sfc-callsites-tests.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
