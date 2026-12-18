"""Read-only comparison of retained XP CAS64 and W2K's UP alternative."""
from pathlib import Path
import sys, json, hashlib, struct
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn.x86_const import *
sources={
 'xp_v3_inherited_kernel':(R.parent/'xp486-cpuid/candidate-v3/NTOSKRNL.EXE',0x763f2,0x25),
 'w2k_native_up_alternative':(R/'expanded/ntoskrnl.exe',0x64278,0x32),
}
results=[]
for name,(path,rva,length) in sources.items():
 data=path.read_bytes();p=pefile.PE(data=data);code=p.get_data(rva,length)
 for expected in [(1,2),(1,9),(8,2),(8,9)]:
  u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
  for start in (0x100000,0x200000,0x300000):u.mem_map(start,0x1000)
  u.mem_write(0x100000,code)
  for at,pair in [(0x200000,(1,2)),(0x200010,(3,4)),(0x200020,expected)]:u.mem_write(at,struct.pack('<II',*pair))
  u.mem_write(0x300800,struct.pack('<III',0x100f00,0x200020,0x200030))
  for reg,val in [(UC_X86_REG_ECX,0x200000),(UC_X86_REG_EDX,0x200010),(UC_X86_REG_ESP,0x300800),(UC_X86_REG_EFLAGS,0x202)]:u.reg_write(reg,val)
  u.emu_start(0x100000,0x100f00,count=100)
  assert u.reg_read(UC_X86_REG_EIP)==0x100f00 and u.reg_read(UC_X86_REG_ESP)==0x30080c
  memory=struct.unpack('<II',u.mem_read(0x200000,8));returned=(u.reg_read(UC_X86_REG_EAX),u.reg_read(UC_X86_REG_EDX))
  correct=memory==((3,4) if expected==(1,2) else (1,2)) and returned==(1,2)
  results.append(dict(source=name,sha256=hashlib.sha256(data).hexdigest(),rva=hex(rva),expected=expected,memory_after=memory,returned_old_value=returned,correct=correct))
assert all(x['correct'] for x in results if x['source']=='w2k_native_up_alternative')
assert any(not x['correct'] for x in results if x['source']=='xp_v3_inherited_kernel')
report=dict(scope='Actual retained function bodies executed on modeled 486. Resident RAM, one CPU, no concurrent writer. This does not prove live XP calls this entry or diagnose any previous installation failure.',results=results)
(R/'reports/cx8-xp-w2k-comparison.json').write_text(json.dumps(report,indent=2))
for x in results:print(x['source'],x['expected'],x['memory_after'],x['returned_old_value'],'OK' if x['correct'] else 'SEMANTIC_FAILURE')
