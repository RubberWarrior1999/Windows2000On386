"""Execute all diagnostic read detours; prove no CR4 access on family 3."""
from pathlib import Path
import sys,json,struct,hashlib
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'xp486-cpuid/tools/python'),str(R.parent/'nt4-386-audit/tools/python')]
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
regs=[UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI]
results=[]
N=int(next((x.split('=')[1] for x in sys.argv if x.startswith('--iteration=')),'9'))
for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
 data=(R/f'installer-v{N}'/name).read_bytes();p=pefile.PE(data=data);src=pefile.PE(str(R/'expanded'/name))
 man=json.loads((R/f'installer-v{N}'/(name+'.manifest.json')).read_text());cases=0
 md=Cs(CS_ARCH_X86,CS_MODE_32);md.skipdata=True;preserved_reads=[];preserved_writes=[]
 changed={x['site_rva'] for x in man['diagnostic_cr4_patches']}
 for section in src.sections:
  if not section.Characteristics&0x20000000:continue
  for i in md.disasm(section.get_data(),section.VirtualAddress):
   if i.mnemonic=='mov' and 'cr4' in i.op_str and i.address not in changed:
    assert p.get_data(i.address,i.size)==i.bytes
    (preserved_writes if i.op_str.startswith('cr4,') else preserved_reads).append(hex(i.address))
 for patch in man['diagnostic_cr4_patches']:
  for base in (0x80400000,0x80600000):
   for family in (3,4,5,6):
    for cr4 in (0,0x10,0x20,0x600):
     for flags in (0x202,0x246,0x693,0xad7,0x2,0x46,0x493,0x8d7):
      u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base,(len(data)+4095)&~4095);u.mem_write(base,data)
      u.mem_map(0,4096);u.mem_write(0x138,bytes([family]));u.mem_map(0x82000000,0x4000)
      initial=[0xdeadbeef,0x12345678,0x82002000,0x23456789,0x82000800,0x82001000,0x3456789a,0x456789ab]
      for r,v in zip(regs,initial):u.reg_write(r,v)
      u.reg_write(UC_X86_REG_CR4,cr4);u.reg_write(UC_X86_REG_EFLAGS,flags)
      seen=[]
      def hook(cpu,a,size,unused):
       if a==base+patch['resume_rva']:cpu.emu_stop();return
       opcode=bytes(cpu.mem_read(a,size))
       if opcode==b'\x0f\x20\xe0':
        assert family!=3,'386 executed a CR4 read';seen.append(a)
       assert not opcode.startswith(b'\x0f\x22'),'Unexpected control-register write'
      u.hook_add(UC_HOOK_CODE,hook)
      u.emu_start(base+patch['site_rva'],base+len(data),count=40)
      assert u.reg_read(UC_X86_REG_EIP)==base+patch['resume_rva']
      expected=0 if family==3 else cr4
      assert len(seen)==(0 if family==3 else 1)
      for k,r in enumerate(regs):assert u.reg_read(r)==(expected if k==0 else initial[k])
      assert u.reg_read(UC_X86_REG_EFLAGS)==flags
      at=initial[5]-4 if patch['role']=='dump_header_pae_query' else initial[2]+0x2d8
      assert int.from_bytes(u.mem_read(at,4),'little')==expected
      assert u.reg_read(UC_X86_REG_CR4)==cr4
      cases+=1
 result=dict(kernel=name,kernel_sha256=hashlib.sha256(data).hexdigest(),cases=cases,passed=True,unmodified_other_cr4_reads=preserved_reads,unmodified_all_cr4_writes=preserved_writes)
 results.append(result);print(json.dumps(result),flush=True)
(R/f'reports/iteration{N}-cr4-tests.json').write_text(json.dumps(results,indent=2))
