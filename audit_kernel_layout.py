"""Derive Windows 2000 trap entry/exit sites from its own bytes and guest IDT."""
from pathlib import Path
import sys,struct,json
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'nt4-386-audit/tools/python'),str(R.parent/'xp486-cpuid/tools/python')]
import pefile,capstone
ram=(R/'reports/v2-stop-30516/guest-ram.bin').read_bytes()
u=lambda p:struct.unpack_from('<I',ram,p)[0]
def phys(v):
 d=u(0x30000+4*(v>>22));assert d&1
 t=u((d&0xfffff000)+4*((v>>12)&1023));assert t&1
 return (t&0xfffff000)+(v&4095)
idt=u(phys(0xffdff038));print('IDT',hex(idt))
p=pefile.PE(str(R/'expanded/ntkrnlmp.exe'));m=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
for vector in [6,8,14]:
 b=ram[phys(idt+vector*8):phys(idt+vector*8)+8]
 low,seg,flags,hi=struct.unpack('<HHHH',b);addr=low|(hi<<16);print('Vector',vector,hex(addr),b.hex())
 if seg==8 and 0x80400000<=addr<0x80600000:
  rva=addr-0x80400000
  for i in m.disasm(p.get_data(rva,420),rva):print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
for name in ['ntkrnlmp.exe','ntoskrnl.exe']:
 q=pefile.PE(str(R/'expanded'/name));b=(R/'expanded'/name).read_bytes()
 print('\nIMAGE',name,'sections',[(s.Name.decode().rstrip('\0'),hex(s.VirtualAddress),hex(s.PointerToRawData)) for s in q.sections[-3:]])
 for pattern in ['f6456c01','c745441d0000c0','b81d0000c0','807e1803750f53535368860300006a5d']:
  off=0;found=[]
  while True:
   off=b.find(bytes.fromhex(pattern),off)
   if off<0:break
   found.append(hex(q.get_rva_from_offset(off)));off+=1
  print(pattern,found)
