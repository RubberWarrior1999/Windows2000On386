from pathlib import Path
import sys,struct,json
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'nt4-386-audit'),str(R.parent/'xp486-cpuid/tools/python')]
from inspect_installed_boot import FAT16
import pefile,capstone
fs=FAT16(R/'vm/windows2000-386-v10/windows2000-v10-2gb.img')
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
for name,rva,size in [('WINTRUST.DLL',0x18f40,240),('MSVCRT.DLL',0x10db0,65)]:
 p=pefile.PE(data=fs.content('/WINNT.1/SYSTEM32/'+name))
 exports=sorted([(s.address,s.name.decode()) for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name])
 print(name,'nearest export',max((x for x in exports if x[0]<=rva),default=None))
 for i in md.disasm(p.get_data(rva,size),p.OPTIONAL_HEADER.ImageBase+rva):print(hex(i.address),i.mnemonic,i.op_str)
fs.close()
for label in sys.argv[1:]:
 out=R/'reports'/label;ram=(out/'guest-ram.bin').read_bytes();cap=json.loads((out/'capture.json').read_text());pd=0x18ab000
 u=lambda a:struct.unpack_from('<I',ram,a)[0]
 def read(v,n):
  result=b''
  while n:
   d=u(pd+4*(v>>22));assert d&1 and not d&128
   t=u((d&0xfffff000)+4*((v>>12)&1023));assert t&1
   k=min(n,4096-(v&4095));a=(t&0xfffff000)+(v&4095);assert a+k<=len(ram)
   result+=ram[a:a+k];v+=k;n-=k
  return result
 uv=lambda v:int.from_bytes(read(v,4),'little')
 print('CAPTURE',label,cap['utc'])
 for va in [0x6d1c0,0x6d2b8]:
  print('STACK/TABLE',hex(va),[hex(x) for x in struct.unpack('<64I',read(va,256))])
 print('STACK RETURNS',[(hex(a),hex(uv(a))) for a in range(0x6d1c0,0x6d800,4) if 0x60000000<uv(a)<0x80000000])
