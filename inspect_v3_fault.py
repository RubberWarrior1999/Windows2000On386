from pathlib import Path
import json,struct,sys
R=Path(__file__).resolve().parent;sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile,capstone
nt=pefile.PE(str(R/'expanded/ntdll.dll'));print('NTDLL',hex(nt.OPTIONAL_HEADER.ImageBase),hex(nt.OPTIONAL_HEADER.SizeOfImage),hex(nt.FILE_HEADER.TimeDateStamp),hex(nt.OPTIONAL_HEADER.CheckSum))
m=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
for i in m.disasm(nt.get_data(0x8006,24),nt.OPTIONAL_HEADER.ImageBase+0x8006):print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
for name in ['ntkrnlmp.exe','ntoskrnl.exe']:
 p=pefile.PE(str(R/'expanded'/name));rel={e.rva for b in p.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3}
 man=json.loads((R/'installer-v3'/(name+'.manifest.json')).read_text());sites=[x for x in man['items'] if any(x['rva']<=r<x['rva']+x['size'] for r in rel)]
 print(name,'instruction relocation sites',len(sites),[(hex(x['rva']),x['asm']) for x in sites[:8]])
ram=(R/'reports/v3-shim-watch-16256/guest-ram.bin').read_bytes();u=lambda x:struct.unpack_from('<I',ram,x)[0]
def phys(v):
 d=u(0x30000+(v>>22)*4);assert d&1
 t=u((d&~4095)+((v>>12)&1023)*4);assert t&1
 return (t&~4095)+(v&4095)
try:
 a=phys(0xfc8f3d64);print('First trap physical',hex(a));print({hex(k):hex(u(a+k)) for k in [0x3c,0x40,0x44,0x54,0x58,0x5c,0x60,0x68,0x6c,0x70,0x74]})
except AssertionError:print('First trap unmapped in current process')
