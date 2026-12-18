from pathlib import Path
import sys,struct
R=Path(__file__).resolve().parent;sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile,capstone
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
for name in ['ntkrnlmp.exe','ntoskrnl.exe']:
 p=pefile.PE(str(R/'expanded'/name));ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name};a=ex['MmGetSystemRoutineAddress']
 print(name)
 for i in md.disasm(p.get_data(a,180),a):print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
ram=(R/'reports/v2-stop-30516/guest-ram.bin').read_bytes()
u=lambda x:struct.unpack_from('<I',ram,x)[0]
def phys(v):
 d=u(0x30000+(v>>22)*4);assert d&1
 t=u((d&~4095)+((v>>12)&1023)*4);assert t&1
 return (t&~4095)+(v&4095)
for address in [0x80485bc0,0x804782cc]:
 try:print(hex(address),'physical',hex(phys(address)),[hex(u(phys(address)+k)) for k in range(0,16,4)])
 except AssertionError:print('not mapped',hex(address))
lb=u(phys(0x804782cc));print('LoaderBlock',hex(lb))
if lb:
 print([hex(u(phys(lb)+k)) for k in range(0,80,4)])
