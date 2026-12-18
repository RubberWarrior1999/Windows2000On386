from pathlib import Path
import sys,struct,json
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'nt4-386-audit/tools/python'),str(R.parent/'xp486-cpuid/tools/python')]
import pefile,capstone
for name in ['ntkrnlmp.exe','ntoskrnl.exe']:
 b=(R/'expanded'/name).read_bytes();p=pefile.PE(data=b);m=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
 ex={x.name.decode():x.address for x in p.DIRECTORY_ENTRY_EXPORT.symbols if x.name}
 print(name,{x:hex(ex[x]) for x in ['KeNumberProcessors','MmUserProbeAddress','KeLoaderBlock','MmGetSystemRoutineAddress','PsLoadedModuleList'] if x in ex})
 for pattern in ['0f20d7803d','faf74570000002007506f6456c01']:
  at=0;found=[]
  while True:
   at=b.find(bytes.fromhex(pattern),at)
   if at<0:break
   found.append(hex(p.get_rva_from_offset(at)));at+=1
  print(pattern,found)
 for rva in ([0x6695a,0x656dc] if name=='ntoskrnl.exe' else [ex['MmGetSystemRoutineAddress']]):
  print('RVA',hex(rva))
  for i in m.disasm(p.get_data(rva,140),rva):print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
ram=(R/'reports/v2-live-30516/guest-ram.bin').read_bytes();u=lambda x:struct.unpack_from('<I',ram,x)[0]
for at in range(0,len(ram)-0x44,4):
 if u(at+0x18)==0x80400000 and u(at+0x20) in [0x1a2c40,0x1a3000]:
  print('Kernel module candidate physical',hex(at),[hex(u(at+k)) for k in range(0,0x44,4)])
