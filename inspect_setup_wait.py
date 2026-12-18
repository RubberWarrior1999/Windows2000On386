from pathlib import Path
import sys
R=Path(__file__).resolve().parent;sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile,capstone
p=pefile.PE(str(R/'expanded/setupdd.sys'));m=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
for a in [0x186c0,0x18700,0x18740]:
 print('SETUPDD RVA',hex(a))
 for i in m.disasm(p.get_data(a,85),0xfef94000+a):print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
