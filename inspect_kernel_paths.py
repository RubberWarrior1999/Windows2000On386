"""Print requested RVAs from the exact v2 kernel, for offline diagnosis."""
from pathlib import Path
import sys
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile,capstone
p=pefile.PE(str(R/'installer-v2/ntkrnlmp.exe'))
m=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);m.skipdata=True
for a in sys.argv[1:]:
 r=int(a,0);print('\nSource RVA',hex(r))
 for x in m.disasm(p.get_data(r,320),0x80400000+r):print(hex(x.address),x.bytes.hex(),x.mnemonic,x.op_str)
