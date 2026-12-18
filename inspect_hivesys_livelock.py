"""Read-only saved-RAM inspection of the repeated HIVESYS shim #PF."""
from pathlib import Path
import sys,struct,json
R=Path(__file__).resolve().parent;sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile,capstone
ram=(R/'reports/v6-hivesys-first-14496/guest-ram.bin').read_bytes();u=lambda a:struct.unpack_from('<I',ram,a)[0]
va=0xe100ee4c;pd=0x30000;d=u(pd+4*(va>>22));pte_phys=(d&0xfffff000)+4*((va>>12)&1023);t=u(pte_phys)
p=pefile.PE(str(R/'expanded/ntkrnlmp.exe'));md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
ins=[dict(address=hex(i.address),bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for i in md.disasm(p.get_data(0xdb56a,42),0x804db56a)]
report=dict(eip='0x804db57b',operand=hex(va),pde=hex(d),pte=hex(t),pde_present=bool(d&1),pde_writable=bool(d&2),pte_present=bool(t&1),pte_writable=bool(t&2),pte_copy_on_write=bool(t&0x200),page_physical=hex(t&0xfffff000),pte_physical=hex(pte_phys),page_bytes=ram[(t&0xfffff000):(t&0xfffff000)+96].hex(),instructions=ins)
(R/'reports/iteration6-hivesys-livelock.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
