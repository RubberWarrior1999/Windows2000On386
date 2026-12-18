"""Read-only comparison of the first native trap with an exact KSecDD image."""
from pathlib import Path
import hashlib,json,sys
root=Path(__file__).resolve().parent
sys.path.insert(0,str(root.parent/'xp486-cpuid/tools/python'))
import pefile,capstone
source=root/'reports'/'driver-audit-20261010T0940'/'binaries'/'4038e2e1a1a52edd-ksecdd.sys'
raw=source.read_bytes();pe=pefile.PE(data=raw)
base=0xfef68000;rva=0xaca1
pe.relocate_image(base)
start=rva-0x90;code=pe.get_data(start,0x130)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
ins=[dict(va=hex(i.address),bytes=i.bytes.hex(),text=i.mnemonic+' '+i.op_str) for i in md.disasm(code,base+start)]
report=dict(source=str(source),sha256=hashlib.sha256(raw).hexdigest(),pe_size=hex(pe.OPTIONAL_HEADER.SizeOfImage),pe_checksum=hex(pe.OPTIONAL_HEADER.CheckSum),fault_rva=hex(rva),fault_bytes=pe.get_data(rva,8).hex(),instructions=ins,read_only=True)
folder=root/'reports'/'v19-paused-fatal-20261013T1238Z'
(folder/'ksecdd-cpuid-context.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2))
