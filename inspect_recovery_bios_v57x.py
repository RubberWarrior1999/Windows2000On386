from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_16)
path=Path(__file__).resolve().parent.parent/'nt4-386-audit/emulator52/roms/machines/486sp3g/PCI-I-486SP3G_0306.001 (Beta).bin'
raw=path.read_bytes()[-65536:]
for i in md.disasm(raw[0xe830:0xe880],0xe830):print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
for i in md.disasm(raw[0xd720:0xd7c0],0xd720):print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
for folder in ['reports/performance-v57/extension/windows-recovery/vm/nvr','reports/movzx-v47/windows/486/nvr']:
    nvr=Path(__file__).resolve().parent/folder/'486sp3g.nvr';data=nvr.read_bytes();print(str(nvr),data.hex(),'checksum',hex(sum(data[0x10:0x2e])&65535),data[0x2e:0x30].hex())
