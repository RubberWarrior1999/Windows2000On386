import json
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
R=Path(__file__).resolve().parent;root=R/'reports/v57x-recovery-asus4';raw=(root/'guest-ram.bin').read_bytes();result=json.loads((root/'result.json').read_text());cs=dependency('capstone')
for mode in [cs.CS_MODE_16,cs.CS_MODE_32]:
    md=cs.Cs(cs.CS_ARCH_X86,mode);print('MODE',mode)
    for at,length in [(0x20240,48),(0x20380,48),(0x20770,48)]:
        print('ADDRESS',hex(at))
        for i in md.disasm(raw[at:at+length],at):print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
for at in [0x7c00,0x20000,0x300000]:print('RAM',hex(at),raw[at:at+96].hex())
print('STRINGS',[(word.decode(),raw.find(word)) for word in [b'GRUB',b'GRLDR',b'NTLDR',b'Press F1',b'Windows',b'BOOT']])
