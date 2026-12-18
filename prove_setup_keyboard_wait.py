"""Prove the guest wait loop, input buffer, caller and no bugcheck from RAM."""
from pathlib import Path
import sys,json,struct
R=Path(__file__).resolve().parent;sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile,capstone
ram=(R/'reports/v4-wait-13792/guest-ram.bin').read_bytes();capture=json.loads((R/'reports/v4-wait-13792/capture.json').read_text())
u=lambda a:struct.unpack_from('<I',ram,a)[0]
def phys(v):
 d=u(0x30000+(v>>22)*4);assert d&1
 t=u((d&~4095)+((v>>12)&1023)*4);assert t&1
 return (t&~4095)+(v&4095)
def uv(v):return u(phys(v))
p=pefile.PE(str(R/'expanded/setupdd.sys'));base=0xfef94000
assert p.get_data(0x18716,22).hex()=='33c9390d5c71060074f8a15c710600890d5c710600c3'
# Convert the preferred VA in its own relocation entry to a loaded VA.
keyboard=base+0x6715c-p.OPTIONAL_HEADER.ImageBase
expected=bytes.fromhex('33c9390d')+struct.pack('<I',keyboard)+bytes.fromhex('74f8a1')+struct.pack('<I',keyboard)+bytes.fromhex('890d')+struct.pack('<I',keyboard)+b'\xc3'
actual=ram[phys(base+0x18716):phys(base+0x18716)+len(expected)];assert actual==expected
slot=uv(keyboard);assert slot==0
bugcheck=list(struct.unpack_from('<5I',ram,0x485680));assert bugcheck==[0]*5
pcs={int(x['pc'],16) for x in capture['samples']};assert pcs<={base+0x18718,base+0x1871e}
sample=capture['samples'][-1];esp=int(sample['registers']['esp'],16);ebp=int(sample['registers']['ebp'],16);ret=uv(esp)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
print('Wait caller',hex(ret),'stack',hex(esp),'frame',hex(ebp))
if base<=ret<base+p.OPTIONAL_HEADER.SizeOfImage:
 for i in md.disasm(p.get_data(ret-base-5,75),ret-5):print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
stats=json.loads((R/'reports/v4-wait-13792/shim-analysis.json').read_text())['stats'];assert stats['native_fallback']==0 and stats['native_page_fault']==2
report=dict(kernel_bugcheck_data=bugcheck,keyboard_wait_pc=[hex(x) for x in pcs],keyboard_slot_address=hex(keyboard),keyboard_slot_value=slot,wait_caller=hex(ret),stats=stats,hardware_cpu='Am386DX40',statement='SETUPDD polls its empty keyboard input slot while kernel timer/interrupt work continues. No bugcheck and no unhandled #UD recorded. Current visible menu is not confirmed by this RAM evidence.')
(R/'reports/iteration4-keyboard-wait.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
