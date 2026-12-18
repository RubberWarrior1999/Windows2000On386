"""Read-only NTLDR gate candidate search for the later installed-system boot."""
from pathlib import Path
import struct,json,sys,hashlib
R=Path(__file__).resolve().parent;sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
b=(R/'expanded/ntldr').read_bytes();pat=bytes.fromhex('0f20c05025fffffbff0f22c09c9c810c24000004009d9c599d580f22c032c081e1000004007502fec0c3')
det=[];at=0
while True:
 at=b.find(pat,at)
 if at<0:break
 det.append(at);at+=1
md=Cs(CS_ARCH_X86,CS_MODE_32);found=[]
for dest in det:
 for k in range(len(b)-5):
  if b[k]==0xe8 and k+5+struct.unpack_from('<i',b,k+1)[0]==dest:
   ins=[dict(offset=hex(i.address),bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for i in md.disasm(b[k:k+32],k)]
   found.append(dict(detector=hex(dest),call=hex(k),context=ins))
report=dict(source_sha256=hashlib.sha256(b).hexdigest(),detectors=[hex(x) for x in det],calls=found,scope='Read-only candidates; message target and branch behavior still need validation before any installed-boot patch.')
(R/'reports/ntldr-gate-candidates.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
