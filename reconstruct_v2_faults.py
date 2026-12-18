"""Recover direct bugcheck call records from v2 guest RAM."""
from pathlib import Path
import sys,struct,json,collections
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile,capstone
D=R/'reports'/sys.argv[1];ram=(D/'guest-ram.bin').read_bytes()
p=pefile.PE(str(R/'installer-v2/ntkrnlmp.exe'))
m=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);m.skipdata=True
base=0x80400000;calls=[]
for section in p.sections:
 if not section.Characteristics&0x20000000:continue
 b=section.get_data()
 for i in range(len(b)-5):
  if b[i]!=0xe8:continue
  rva=section.VirtualAddress+i
  if rva+5+struct.unpack_from('<i',b,i+1)[0]==0x2c1d6:calls.append(rva)
results=[]
for rva in calls:
 ret=base+rva+5;needle=struct.pack('<I',ret);at=0;hits=[]
 while True:
  at=ram.find(needle,at)
  if at<0:break
  if at+24<=len(ram):
   values=struct.unpack_from('<6I',ram,at)
   if values[1]<=0x200:
    hits.append({'physical':hex(at),'words':[hex(x) for x in values],
      'preceding_words':[hex(x) for x in struct.unpack_from('<8I',ram,max(0,at-32))]})
  at+=1
 if hits:
  print('Bugcheck caller',hex(base+rva),'matching records',len(hits))
  for x in hits[:5]+hits[-5:]:print(json.dumps(x))
  print('Source context')
  for x in m.disasm(p.get_data(rva-32,48),base+rva-32):print(hex(x.address),x.bytes.hex(),x.mnemonic,x.op_str)
  results.append({'call_rva':hex(rva),'count':len(hits),'records':hits})
(D/'bugcheck-records.json').write_text(json.dumps(results,indent=2),encoding='utf-8')
print('Candidate direct callers scanned:',len(calls))
