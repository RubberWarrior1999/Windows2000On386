"""Reproduce update fault identification from preserved artifacts only."""
from pathlib import Path
import sys,json,re,hashlib
O=Path(__file__).resolve().parent;R=O.parents[1]
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile,capstone
s=(O/'DRWTSN32.LOG.txt').read_text(encoding='utf-8');faults=[]
for block in s.split('Application exception occurred:')[1:]:
 def find(pattern):
  m=re.search(pattern,block);return m.group(1) if m else None
 faults.append({'pid':find(r'App:.*?pid=(\d+)'),'code':find(r'Exception number:\s*(\w+)'),'eip':find(r'eip=([0-9a-f]+)'),'fault':find(r'FAULT ->([^\r\n]+)')})
raw=(O/'update-480bbbbd89d8.exe').read_bytes()
assert hashlib.sha256(raw).hexdigest()=='480bbbbd89d8275bacdd5cfce22d845785de61a1fbee787ebd2f67c54eaf3e21'
p=pefile.PE(data=raw);rva=0x7fa41;code=p.get_data(rva,32)
assert p.OPTIONAL_HEADER.ImageBase==0x1000000 and code[:4]==bytes.fromhex('f00fb10a')
assert any(x['eip']=='0107fa41' and x['code']=='c000001e' for x in faults)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
report={'faults':faults,'matched_executable_sha256':hashlib.sha256(raw).hexdigest(),'image_base':hex(p.OPTIONAL_HEADER.ImageBase),'size_of_image':hex(p.OPTIONAL_HEADER.SizeOfImage),'rva':hex(rva),'instructions':[{'address':hex(i.address),'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str} for i in md.disasm(code,0x0107fa41)],'limit':'Preserved file matches Watson code context and image range. No historical whole resident image hash recovered; other update variants need separate identity validation.'}
(O/'address-identification.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
print(json.dumps({k:v for k,v in report.items() if k!='faults'},indent=2))
