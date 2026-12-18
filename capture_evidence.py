"""Record selected entry-point disassembly, without patching or executing NT."""
from pathlib import Path
import sys,json,hashlib
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'xp486-cpuid/tools/python'))
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
requested={
 'ntoskrnl.exe':['InterlockedCompareExchange','InterlockedExchangeAdd','ExInterlockedCompareExchange64','ProbeForWrite'],
 'kernel32.dll':['InterlockedCompareExchange','InterlockedExchangeAdd'],
 'uniproc/kernel32.dll':['InterlockedCompareExchange','InterlockedExchangeAdd'],
 'ntdll.dll':['RtlInterlockedCompareExchange64'],
}
result=[]
for name,names in requested.items():
 d=(ROOT/'expanded'/name).read_bytes(); p=pefile.PE(data=d)
 for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]):
  if not e.name or e.name.decode() not in names: continue
  md=Cs(CS_ARCH_X86,CS_MODE_32)
  size=100 if e.name==b'ExInterlockedCompareExchange64' else 90
  result.append({'file':name,'sha256':hashlib.sha256(d).hexdigest(),
    'export':e.name.decode(),'rva':hex(e.address),'forwarder':repr(e.forwarder),
    'instructions':[{'rva':hex(i.address),'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str}
      for i in md.disasm(p.get_data(e.address,size),e.address)]})
 p.close()
(ROOT/'reports/entrypoint-evidence.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
print('Recorded',len(result),'export entrypoints; nearby bytes do not prove native dispatch or fallback reachability.')
