from pathlib import Path
import sys,json,collections,hashlib
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
    p=pefile.PE(str(R/'expanded'/name))
    ex={s.name.decode():s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
    for symbol in ('InterlockedCompareExchange','InterlockedExchangeAdd','ExInterlockedCompareExchange64'):
        at=ex[symbol];print(name,symbol,hex(at))
        print('\n'.join(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in md.disasm(p.get_data(at,120),at)))
    print('globals',{k:hex(v) for k,v in ex.items() if k in ('KeFeatureBits','KeNumberProcessors','KeLoaderBlock')})
m=json.loads((R/'installer-v19/ntoskrnl.exe.manifest.json').read_text())
counts=collections.Counter((x.get('domain','kernel'),x['op']) for x in m['items']);print(counts)
for name in ('afd.sys','ksecdd.sys','tcpip.sys'):
    x=next(x for x in m['items'] if x.get('module_name')==name)
    p=pefile.PE(str(R/'expanded'/x['source_path']))
    print(name,'entry',hex(p.OPTIONAL_HEADER.AddressOfEntryPoint),'headerfree',p.OPTIONAL_HEADER.SizeOfHeaders-(p.sections[-1].get_file_offset()+40))
    print('kernel imports',[(d.dll.decode(),len(d.imports)) for d in p.DIRECTORY_ENTRY_IMPORT])
