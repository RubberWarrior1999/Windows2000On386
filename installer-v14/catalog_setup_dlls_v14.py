"""Read-only inventory of installed DLLs, including Setup's import closure.

Keep exact byte sources under expanded/v14-stage for reproducible kernel guards.
Linear executable-section decoding is a candidate inventory, not reachability proof.
"""
from pathlib import Path
import sys,json,hashlib,collections
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'nt4-386-audit'),str(R.parent/'xp486-cpuid/tools/python')]
from inspect_installed_boot import FAT16
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from build_kernel_386 import collect
O=R/'expanded/v14-stage';O.mkdir(exist_ok=True)
f=FAT16(R/'vm/windows2000-386-v13/windows2000-v13-2gb.img')
catalog=[];inventory=[];imports={}
for path,e in f.files.items():
 if not path.startswith('/WINNT.1/SYSTEM32/') or path.count('/')!=3 or not path.endswith(('.DLL','.EXE')):continue
 raw=f.content(path)
 try:p=pefile.PE(data=raw)
 except pefile.PEFormatError:continue
 name=path.rsplit('/',1)[-1].lower();source='v14-stage/'+name
 dest=O/name
 if dest.exists():assert dest.read_bytes()==raw
 else:dest.write_bytes(raw)
 deps=[d.dll.decode().lower() for d in getattr(p,'DIRECTORY_ENTRY_IMPORT',[])]
 imports[name]=deps
 items,rejected=collect(p,include_cx8=True)
 md=Cs(CS_ARCH_X86,CS_MODE_32);md.skipdata=True
 other=[]
 for sec in p.sections:
  if not sec.Characteristics&0x20000000:continue
  for i in md.disasm(sec.get_data(),sec.VirtualAddress):
   op=i.mnemonic.removeprefix('lock ')
   if op in ['cpuid','rdmsr','wrmsr','rdtsc','invd','wbinvd','cmove','cmovne','fcomi','fcomip','fucomi','fucomip','sysenter','sysexit'] or (op=='mov' and 'cr4' in i.op_str):
    other.append(dict(rva=hex(i.address),asm=i.mnemonic+' '+i.op_str,bytes=i.bytes.hex()))
 rec=dict(name=name,source_path=source,sha256=hashlib.sha256(raw).hexdigest(),image_size=p.OPTIONAL_HEADER.SizeOfImage,checksum=p.OPTIONAL_HEADER.CheckSum,preferred_base=p.OPTIONAL_HEADER.ImageBase,items=items,rejected=rejected)
 inventory.append(dict(path=path,name=name,sha256=rec['sha256'],imports=deps,counts=dict(collections.Counter(x['op'] for x in items)),rejected=rejected,other_candidates=other))
 if name!='vga.dll' and not name.startswith(('hal','ntoskrnl','ntkrnl')):catalog.append(rec)
f.close()
roots=['setup.exe','syssetup.dll','svcpack.dll','grpconv.exe','winlogon.exe','lsass.exe','services.exe']
closure=set();todo=roots[:]
while todo:
 n=todo.pop()
 if n in closure:continue
 closure.add(n);todo.extend(imports.get(n,[]))
report=dict(read_only_guest=True,scope='All installed top-level System32 DLLs plus EXE import inventory; hardware HALs/VGA retain existing kernel domain handling.',roots=roots,static_import_closure=sorted(closure),missing_static_imports=sorted(closure-set(imports)),inventory=inventory,limits='Dynamic loads may add modules. Linear disassembly can find data or gated instructions; candidates require guards and tests before admission.')
(R/'reports/iteration14-dll-inventory.json').write_text(json.dumps(report,indent=2))
(R/'reports/iteration14-setup-dll-catalog.json').write_text(json.dumps(catalog,indent=2))
print(json.dumps(dict(modules=len(inventory),dlls=len(catalog),closure=len(closure),sites=sum(len(x['items']) for x in catalog),rejected={x['name']:x['rejected'] for x in catalog if x['rejected']},other={x['name']:x['other_candidates'] for x in inventory if x['other_candidates']},shlwapi=next(x for x in inventory if x['name']=='shlwapi.dll')),indent=2))
