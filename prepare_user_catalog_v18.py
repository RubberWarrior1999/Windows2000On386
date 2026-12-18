"""Preserve and validate exact TxfAux/update variants without executing guest files."""
from pathlib import Path
from types import SimpleNamespace
import sys, json, hashlib, io, subprocess, re, collections
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'xp486-cpuid/tools/python'),str(R.parent/'nt4-386-audit/tools/python')]
import pefile,capstone,pycdlib
import build_kernel_386 as builder
builder.ITERATION=18
O=R/'reports/iteration18-user-audit';O.mkdir(exist_ok=True)
D=R/'expanded/v18-audit';D.mkdir(exist_ok=True)
sha=lambda b:hashlib.sha256(b).hexdigest()
variants={};packages=[]
source=R.parent/'Windows 2000 - 386 installer v17 experimental.iso'
assert hashlib.file_digest(source.open('rb'),'sha256').hexdigest()=='2d74057d489acb51ce9a49b19f7345b8f33b103d9b27f4320da5d7f8c42f03cb'
cd=pycdlib.PyCdlib();cd.open(str(source))
try:
 for n,loc in enumerate(json.loads((R/'reports/iteration18-update-package-locations.json').read_text())):
  fp=io.BytesIO();cd.get_file_from_iso_fp(fp,iso_path=loc['path']);data=fp.getvalue()
  for k,c in enumerate(loc['cabinets']):
   folder=O/f'package-{n}-{k}';folder.mkdir(exist_ok=True);cab=folder/'payload.cab';cab.write_bytes(data[c['offset']:c['offset']+c['size']])
   cp=subprocess.run(['C:/Windows/System32/expand.exe','-F:*update.exe',str(cab),str(folder)],capture_output=True)
   assert cp.returncode==0,(loc,cp.stdout,cp.stderr)
   found=[p for p in folder.rglob('*') if p.is_file() and p.name.lower()=='update.exe'];assert found
   for p in found:
    raw=p.read_bytes();digest=sha(raw);variants.setdefault(digest,dict(raw=raw,sources=[]))['sources'].append(loc['path'])
   packages.append(dict(path=loc['path'],sha256=sha(data),cab_sha256=sha(cab.read_bytes())))
finally:cd.close()
historical=R/'reports/v17-update-error-20261012T1504Z/update-480bbbbd89d8.exe'
raw=historical.read_bytes();assert sha(raw)=='480bbbbd89d8275bacdd5cfce22d845785de61a1fbee787ebd2f67c54eaf3e21'
variants.setdefault(sha(raw),dict(raw=raw,sources=[]))['sources'].append(str(historical))
catalog=[];reviews=[]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
for digest,record in variants.items():
 raw=record['raw'];p=pefile.PE(data=raw);image=p.get_memory_mapped_image();base=p.OPTIONAL_HEADER.ImageBase
 path=D/(digest[:16]+'-update.exe');path.write_bytes(raw)
 ranges=[(s.VirtualAddress,s.VirtualAddress+min(s.Misc_VirtualSize,s.SizeOfRawData)) for s in p.sections if s.Characteristics&0x20000000]
 dirs=[(d.VirtualAddress,d.VirtualAddress+d.Size) for j,d in enumerate(p.OPTIONAL_HEADER.DATA_DIRECTORY) if j!=4 and d.Size]
 exe=lambda a:any(lo<=a<hi for lo,hi in ranges) and not any(lo<=a<hi for lo,hi in dirs)
 rel=[e.rva for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type==3]
 roots={p.OPTIONAL_HEADER.AddressOfEntryPoint}
 roots.update(e.address for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not e.forwarder and exe(e.address))
 for a in rel:
  target=int.from_bytes(image[a:a+4],'little')-base
  if exe(target):roots.add(target)
 for lo,hi in ranges:
  roots.update(lo+m.start() for m in re.finditer(b'\x55\x8b\xec',image[lo:hi]) if exe(lo+m.start()))
  # Fixed-base update.exe uses MSVC's out-of-line SEH prologue: these
  # functions have no 55 8B EC and no relocated function-pointer roots.
  for match in re.finditer(rb'\x6a.\x68....\xe8....',image[lo:hi],re.DOTALL):
   a=lo+match.start();call=a+7
   target=call+5+int.from_bytes(image[call+1:call+5],'little',signed=True)
   prolog=image[target:target+80] if exe(target) else b''
   if b'\x64\xa1\x00\x00\x00\x00' in prolog and b'\x64\xa3\x00\x00\x00\x00' in prolog:roots.add(a)
 decoded={};todo=list(roots)
 while todo:
  a=todo.pop()
  while exe(a) and a not in decoded:
   ins=next(md.disasm(image[a:a+15],a,count=1),None)
   if ins is None or not exe(a+ins.size-1):break
   decoded[a]=ins
   if ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_CALL):
    if ins.operands and ins.operands[0].type==capstone.x86_const.X86_OP_IMM and exe(ins.operands[0].imm):todo.append(ins.operands[0].imm)
   if ins.group(capstone.CS_GRP_RET) or ins.mnemonic in ['jmp','int3','ud2','hlt']:break
   a+=ins.size
 items=[];excluded=[]
 for a,ins in sorted(decoded.items()):
  if ins.mnemonic.removeprefix('lock ') not in ['xadd','cmpxchg','bswap','cmpxchg8b']:continue
  view=SimpleNamespace(sections=[SimpleNamespace(Characteristics=0x20000000,VirtualAddress=a,get_data=lambda b=bytes(ins.bytes):b)],OPTIONAL_HEADER=SimpleNamespace(DATA_DIRECTORY=[]))
  accepted,rejected=builder.collect(view,True)
  overlaps=[q for q in rel if q<a+ins.size and q+4>a]
  partial=any(not (a<=q and q+4<=a+ins.size) for q in overlaps)
  if not accepted or partial:
   excluded.append(dict(rva=hex(a),bytes=ins.bytes.hex(),asm=ins.mnemonic+' '+ins.op_str,reason='Unsupported form or partial relocation overlap'));continue
  item=accepted[0];item['evidence']='independent entry/export/code-pointer/frame-root traversal'
  items.append(item)
 for a in [0x72f51,0x7fa41,0x87fa1]:
  if p.get_data(a,4)==bytes.fromhex('f00fb10a'):
   assert any(i['rva']==a for i in items),('Observed UPDATE site not independently reached',digest,hex(a))
 entry=dict(name='update.exe',sha256=digest,checksum=p.OPTIONAL_HEADER.CheckSum,image_size=p.OPTIONAL_HEADER.SizeOfImage,preferred_base=base,source_path=path.relative_to(R/'expanded').as_posix(),domain='user',items=items)
 catalog.append(entry);reviews.append(dict(sha256=digest,sources=record['sources'],sites=len(items),excluded=excluded,roots=len(roots),decoded=len(decoded)))
tx=json.loads((R/'reports/txfaux-atomics-audit-20261012T121143Z/validated-not-applied.json').read_text())
raw=Path(tx['source_path']).read_bytes();assert sha(raw)==tx['sha256'];path=D/'txfaux.dll';path.write_bytes(raw)
tx.update(source_path='v18-audit/txfaux.dll',domain='user');tx.pop('applied',None);tx.pop('requires_tests_before_application',None);catalog.append(tx)
for mod in catalog:
 p=pefile.PE(str(R/'expanded'/mod['source_path']))
 mod['header_guard']=dict(nt_offset=p.DOS_HEADER.e_lfanew,timestamp=p.FILE_HEADER.TimeDateStamp,checksum=p.OPTIONAL_HEADER.CheckSum,image_size=p.OPTIONAL_HEADER.SizeOfImage)
 assert p.DOS_HEADER.e_lfanew+0x80<4096
report=dict(modules=len(catalog),update_variants=len(variants),update_packages=packages,sites=sum(len(m['items']) for m in catalog),reviews=reviews,txfaux_sites=len(tx['items']),applied_to_guest=False,limits=['Static validation and preferred-base guards; not coverage of rebased/generated code or every installer action.'])
(R/'reports/iteration18-validated-catalog.json').write_text(json.dumps(catalog,indent=2))
(O/'review.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2))
