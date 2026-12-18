"""Validate the preserved driver audit and review ESENT's indirect sites."""
from pathlib import Path
import sys,json,hashlib,shutil,collections
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'nt4-386-audit/tools/python'),str(R.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
O=R/'reports/driver-audit-20261010T0940'
inv={m['sha256']:m for m in json.loads((O/'inventory.json').read_text())['modules']}
candidates=json.loads((O/'candidate-catalog-not-applied.json').read_text())['modules']
dest=R/'expanded/v15-audit';dest.mkdir(exist_ok=True)
catalog=[];decisions=[]
for mod in candidates:
 raw=Path(mod['binary']).read_bytes();assert hashlib.sha256(raw).hexdigest()==mod['sha256']
 p=pefile.PE(data=raw);meta=inv[mod['sha256']];chosen=[]
 for item in mod['items']:
  reason=None
  if not meta['native_subsystem']:reason='Non-native multimedia/user variant: outside this driver expansion'
  elif mod['name'].startswith('hal'):reason='Alternate hardware HAL is not the installed 386 HAL; feature routing not validated'
  elif item['instruction_relocations']:reason='Instruction relocation/partial overlap needs a distinct dynamic guard; retain native fallback'
  elif item['op'] not in ['xadd','cmpxchg','bswap','cmpxchg8b']:reason='New privileged sites excluded; existing validated INVLPG coverage retained'
  elif item['evidence'] not in ['control-flow-reached','observed-runtime-fault']:reason='Indirect/unresolved or data-shaped candidate retained for further review'
  elif item['rva']%4096+item['size']>4096:reason='Instruction crosses a page; guard not expanded'
  if reason:decisions.append(dict(module=mod['name'],sha256=mod['sha256'],rva=item['rva'],bytes=item['bytes'],reason=reason));continue
  assert p.get_data(item['rva'],item['size']).hex()==item['bytes']
  assert not any(d.VirtualAddress and d.Size and d.VirtualAddress<=item['rva']<d.VirtualAddress+d.Size for j,d in enumerate(p.OPTIONAL_HEADER.DATA_DIRECTORY) if j!=4)
  clean={k:v for k,v in item.items() if k not in ['needs_context_validation','instruction_relocations','partial_relocation_overlap','needs_relocated_byte_guard']}
  chosen.append(clean)
 # Independently reviewed bounded helper: POP sequence + RET 4 establish code,
 # unlike starting a disassembler inside the preceding data table.
 if mod['name']=='tcpip.sys' and mod['sha256']=='80af01f8079a33934d674ca71fd4b90256119cf720a476996b31d055253a74fc':
  assert p.get_data(0x1489c,42).hex()=='5153558b4c24108be98b55048b45000bc07411b900000000bb00000000f00fc74d0075eb5d5b59c20400'
  item=next(i for i in mod['items'] if i['rva']==0x148b9)
  chosen.append({k:v for k,v in item.items() if k not in ['needs_context_validation','instruction_relocations','partial_relocation_overlap','needs_relocated_byte_guard']})
  chosen[-1]['evidence']='Reviewed complete CX8 helper; no runtime fault or CPU-gating claim'
  decisions=[d for d in decisions if not (d['sha256']==mod['sha256'] and d['rva']==0x148b9)]
 if chosen:
  filename=mod['sha256'][:16]+'-'+mod['name'];target=dest/filename
  if target.exists():assert target.read_bytes()==raw
  else:target.write_bytes(raw)
  catalog.append(dict(name=mod['name'],sha256=mod['sha256'],checksum=mod['checksum'],image_size=mod['image_size'],preferred_base=mod['preferred_base'],source_path='v15-audit/'+filename,domain='user' if mod['name'].endswith('.exe') or mod['name']=='csrsrv.dll' else 'driver',items=chosen))
esent=R/'expanded/v14-stage/esent.dll';raw=esent.read_bytes();sha=hashlib.sha256(raw).hexdigest()
assert sha=='c7394e9a1c7d1edabf4992c2efa596a1cd142048e8608dae2c401f33d76a6f38'
p=pefile.PE(data=raw);md=Cs(CS_ARCH_X86,CS_MODE_32);reviews=[];items=[]
for item in json.loads((O/'esent-unresolved-followup.json').read_text())[0]['unresolved']:
 a=item['rva'];assert p.get_data(a,item['size']).hex()==item['bytes']
 # All 52 sites use a repeated compiler-generated interlocked pattern.
 if item['op']=='cmpxchg':
  matches=[]
  for back in range(9,16):
   seq=list(md.disasm(p.get_data(a-back,back),a-back))
   if len(seq)==3 and sum(i.size for i in seq)==back and all(i.mnemonic=='mov' and i.op_str.startswith(reg+',') for i,reg in zip(seq,['ecx','edx','eax'])):matches.append(seq)
  assert matches,hex(a)
 else:
  assert item['op']=='xadd';assert p.get_data(a-5,5) in [bytes.fromhex('b802000000'),bytes.fromhex('b801000000')]
 after=list(md.disasm(p.get_data(a,28),a));assert after[0].address==a and after[0].size==item['size']
 assert len(after)>=5
 items.append(dict(item,evidence='Runtime-confirmed XADD' if a==0x60f4d else 'Reviewed compiler interlocked pattern and surrounding code; indirect reachability unresolved'))
 reviews.append(dict(rva=a,before=p.get_data(a-12,12).hex(),after=[dict(rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for i in after]))
assert len(items)==52
filename=sha[:16]+'-esent.dll';(dest/filename).write_bytes(raw)
catalog.append(dict(name='esent.dll',sha256=sha,checksum=p.OPTIONAL_HEADER.CheckSum,image_size=p.OPTIONAL_HEADER.SizeOfImage,preferred_base=p.OPTIONAL_HEADER.ImageBase,source_path='v15-audit/'+filename,domain='user',items=items))
out=R/'reports/iteration15-validated-catalog.json';assert not out.exists();out.write_text(json.dumps(catalog,indent=2))
(R/'reports/iteration15-catalog-review.json').write_text(json.dumps(dict(modules=len(catalog),sites=sum(len(m['items']) for m in catalog),domains=dict(collections.Counter(m['domain'] for m in catalog)),esent_reviews=reviews,excluded=decisions,scope='Exact arithmetic forms; no removal of native fallback; original audit retains all unsupported and unresolved occurrences'),indent=2))
print(json.dumps(dict(modules=len(catalog),sites=sum(len(m['items']) for m in catalog),excluded=len(decisions),esent_reviewed=len(items))))
