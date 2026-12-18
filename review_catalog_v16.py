"""Revisit unresolved sites using independent function/relocation roots.

No guest writes. Preserve a decision and decoded context for every candidate.
"""
from pathlib import Path
import sys,json,hashlib,struct,collections,re
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'nt4-386-audit/tools/python'),str(R.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
O=R/'reports/driver-audit-20261010T0940'
inv=json.loads((O/'inventory.json').read_text())['modules']
cat={m['sha256']:m for m in json.loads((O/'candidate-catalog-not-applied.json').read_text())['modules']}
old=json.loads((R/'reports/iteration15-validated-catalog.json').read_text())
covered={(m['sha256'],s['rva'],s['bytes']) for m in old for s in m['items']}
md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=False
rows=[];unsupported=[];module_rows=[]
extra='--extra-sys' in sys.argv
overlap='--overlap-only' in sys.argv
pending={(d['sha256'],d['rva']) for d in json.loads((R/'reports/iteration16-catalog-review.json').read_text())['excluded'] if d['reason']=='No independent instruction-boundary/context validation'} if overlap else set()
pending_images={s for s,a in pending}
for index,m in enumerate(inv):
 if overlap and m['sha256'] not in pending_images:continue
 if extra:
  if m['native_subsystem'] or not m['name'].endswith('.sys'):continue
 elif not m['native_subsystem'] and not (overlap and m['name'].endswith('.sys')):continue
 if not any(s['current_emulator_form'] or s['unsupported_form'] for s in m['sites']):
  module_rows.append(dict(name=m['name'],sha256=m['sha256'],installed=m['installed'],roots=0,decoded=0,reason='No arithmetic/invalidation opcode candidate in complete original audit'))
  continue
 if index%25==0:print('Context review',index,m['name'],flush=True)
 raw=Path(m['binary']).read_bytes();assert hashlib.sha256(raw).hexdigest()==m['sha256']
 p=pefile.PE(data=raw);base=p.OPTIONAL_HEADER.ImageBase;image=p.get_memory_mapped_image()
 secs=[s for s in p.sections if s.Characteristics&0x20000000]
 ranges=[(s.VirtualAddress,s.VirtualAddress+min(s.SizeOfRawData,s.Misc_VirtualSize)) for s in secs]
 dirs=[(j,d.VirtualAddress,d.VirtualAddress+d.Size) for j,d in enumerate(p.OPTIONAL_HEADER.DATA_DIRECTORY) if j!=4 and d.VirtualAddress and d.Size]
 def executable(a):return any(lo<=a<hi for lo,hi in ranges)
 def directory(a,n):return [j for j,lo,hi in dirs if a<hi and a+n>lo]
 roots={p.OPTIONAL_HEADER.AddressOfEntryPoint:'entry'}
 for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]):
  if not e.forwarder and executable(e.address):roots[e.address]='export'
 for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]):
  for e in b.entries:
   if e.type!=3:continue
   q=image[e.rva:e.rva+4]
   if len(q)==4:
    v=int.from_bytes(q,'little')-base
    if executable(v) and not directory(v,1):roots.setdefault(v,'relocated function pointer')
 # Independent standard MSVC frame prologues recover functions omitted by
 # exports and indirect-call traversal. No opcode candidate is itself a root.
 for sec in secs:
  for q in re.finditer(b'\x55\x8b\xec',sec.get_data()):
   a=sec.VirtualAddress+q.start()
   if not directory(a,3):roots.setdefault(a,'MSVC frame prologue')
 decoded={};origins={};todo=list(roots)
 while todo:
  a=todo.pop();origin=a
  while executable(a) and a not in decoded and not directory(a,1):
   i=next(md.disasm_lite(image[a:a+15],a,count=1),None)
   if i is None:break
   decoded[a]=i;origins[a]=origin
   address,size,mnemonic,op_str=i
   if mnemonic.startswith(('j','call','loop')):
    if re.fullmatch('0x[0-9a-f]+',op_str):
     target=int(op_str,16)
     if executable(target):todo.append(target);roots.setdefault(target,'direct control transfer')
   if mnemonic.startswith(('ret','iret')) or mnemonic in ['jmp','int3','hlt','ud2']:break
   a+=size
 for s in m['sites']:
  if s['unsupported_form'] and s['rva'] in decoded:
   i=decoded[s['rva']]
   if image[i[0]:i[0]+i[1]].hex()==s['bytes']:unsupported.append(dict(module=m['name'],sha256=m['sha256'],installed=m['installed'],**s,root=origins[s['rva']]))
 for s in cat.get(m['sha256'],{}).get('items',[]):
  a=s['rva'];key=(m['sha256'],a,s['bytes']);reason=None;evidence=None
  if key in covered:reason='Already included in v15 exact-image catalog'
  elif m['name'].startswith('hal'):reason='Alternate HAL/CPU routing, retain original handler'
  elif s['op'] not in ['xadd','cmpxchg','bswap','cmpxchg8b']:reason='Privileged instruction outside arithmetic expansion'
  elif directory(a,s['size']):reason='PE data directory overlap'
  elif s['partial_relocation_overlap']:reason='Partial pointer relocation overlap: not validated code'
  elif a%4096+s['size']>4096:reason='Instruction fetch spans pages; retain original handler'
  else:
   i=decoded.get(a)
   if i is not None and image[i[0]:i[0]+i[1]].hex()==s['bytes']:
    evidence='Independent recursive function decoding';root=origins[a]
   elif s['evidence'] in ['control-flow-reached','observed-runtime-fault']:
    evidence=s['evidence'];root=None
   else:reason='No independent instruction-boundary/context validation'
  context=[]
  if not reason:
   assert p.get_data(a,s['size']).hex()==s['bytes']
   context=[dict(rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for i in md.disasm(p.get_data(a,28),a)]
  rows.append(dict(module=m['name'],sha256=m['sha256'],installed=m['installed'],rva=a,bytes=s['bytes'],op=s['op'],accepted=not reason,reason=reason,evidence=evidence,root=root if not reason else None,relocations=s['instruction_relocations'],item=s,context=context))
  if overlap and (m['sha256'],a) in pending:
   covering=[decoded[a-back] for back in range(1,16) if a-back in decoded and decoded[a-back][0]+decoded[a-back][1]>a]
   if covering:
    q=covering[0];rows[-1]['overlap_evidence']=dict(rva=q[0],bytes=image[q[0]:q[0]+q[1]].hex(),asm=q[2]+' '+q[3],root=origins[q[0]],classification='Opcode-shaped bytes inside another independently decoded instruction')
 module_rows.append(dict(name=m['name'],sha256=m['sha256'],installed=m['installed'],roots=len(roots),decoded=len(decoded)))
out=dict(modules=module_rows,decisions=rows,unsupported_reached=unsupported,counts=dict(collections.Counter(r['reason'] or 'accepted' for r in rows)))
if overlap:
 out['decisions']=[r for r in rows if (r['sha256'],r['rva']) in pending]
 out['overlap_classified']=sum('overlap_evidence' in r for r in out['decisions'])
 out['still_without_boundary_evidence']=sum('overlap_evidence' not in r for r in out['decisions'])
 print('Excluded-site overlap classification',out['overlap_classified'],'still unvalidated',out['still_without_boundary_evidence'],flush=True)
(R/('reports/iteration16-overlap-review.json' if overlap else 'reports/iteration16-context-extra-sys.json' if extra else 'reports/iteration16-context-review.json')).write_text(json.dumps(out,indent=2))
print(json.dumps(dict(counts=out['counts'],new_ops=dict(collections.Counter(r['op'] for r in rows if r['accepted'])),new_modules=len({r['sha256'] for r in rows if r['accepted']}),relocated=[{k:r[k] for k in ['module','rva','bytes','relocations']} for r in rows if r['accepted'] and r['relocations']],unsupported_reached=[{k:s[k] for k in ['module','rva_hex','asm','installed']} for s in unsupported]),indent=2))
