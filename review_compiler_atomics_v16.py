"""Recover canonical instruction starts; a previous disp8 F0 is not LOCK."""
from pathlib import Path
import sys,json,hashlib,collections
from types import SimpleNamespace
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'xp486-cpuid/tools/python'),str(R.parent/'nt4-386-audit/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import build_kernel_386 as b
b.ITERATION=16
md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
inv=json.loads((R/'reports/driver-audit-20261010T0940/inventory.json').read_text())['modules']
known={(m['sha256'],s['rva'],s['bytes']) for m in json.loads((R/'reports/iteration15-validated-catalog.json').read_text()) for s in m['items']}
for kernel in ['ntoskrnl.exe','ntkrnlmp.exe']:
 known.update((s['module']['sha256'],s['rva'],s['bytes']) for s in json.loads((R/'installer-v15'/(kernel+'.manifest.json')).read_text())['items'] if 'module' in s)
main=json.loads((R/'reports/iteration16-context-review.json').read_text());known.update((s['sha256'],s['rva'],s['bytes']) for s in main['decisions'] if s['accepted'])
rows=[];seen=set();resolved=[];aliases=[]
for m in inv:
 if not (m['native_subsystem'] or m['name'].endswith('.sys')) or m['name'].startswith('hal'):continue
 sites=[s for s in m['sites'] if s['op'] in ['xadd','cmpxchg']]
 if not sites:continue
 raw=Path(m['binary']).read_bytes();assert hashlib.sha256(raw).hexdigest()==m['sha256']
 p=pefile.PE(data=raw);image=p.get_memory_mapped_image()
 rel={e.rva for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in block.entries if e.type==3}
 for s in sites:
  start=s['rva'];prefix=bytes.fromhex(s['bytes'])
  for skip in range(min(4,len(prefix)-1)+1):
   if skip and prefix[skip-1] not in [0xf0,0x66,0x67,0xf2,0xf3,0x26,0x2e,0x36,0x3e,0x64,0x65]:break
   a=start+skip;key=(m['sha256'],a)
   if key in seen:continue
   i=next(md.disasm(image[a:a+15],a,count=1),None)
   if not i or i.mnemonic.removeprefix('lock ') not in ['xadd','cmpxchg']:continue
   if i.op_str not in ['dword ptr [ecx], eax','dword ptr [ecx], edx']:continue
   seq=None
   for back in range(7,25):
    before=list(md.disasm(image[a-back:a],a-back))
    if not before or sum(q.size for q in before)!=back:continue
    if i.mnemonic.removeprefix('lock ')=='xadd':
     if len(before)!=2 or before[0].mnemonic!='mov' or before[1].mnemonic!='mov':continue
     if not before[0].op_str.startswith('eax, ') or not before[1].op_str.startswith('ecx, dword ptr '):continue
     if before[0].op_str.split(', ')[1] not in ['0','1','2','0xffffffff','0xfffffffe']:continue
    else:
     if len(before)!=3 or any(q.mnemonic!='mov' for q in before):continue
     if {q.op_str.split(',')[0] for q in before}!={'eax','ecx','edx'}:continue
    seq=before;break
   if seq is None:continue
   seen.add(key)
   if (m['sha256'],a,i.bytes.hex()) in known:
    if skip:aliases.append(dict(module=m['name'],sha256=m['sha256'],audit_rva=start,canonical_rva=a,canonical_bytes=i.bytes.hex(),reason='Candidate consumed displacement byte(s) from previous MOV; canonical instruction already covered',context=[dict(rva=q.address,bytes=q.bytes.hex(),asm=q.mnemonic+' '+q.op_str) for q in seq+[i]]))
    continue
   assert not any(q<a+i.size and q+4>a for q in rel)
   assert not any(d.VirtualAddress and d.Size and a<d.VirtualAddress+d.Size and a+i.size>d.VirtualAddress for j,d in enumerate(p.OPTIONAL_HEADER.DATA_DIRECTORY) if j!=4)
   view=SimpleNamespace(sections=[SimpleNamespace(Characteristics=0x20000000,VirtualAddress=a,get_data=lambda z=bytes(i.bytes):z)],OPTIONAL_HEADER=SimpleNamespace(DATA_DIRECTORY=[]))
   form,reject=b.collect(view,True);assert len(form)==1 and not reject
   item=form[0];item['evidence']='Independently decoded compiler register setup and canonical opcode boundary'
   row=dict(module=m['name'],sha256=m['sha256'],installed=m['installed'],rva=a,bytes=i.bytes.hex(),op=item['op'],item=item,audit_rva=start,removed_false_prefix_bytes=skip,context=[dict(rva=q.address,bytes=q.bytes.hex(),asm=q.mnemonic+' '+q.op_str) for q in seq+[i]])
   rows.append(row);resolved.append((m['sha256'],start))
   break
out=dict(sites=rows,counts=dict(collections.Counter(r['op'] for r in rows)),canonical_address_corrections=sum(r['removed_false_prefix_bytes']>0 for r in rows),already_covered_prefix_aliases=aliases,note='The F0 disp8 of a preceding MOV must not be folded into the following opcode. Exact bytes are guarded at the corrected runtime EIP; duplicate candidate aliases are explicitly resolved.')
(R/'reports/iteration16-canonical-atomics.json').write_text(json.dumps(out,indent=2))
print(json.dumps(dict(sites=len(rows),ops=out['counts'],canonical_address_corrections=out['canonical_address_corrections'],modules=dict(collections.Counter(r['module'] for r in rows))),indent=2))
