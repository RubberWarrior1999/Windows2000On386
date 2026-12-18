"""Keep sites reached by decoded control flow; report data-shaped candidates.

Export/entry roots and relocated function-pointer roots are evidence, not proof
that every indirect target is known. Unresolved candidates stay native errors.
"""
from pathlib import Path
import sys,json,struct,collections
R=Path(__file__).resolve().parent;sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile,capstone
path=R/'reports/iteration14-setup-dll-catalog.json';catalog=json.loads(path.read_text());audit=[];output=[]
for mod in catalog:
 p=pefile.PE(str(R/'expanded'/mod['source_path']));base=p.OPTIONAL_HEADER.ImageBase
 sections=[s for s in p.sections if s.Characteristics&0x20000000]
 def executable(v):return any(s.VirtualAddress<=v<s.VirtualAddress+min(s.Misc_VirtualSize,s.SizeOfRawData) for s in sections)
 roots={p.OPTIONAL_HEADER.AddressOfEntryPoint}
 roots.update(s.address for s in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not s.forwarder)
 for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]):
  for e in b.entries:
   if e.type!=3:continue
   try:v=struct.unpack('<I',p.get_data(e.rva,4))[0]-base
   except struct.error:continue
   if executable(v) and p.get_data(v,3).startswith((b'\x55\x8b\xec',b'\x8b\xff',b'\x53',b'\x56',b'\x57',b'\x83\xec',b'\x81\xec',b'\x8b\x4c\x24',b'\x8b\x44\x24')):roots.add(v)
 todo=list(v for v in roots if executable(v));seen=set();md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
 while todo:
  v=todo.pop()
  while executable(v) and v not in seen:
   instructions=list(md.disasm(p.get_data(v,512),v))
   if not instructions:break
   stop=False
   for i in instructions:
    if i.address!=v or v in seen or not executable(v):stop=True;break
    seen.add(v);op=i.mnemonic;nextv=v+i.size
    target=int(i.op_str,16) if i.op_str.startswith('0x') and op.startswith(('j','call','loop')) else None
    if target is not None and executable(target):todo.append(target)
    if op.startswith(('ret','iret')) or op in ['int3','hlt','ud2'] or op=='jmp':stop=True;break
    v=nextv
   if stop:break
 kept=[i for i in mod['items'] if i['rva'] in seen];unresolved=[i for i in mod['items'] if i['rva'] not in seen]
 reachable_rejected=[i for i in mod['rejected'] if i['rva'] in seen]
 audit.append(dict(source=mod['source_path'],roots=len(roots),decoded=len(seen),kept=len(kept),unresolved=unresolved,reachable_rejected=reachable_rejected,unreachable_rejected=[i for i in mod['rejected'] if i['rva'] not in seen]))
 mod['items']=kept;mod['rejected']=reachable_rejected
 if kept or reachable_rejected:output.append(mod)
 print(mod['name'],len(kept),'validated',len(unresolved),'unresolved',len(reachable_rejected),'unsupported',flush=True)
(R/'reports/iteration14-site-validation.json').write_text(json.dumps(audit,indent=2));path.write_text(json.dumps(output,indent=2))
print(json.dumps(dict(records=len(output),sites=sum(len(x['items']) for x in output),reachable_rejected={x['name']:x['rejected'] for x in output if x['rejected']},counts=dict(collections.Counter(i['op'] for m in output for i in m['items']))),indent=2))
