"""Read-only exact-image audit; no catalog or guest modifications."""
from pathlib import Path
import sys,json,struct,re,hashlib,datetime,collections,csv
from types import SimpleNamespace
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'nt4-386-audit'),str(R.parent/'xp486-cpuid/tools/python')]
from inspect_installed_boot import FAT16
import pefile,capstone
from capstone.x86_const import X86_OP_IMM
import build_kernel_386 as builder
builder.ITERATION=17
EXPECTED='2d17a1984c2ee23d52ffeb2a405d7eb65984230befa09562d0d2324dc48ecee4'
O=R/'reports'/('txfaux-atomics-audit-'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
O.mkdir(exist_ok=False)
f=FAT16(R/'vm/windows2000-386-v17/windows2000-v17-2gb.img')
try:raw=f.content('/WINNT.1/SYSTEM32/TXFAUX.DLL')
finally:f.close()
assert hashlib.sha256(raw).hexdigest()==EXPECTED
(O/'TxfAux.dll').write_bytes(raw)
p=pefile.PE(data=raw);base=p.OPTIONAL_HEADER.ImageBase;image=p.get_memory_mapped_image()
secs=[s for s in p.sections if s.Characteristics&0x20000000]
ranges=[(s.VirtualAddress,s.VirtualAddress+min(s.SizeOfRawData,s.Misc_VirtualSize)) for s in secs]
directories=[(j,d.VirtualAddress,d.VirtualAddress+d.Size) for j,d in enumerate(p.OPTIONAL_HEADER.DATA_DIRECTORY) if j!=4 and d.VirtualAddress and d.Size]
def executable(a):return any(lo<=a<hi for lo,hi in ranges)
def directory(a,n):return [j for j,lo,hi in directories if a<hi and a+n>lo]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
linear_md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);linear_md.skipdata=True
def decode(a):return next(md.disasm(image[a:a+15],a,count=1),None)
def atomic(i):return i and i.mnemonic.removeprefix('lock ') in ('xadd','cmpxchg')
primary={p.OPTIONAL_HEADER.AddressOfEntryPoint:['entry']}
for e in p.DIRECTORY_ENTRY_EXPORT.symbols:
 if not e.forwarder and executable(e.address):primary.setdefault(e.address,[]).append('export:'+((e.name or b'ordinal').decode(errors='replace')))
relocs=[e.rva for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type==3]
secondary={}
for a in relocs:
 if a+4>len(image):continue
 target=int.from_bytes(image[a:a+4],'little')-base
 if executable(target) and not directory(target,1):secondary.setdefault(target,[]).append('relocated-code-pointer:'+hex(a))
for sec in secs:
 for m in re.finditer(b'\x55\x8b\xec',sec.get_data()[:sec.Misc_VirtualSize]):
  a=sec.VirtualAddress+m.start()
  if not directory(a,3):secondary.setdefault(a,[]).append('MSVC-frame-prologue')
def walk(roots):
 decoded={};origin={};predecessors=collections.defaultdict(set);indirect=[];todo=[(a,a) for a in roots];edges=[]
 while todo:
  a,root=todo.pop()
  while executable(a) and a not in decoded and not directory(a,1):
   i=decode(a)
   if i is None or not executable(a+i.size-1):break
   decoded[a]=i;origin[a]=root
   jump=i.group(capstone.CS_GRP_JUMP) or i.mnemonic.startswith('loop')
   call=i.group(capstone.CS_GRP_CALL)
   if jump or call:
    if i.operands and i.operands[0].type==X86_OP_IMM:
     target=i.operands[0].imm
     if executable(target):todo.append((target,root));predecessors[target].add(a);edges.append([a,target,'branch'])
    else:indirect.append(dict(rva=hex(a),asm=i.mnemonic+' '+i.op_str,root=hex(root)))
   if i.group(capstone.CS_GRP_RET) or i.group(capstone.CS_GRP_IRET) or i.mnemonic in ('jmp','int3','hlt','ud2'):break
   predecessors[a+i.size].add(a);edges.append([a,a+i.size,'fallthrough']);a+=i.size
 return decoded,origin,predecessors,indirect,edges
trusted,trusted_origin,tp,ti,te=walk(primary)
independent,independent_origin,ip,ii,ie=walk({**primary,**secondary})
linear={};candidates={};raw_aliases=[]
for sec in secs:
 data=sec.get_data()[:min(sec.Misc_VirtualSize,sec.SizeOfRawData)]
 for i in linear_md.disasm(data,sec.VirtualAddress):
  linear[i.address]=i
  if atomic(i):candidates[i.address]=decode(i.address)
 # Decode every opcode hit independently, including operand-size and segment prefixes.
 for m in re.finditer(b'\x0f[\xb0\xb1\xc0\xc1]',data):
  q=m.start();start=q
  while start>0 and q-start<13 and data[start-1] in [0xf0,0xf2,0xf3,0x66,0x67,0x26,0x2e,0x36,0x3e,0x64,0x65]:start-=1
  a=sec.VirtualAddress+start;i=decode(a)
  if atomic(i):candidates.setdefault(a,i)
  if start!=q:raw_aliases.append(dict(opcode_rva=hex(sec.VirtualAddress+q),prefixed_start=hex(a),prefix_bytes=data[start:q].hex()))
# Recursive disassembly is an independent alignment source.
for a,i in independent.items():
 if atomic(i):candidates.setdefault(a,i)
manifest=json.loads((R/'installer-v17/ntoskrnl.exe.manifest.json').read_text())
def ctx(a,n=7):
 return [dict(rva=hex(i.address),bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for i in md.disasm(image[a:a+36],a,count=n)]
def overlaps(a,n,decoded):
 return [dict(rva=hex(k),bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for k,i in decoded.items() if k<a<k+i.size or a<k<a+n]
rows=[]
for a,i in sorted(candidates.items()):
 rel=[r for r in relocs if r<a+i.size and r+4>a]
 partial=any(not (a<=r and r+4<=a+i.size) for r in rel)
 dirs=directory(a,i.size)
 trust= a in trusted and trusted[a].bytes==i.bytes
 indep= a in independent and independent[a].bytes==i.bytes
 overlap=overlaps(a,i.size,trusted)
 independent_overlap=overlaps(a,i.size,independent) if not indep else []
 runtime=a in [0xc060,0xcb45]
 evidence=[]
 if runtime:evidence.append('observed-runtime-fault')
 if trust:evidence.append('entry-export-direct-control-flow')
 if indep:evidence.append('independent-function-pointer-or-frame-root')
 if a in linear and linear[a].bytes==i.bytes:evidence.append('linear-instruction-boundary')
 status='validated-code-boundary' if (runtime or trust or indep) and not dirs and not partial and not overlap else 'unresolved'
 if (dirs or partial or overlap or independent_overlap) and not runtime:status='excluded-data-or-conflicting-boundary'
 view=SimpleNamespace(sections=[SimpleNamespace(Characteristics=0x20000000,VirtualAddress=a,get_data=lambda b=bytes(i.bytes):b)],OPTIONAL_HEADER=SimpleNamespace(DATA_DIRECTORY=[]))
 accepted,rejected=builder.collect(view)
 matches=[x for x in manifest['items'] if x.get('module_name','').lower()=='txfaux.dll' and x['rva']==a and x['bytes']==i.bytes.hex() and x.get('module',{}).get('sha256')==EXPECTED]
 root=trusted_origin[a] if trust else independent_origin.get(a)
 prior=sorted((k,x) for k,x in independent.items() if k<a and k+x.size<=a)[-5:]
 row=dict(rva=a,rva_hex=hex(a),preferred_address=hex(base+a),bytes=i.bytes.hex(),size=i.size,asm=i.mnemonic+' '+i.op_str,
  op=i.mnemonic.removeprefix('lock '),locked=i.mnemonic.startswith('lock '),status=status,evidence=evidence,
  root=hex(root) if root is not None else None,root_sources=primary.get(root,secondary.get(root,[])),
  predecessors=[hex(x) for x in sorted(tp.get(a,set())|ip.get(a,set()))],data_directory_overlap=dirs,instruction_relocations=[hex(r) for r in rel],
  partial_relocation_overlap=partial,trusted_instruction_overlap=overlap,independent_instruction_overlap=independent_overlap,
  exclusion_reason=('Opcode/prefix begins inside another independently decoded instruction' if overlap or independent_overlap else 'PE data-directory or partial relocation overlap' if dirs or partial else None),
  shim_form_supported=bool(accepted),builder_item=accepted[0] if accepted else None,
  v17_covered=bool(matches),instruction_fetch_spans_page=a%4096+i.size>4096,
  context_before=[dict(rva=hex(k),bytes=x.bytes.hex(),asm=x.mnemonic+' '+x.op_str) for k,x in prior],context_from_site=ctx(a))
 rows.append(row)
assert all(next(r for r in rows if r['rva']==a)['status']=='validated-code-boundary' for a in [0xc060,0xcb45])
summary=dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),source='/WINNT.1/SYSTEM32/TXFAUX.DLL',sha256=EXPECTED,file_size=len(raw),
 preferred_base=hex(base),image_size=hex(p.OPTIONAL_HEADER.SizeOfImage),checksum=hex(p.OPTIONAL_HEADER.CheckSum),
 total_candidates=len(rows),status_counts=dict(collections.Counter(r['status'] for r in rows)),
 valid_mnemonic_counts=dict(collections.Counter(('lock ' if r['locked'] else '')+r['op'] for r in rows if r['status']=='validated-code-boundary')),
 linear_atomic_count=sum(atomic(i) for i in linear.values()),primary_roots=len(primary),independent_roots=len(secondary),
 trusted_decoded=len(trusted),independent_decoded=len(independent),unresolved_indirect_branches=len(ii),
 relocated_sites=sum(bool(r['instruction_relocations']) for r in rows if r['status']=='validated-code-boundary'),
 unsupported_valid_sites=sum(not r['shim_form_supported'] for r in rows if r['status']=='validated-code-boundary'),
 v17_covered_sites=sum(r['v17_covered'] for r in rows),read_only_guest=True,catalog_applied=False,
 limits=['Static code boundaries do not prove every path executes or a complete dynamic call graph.',
 'Relocated pointers and MSVC prologues provide supporting static evidence, not independent runtime proof.',
 'No execution tests of newly admitted sites or new shim build were performed in this audit.',
 'Only the exact installed TXFAUX image was audited; another hash requires its own audit.',
 'Current shim form acceptance does not by itself establish memory, flag or atomicity correctness.'])
(O/'audit.json').write_text(json.dumps(dict(summary=summary,sites=rows,opcode_suffix_aliases=raw_aliases,indirect_branches=ii),indent=2),encoding='utf-8')
valid=[r for r in rows if r['status']=='validated-code-boundary']
catalog=dict(name='txfaux.dll',sha256=EXPECTED,preferred_base=base,image_size=p.OPTIONAL_HEADER.SizeOfImage,checksum=p.OPTIONAL_HEADER.CheckSum,
 source_path=str(O/'TxfAux.dll'),items=[r['builder_item'] for r in valid if r['builder_item']],applied=False,requires_tests_before_application=True)
(O/'validated-not-applied.json').write_text(json.dumps(catalog,indent=2),encoding='utf-8')
with (O/'sites.csv').open('w',newline='',encoding='utf-8-sig') as h:
 keys=['rva_hex','preferred_address','bytes','asm','status','root','shim_form_supported','v17_covered','instruction_relocations']
 w=csv.DictWriter(h,fieldnames=keys,extrasaction='ignore');w.writeheader();w.writerows(rows)
text=['# Auditoría de atómicos de TxfAux.dll','',f'SHA256: `{EXPECTED}`.', '',
 f'Candidatos: {len(rows)}. Clasificación: {summary["status_counts"]}.',
 f'Instrucciones con límite de código validado: {summary["valid_mnemonic_counts"]}.',
 f'Sitios con relocaciones en la instrucción: {summary["relocated_sites"]}; formas no soportadas por el colector actual: {summary["unsupported_valid_sites"]}; cubiertos por v17: {summary["v17_covered_sites"]}.','',
 'Los RVA 0xc060 (dllhost, Dr. Watson) y 0xcb45 (MSDTC, RAM) tienen evidencia de ejecución. svchost mostró 0x6de8cb45, pero su contexto completo no se recuperó.','',
 'Se combinaron barrido lineal, búsqueda independiente de opcodes, recorridos desde entrada/exportaciones, referencias a código con relocaciones y prólogos MSVC. Los opcodes sin LOCK que comienzan dentro de una instrucción con LOCK no se cuentan dos veces; los alias se preservan en audit.json.','',
 'validated-not-applied.json es material revisado para construir y probar una futura iteración; no se añadió al constructor ni se modificó la VM.','',
 '## Sitios','', '| RVA | Dirección preferida | Bytes | Instrucción | Clasificación |','|---|---|---|---|---|']
text += [f'| {r["rva_hex"]} | {r["preferred_address"]} | `{r["bytes"]}` | `{r["asm"]}` | {r["status"]} |' for r in rows]
text += ['','## Límites','']+['- '+s for s in summary['limits']]
(O/'informe.md').write_text('\n'.join(text)+'\n',encoding='utf-8')
(R/'reports/txfaux-atomics-audit-latest.json').write_text(json.dumps(dict(directory=str(O),summary=summary),indent=2),encoding='utf-8')
print(json.dumps(dict(directory=str(O),summary=summary,unresolved=[r['rva_hex'] for r in rows if r['status']=='unresolved']),indent=2))
