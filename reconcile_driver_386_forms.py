"""Classify operand support separately from linear disassembly alignment."""
from pathlib import Path
from types import SimpleNamespace
import sys,json,collections
R=Path(__file__).resolve().parent;sys.path.insert(0,str(R))
import build_kernel_386 as builder
builder.ITERATION=14;O=R/'reports'/sys.argv[1];p=O/'inventory.json';data=json.loads(p.read_text());changed=[]
manifest=json.loads((R/'installer-v14/ntoskrnl.exe.manifest.json').read_text());coverage=collections.defaultdict(list)
for x in manifest['items']:
 if x.get('domain') in ['driver','user']:coverage[(x['module_name'].lower(),x['rva'],x['bytes'])].append(x)
for m in data['modules']:
 for s in m['sites']:
  matches=[x for x in coverage[(m['name'],s['rva'],s['bytes'])] if x['module']['checksum']==m['checksum'] and x['module']['image_size']==m['image_size'] and (x['domain']=='driver' or x['preferred_base']==m['preferred_base'])]
  s['v14_coverage']='covered-exact-image' if any(x['module']['sha256']==m['sha256'] for x in matches) else 'guard-matches-different-image' if matches else 'not-covered'
  s['coverage_domains']=sorted({x['domain'] for x in matches})
  if s['current_emulator_form'] or s['unsupported_form'] or s['data_directory_overlap'] or s['op'] not in ['xadd','cmpxchg','bswap','invlpg','cmpxchg8b']:continue
  b=bytes.fromhex(s['bytes']);view=SimpleNamespace(sections=[SimpleNamespace(Characteristics=0x20000000,VirtualAddress=s['rva'],get_data=lambda b=b:b)],OPTIONAL_HEADER=SimpleNamespace(DATA_DIRECTORY=[]))
  accepted,rejected=builder.collect(view,True)
  if accepted:s['current_emulator_form']=True;s['entry']=accepted[0];changed.append({'module':m['name'],'rva':s['rva_hex'],'classification':'Supported operand form; alignment had prevented initial linear classification'})
  elif rejected:s['unsupported_form']=True;changed.append({'module':m['name'],'rva':s['rva_hex'],'classification':'Unsupported operand form'})
 m['uncovered_supported_reached']=sum(s['v14_coverage']=='not-covered' and s['current_emulator_form'] and s['evidence'] in ['control-flow-reached','observed-runtime-fault'] and not s['data_directory_overlap'] for s in m['sites'])
data['summary']['uncovered_supported_reached']=sum(m['uncovered_supported_reached'] for m in data['modules'])
data['summary']['coverage_counts']=dict(collections.Counter(s['v14_coverage'] for m in data['modules'] for s in m['sites']))
data['summary']['operand_form_reconciliation']=len(changed)
p.write_text(json.dumps(data,indent=2),encoding='utf-8');(O/'operand-form-reconciliation.json').write_text(json.dumps(changed,indent=2),encoding='utf-8');print('Reconciled',len(changed),'forms')
