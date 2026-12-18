"""Exercise confirmed faults, each new module identity and conservative exclusions."""
from pathlib import Path
import sys,json,hashlib
R=Path(__file__).resolve().parent
sys.argv=[str(R/'test_kernel_386.py'),'--iteration=15']
g={'__file__':str(R/'test_kernel_386.py')}
exec(compile((R/'test_kernel_386.py').read_text().split('results=[]')[0],'shim-helper','exec'),g)
trial=g['trial'];pefile=g['pefile'];rows=[]
review=json.loads((R/'reports/iteration15-catalog-review.json').read_text())
assert len(review['esent_reviews'])==52
catalog=json.loads((R/'reports/iteration15-validated-catalog.json').read_text())
assert not any(i.get('instruction_relocations') for m in catalog for i in m['items'])
for name in g['core'].CONFIG:
 man=json.loads((R/'installer-v15'/(name+'.manifest.json')).read_text());raw=(R/'installer-v15'/name).read_bytes();p=pefile.PE(data=raw)
 assert hashlib.sha256(raw).hexdigest()==man['output_sha256']
 payload=p.get_memory_mapped_image();ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name};cases=0;seen=set()
 for item in man['items']:
  if not item.get('source_path','').startswith('v15-audit/'):continue
  key=(item['module_name'],item['module']['sha256'])
  if key not in seen:
   seen.add(key)
   guards=['cpu','smp','bytes']+(['module_checksum','module_name','module_size'] if item['domain']=='driver' else ['fetch_missing','fetch_supervisor','moved_user_base'])
   for guard in guards:
    trial(man,payload,ex,item,1,guard);cases+=1
 for module,rva,base in [('afd.sys',0x125e6,0xfeba1000),('esent.dll',0x60f4d,0xfc400000),('tcpip.sys',0x148b9,0xf9000000)]:
  item=next(x for x in man['items'] if x.get('module_name')==module and x['rva']==rva)
  for seed in range(8):
   for guard in [None,'pde_missing','pte_missing','cow','readonly','large','vga','outside_ram','cross_page']:
    trial(man,payload,ex,item,seed,guard,driver_base=base);cases+=1
  if module=='tcpip.sys':
   for ea in [0x81000ff8,0x81000043]:
    for seed in range(8):trial(man,payload,ex,item,seed,driver_base=base,target_ea=ea);cases+=1
 # All relocated instruction candidates remain unmodified and outside v15.
 inv=json.loads((R/'reports/driver-audit-20261010T0940/candidate-catalog-not-applied.json').read_text())['modules']
 for mod in inv:
  for item in mod['items']:
   if not item['instruction_relocations'] or item['partial_relocation_overlap']:continue
   if not mod['name'].startswith('hal'):continue
   sample=dict(item,domain='driver',module_name=mod['name'],preferred_base=mod['preferred_base'],module={k:mod[k] for k in ['checksum','image_size','sha256']})
   for seed in range(8):trial(man,payload,ex,sample,seed,'uncovered');cases+=1
 rows.append(dict(kernel=name,kernel_sha256=man['output_sha256'],cases=cases,new_module_identities=len(seen),confirmed_faults_covered=True,tcpip_cx8_tested=True,relocated_HAL_candidates_native_fallback=True,passed=True))
(R/'reports/iteration15-expansion-tests.json').write_text(json.dumps(rows,indent=2));print(json.dumps(rows,indent=2))
