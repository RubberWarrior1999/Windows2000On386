"""Differential tests of every added exact user site and identity/memory guard."""
from pathlib import Path
import sys,json,hashlib
R=Path(__file__).resolve().parent
N=int(next((x.split('=')[1] for x in sys.argv if x.startswith('--iteration=')),'18'))
sys.argv=[str(R/'test_kernel_386.py'),f'--iteration={N}']
g={'__file__':str(R/'test_kernel_386.py')}
exec(compile((R/'test_kernel_386.py').read_text().split('results=[]')[0],'component-definitions','exec'),g)
rows=[]
for name in g['core'].CONFIG:
 raw=(R/f'installer-v{N}'/name).read_bytes();man=json.loads((R/f'installer-v{N}'/(name+'.manifest.json')).read_text());assert hashlib.sha256(raw).hexdigest()==man['output_sha256']
 p=g['pefile'].PE(data=raw);payload=p.get_memory_mapped_image();ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name};cases=0
 items=[i for i in man['items'] if i.get('source_path','').startswith('v18-audit/')]
 for item in items:
  for seed in range(8):g['trial'](man,payload,ex,item,seed);cases+=1
  for guard in ['cpu','smp','bytes','fetch_missing','fetch_supervisor','moved_user_base','module_name','module_size','module_checksum','module_timestamp','module_header_missing']:
   g['trial'](man,payload,ex,item,1,guard);cases+=1
  if 'memory' in item:
   for seed in [0,1]:
    for guard in ['pde_missing','pte_missing','cow','readonly','large','vga','outside_ram']:
     g['trial'](man,payload,ex,item,seed,guard);cases+=1
    if item['memory']['base'] in g['core'].REG and not item['memory']['index']:
     g['trial'](man,payload,ex,item,seed,'cross_page');cases+=1
     for ea in [0x11000ffc,0x11000043]:g['trial'](man,payload,ex,item,seed,target_ea=ea);cases+=1
 rows.append(dict(kernel=name,kernel_sha256=man['output_sha256'],sites=len(items),cases=cases,passed=True,identity_header_native_read_fault_retry_tested=True))
(R/f'reports/iteration{N}-user-tests.json').write_text(json.dumps(rows,indent=2));print(json.dumps(rows,indent=2))
