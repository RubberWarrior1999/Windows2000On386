"""The original #UD route must also recognize each new exact driver image.

The code sites are original bytes on disk / after a cold fast-path downgrade.
Exercise ALL such compiled sites with the new checksum+size pair, not only the
sites chosen for direct detours. Native/user identity checks remain mandatory.
"""
from pathlib import Path
from datetime import datetime,timezone
import sys,json,copy,hashlib
R=Path(__file__).resolve().parent
sys.argv=[__file__,'--iteration=27']
g={'__file__':str(R/'test_kernel_386.py')}
exec(compile((R/'test_kernel_386.py').read_text().split('results=[]')[0],'current-shim-component-tests','exec'),g)
rows=[]
for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
    path=R/'installer-v27'/name;raw=path.read_bytes();m=json.loads(path.with_name(name+'.manifest.json').read_text())
    assert hashlib.sha256(raw).hexdigest()==m['output_sha256']
    p=g['pefile'].PE(data=raw);p.relocate_image(g['BASE']);payload=p.get_memory_mapped_image()
    ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    count=0;sites=0
    for original in m['items']:
        if original.get('domain')!='driver' or not original['module'].get('compatible_images'):continue
        item=copy.deepcopy(original);new=item['module']['compatible_images'][0]
        item['module'].update({k:new[k] for k in ('checksum','image_size','sha256')})
        for seed in (0,1):g['trial'](m,payload,ex,item,seed);count+=1
        for guard in ('module_checksum','module_size','module_name'):
            g['trial'](m,payload,ex,item,1,guard);count+=1
        sites+=1
    rows.append(dict(kernel=name,sha256=m['output_sha256'],sites=sites,cases=count,passed=True))
    print(name,sites,count,'PASS',flush=True)
(R/'reports/iteration27-direct-identity-tests.json').write_text(json.dumps(dict(
    utc=datetime.now(timezone.utc).isoformat(),status='PASS',kernels=rows,cases=sum(r['cases'] for r in rows),
    policy='Exact original OR new checksum/size pair; no global relaxation of the module/byte guard'),indent=2)+'\n')
