"""Exercise new checksum/size identities and rejected identities per module."""
from pathlib import Path
import sys,json,copy,collections,hashlib
R=Path(__file__).resolve().parent;sys.argv=[__file__,'--iteration=31']
source=(R/'test_kernel_386.py').read_text();g={'__file__':str(R/'test_kernel_386.py')}
exec(compile(source.split('results=[]')[0],'exact-image-test-components','exec'),g)
rows=json.loads((R/'installer-v31/direct-drivers.json').read_text())['modules'];bysha={m['original_sha256']:m for m in rows if m.get('path')};results=[];total=0
for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
    raw=(R/'installer-v31'/name).read_bytes();m=json.loads((R/'installer-v31'/(name+'.manifest.json')).read_text());assert hashlib.sha256(raw).hexdigest()==m['output_sha256']
    p=g['pefile'].PE(data=raw);ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name};tested=set();count=0
    for original in m['items']:
        if original.get('domain')!='driver' or original['op']=='native_ud_alias':continue
        digest=original['module']['sha256'];identity=bysha.get(digest)
        key=(digest,original['op'])
        if not identity or key in tested:continue
        tested.add(key);item=copy.deepcopy(original);item['module'].update({k:identity[k] for k in ('checksum','image_size','sha256')})
        for seed in range(4):g['trial'](m,raw,ex,item,seed);count+=1
        for guard in ('module_checksum','module_size','module_name','bytes'):
            g['trial'](m,raw,ex,item,1,guard);count+=1
    assert {h for h,op in tested}==set(bysha)
    total+=count;results.append(dict(kernel=name,sha256=hashlib.sha256(raw).hexdigest(),module_operation_identities=len(tested),cases=count,passed=True))
    print(name,count,'new image identity / rejection PASS',flush=True)
report=dict(status='PASS',cases=total,results=results,scope='Every new module identity and operation class, plus checksum/size/name/opcode rejection')
(R/'reports/iteration31-compatible-image-tests.json').write_text(json.dumps(report,indent=2)+'\n')
