"""Confirm the remaining user #UD sites keep their existing exact guards."""
import json,sys,copy
from pathlib import Path
import direct_386_backend as d
R=d.R;O=R/'installer-v33';report=json.loads((O/'user-native-atomics.json').read_text())
sys.argv=[__file__,'--iteration=32'];source=(R/'test_kernel_386.py').read_text();g={'__file__':str(R/'test_kernel_386.py')}
exec(compile(source.split('results=[]')[0],'existing-exception-tests','exec'),g)
results=[];cases=0
for kernel in ('ntoskrnl.exe','ntkrnlmp.exe'):
    raw=(R/'installer-v32'/kernel).read_bytes();m=json.loads((R/'installer-v32'/(kernel+'.manifest.json')).read_text());assert d.sha(raw)==m['output_sha256']
    p=d.pefile.PE(data=raw);ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    for row in report['modules']:
        data=Path(row['path']).read_bytes();assert d.sha(data)==row['sha256'];q=d.pefile.PE(data=data)
        items=[x for x in m['items'] if x.get('domain')=='user' and x['module']['sha256']==row['original_sha256']]
        assert items and all(not x.get('header_guard') for x in items)
        modified={x['rva'] for x in row['selected']};checked=0
        for item in items:
            assert q.get_data(item['rva'],item['size']).hex()==item['bytes']
            if item['rva'] not in modified:checked+=1
        # Each remaining operation class enters the unchanged real kernel
        # handler; page/COW failures still take its native retry/fault route.
        chosen={}
        for item in items:
            if item['rva'] not in modified and not item.get('instruction_relocations'):chosen.setdefault(item['op'],item)
        count=0
        for item in chosen.values():
            for seed in range(4):g['trial'](m,raw,ex,item,seed);count+=1
            if 'memory' in item:
                for guard in ('pde_missing','pte_missing','readonly','cow','bytes'):
                    g['trial'](m,raw,ex,item,1,guard);count+=1
        cases+=count;results.append(dict(kernel=kernel,module=row['module'],sha256=row['sha256'],remaining_sites_byte_verified=checked,handler_cases=count,passed=True))
value=dict(status='PASS',cases=cases,results=results,kernel_binaries_unchanged=True,scope='Exact remaining opcode bytes and representative unchanged #UD/#PF behavior; no user header identity guard is weakened')
(R/'reports/iteration33-user-fallback-tests.json').write_text(json.dumps(value,indent=2)+'\n');print(cases,'remaining user handler cases PASS',flush=True)
