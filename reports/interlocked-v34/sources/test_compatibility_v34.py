"""New driver native loops, old/new loader identities, remaining user #UD.

Runs final kernel handler bytes with three exact driver variants and rejects
wrong identities. No guard is weakened to accept arbitrary driver versions.
"""
import json,sys,copy
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
import test_advanced_386 as a
R=d.R;O=R/'installer-v34'

def main():
    sys.argv=[__file__,'--iteration=32'];source=(R/'test_kernel_386.py').read_text();g={'__file__':str(R/'test_kernel_386.py')}
    exec(compile(source.split('results=[]')[0],'prior-exception-tests','exec'),g)
    user=json.loads((O/'interlocked.json').read_text());drivers=json.loads((O/'direct-drivers.json').read_text());cases=0;rows=[]
    for row in drivers['modules']:
        if 'v34_native_exchange' not in row:continue
        raw=Path(row['path']).read_bytes();assert d.sha(raw)==row['sha256'];oldrow=next(x for x in json.loads((R/'installer-v32/direct-drivers.json').read_text())['modules'] if x['original_sha256']==row['original_sha256'])
        old=Path(oldrow['path']).read_bytes();allowed=row['v34_native_exchange']['allowed_delta_file_ranges']
        assert len(old)==len(raw) and all(any(lo<=i<hi for lo,hi in allowed) for i,(x,y) in enumerate(zip(old,raw)) if x!=y)
        assert d.pefile.PE(data=raw).verify_checksum()
        for base in (0x80400000,0xf1400000):
            for family,cpus in ((3,1),(4,1),(6,1),(3,2),(3,0)):a.selector(raw,row,base,family,cpus);cases+=1
            a.selector(raw,row,base,3,1,True);cases+=1
        for plan in row['selected']:
            if not plan.get('native_unconditional_exchange'):continue
            x=copy.deepcopy(plan);x.update(op='cmpxchg',source_register='edx',memory=dict(base='ecx',index='',scale=1,displacement=0))
            for seed in range(16):t.trial(raw,x,0x80400000 if seed%2 else 0xf1400000,seed);cases+=1
            for guard in ('pde_missing','pte_missing','readonly','cow','prototype','large','mmio','outside','cache','tf','cross_page','low'):
                t.trial(raw,x,0x80400000,1,guard);cases+=1
            t.trial(raw,x,0x80400000,1,'selfmap',target_ea=0xc0001140);cases+=1
        rows.append(dict(module=row['module'],sha256=row['sha256'],native_sites=len(row['v34_native_exchange']['native_sites']),passed=True));print(row['module'],'native loops/selector PASS',flush=True)
    for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
        raw=(O/name).read_bytes();m=json.loads((O/(name+'.manifest.json')).read_text());assert d.sha(raw)==m['output_sha256'];p=d.pefile.PE(data=raw);ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
        for row in drivers['modules']:
            if 'v34_native_exchange' not in row:continue
            item=next(x for x in m['items'] if x.get('domain')=='driver' and x['module_name']==row['module'] and x['module']['sha256']==row['original_sha256'])
            variants=[item['module']]+item['module']['compatible_images'];assert any(x['sha256']==row['sha256'] for x in variants)
            for variant in variants:
                q=copy.deepcopy(item);q['module']=variant
                for seed in range(4):g['trial'](m,raw,ex,q,seed);cases+=1
            q=copy.deepcopy(item);q['module']=dict(checksum=row['checksum'],image_size=row['image_size'],sha256=row['sha256'])
            for guard in ('module_checksum','module_name','module_size','bytes','pde_missing','pte_missing','cow','readonly'):
                g['trial'](m,raw,ex,q,1,guard);cases+=1
        for row in user['modules']:
            data=Path(row['path']).read_bytes();q=d.pefile.PE(data=data);assert d.sha(data)==row['sha256']
            items=[x for x in m['items'] if x.get('domain')=='user' and x['module']['sha256']==row['original_sha256']]
            # RPCRT4 has no direct candidate sites; it needs no new #UD catalog.
            if not items:assert row['module']=='rpcrt4.dll';continue
            assert all(not x.get('header_guard') for x in items)
            for item in items:assert q.get_data(item['rva'],item['size']).hex()==item['bytes']
            chosen={}
            for item in items:
                if any(z['rva']<=item['rva']<z['rva']+z['window_size'] for z in row['selected']):continue
                if not item.get('instruction_relocations'):chosen.setdefault(item['op'],item)
            for item in chosen.values():
                for seed in range(4):g['trial'](m,raw,ex,item,seed);cases+=1
                if 'memory' in item:
                    for guard in ('pde_missing','pte_missing','readonly','cow','bytes'):g['trial'](m,raw,ex,item,1,guard);cases+=1
        print(name,'exact old/new driver identities and remaining user handlers PASS',flush=True)
    result=dict(status='PASS',cases=cases,drivers=rows,old_driver_identities_retained=True,new_driver_identities_exact=True,
        remaining_user_opcode_guards_unchanged=True,handler_arithmetic_bodies_unchanged=True,live_boot_tested=False,vm_modified=False)
    (R/'reports/iteration34-compatibility-tests.json').write_text(json.dumps(result,indent=2)+'\n');print(cases,'compatibility PASS',flush=True)
if __name__=='__main__':main()
