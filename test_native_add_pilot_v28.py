"""Native LOCK ADD versus original XADD, through the complete guarded window."""
from pathlib import Path
from datetime import datetime,timezone
import sys,json,hashlib,copy
import direct_386_backend as d
import test_direct_386_backend as t
R=d.R;O=R/'installer-v28';summary=json.loads((O/'native-add-pilot.json').read_text())
drivers=json.loads((O/'direct-drivers.json').read_text());results=[];total=0
for row in drivers['modules']:
    if not row.get('path'):continue
    changed=[x for x in row['selected'] if x.get('native_add_dead_result')]
    if not changed:continue
    raw=Path(row['path']).read_bytes();assert d.sha(raw)==row['sha256'];count=0
    for base in (0x80400000,0xf1400000):
        for family,cpus in ((3,1),(4,1),(5,1),(6,1),(3,2),(3,0)):
            t.select_test(raw,row,base,family,cpus);count+=1
        for x in changed:
            for seed in range(64):t.trial(raw,x,base,seed);count+=1
            for guard in ('pde_missing','pte_missing','readonly','cow','prototype','large','mmio','outside','cache','tf','cross_page','low'):
                t.trial(raw,x,base,1,guard);count+=1
            decoded=list(d.MD.disasm(bytes.fromhex(x['thunk_bytes']),x['thunk_rva']))
            assert any(i.mnemonic=='lock add' and i.op_str=='dword ptr [edi], eax' for i in decoded)
            assert not any(i.mnemonic.removeprefix('lock ') in ('xadd','cmpxchg','bswap','cpuid') for i in decoded)
    total+=count;results.append(dict(module=row['module'],sha256=d.sha(raw),native_add_sites=len(changed),cases=count,passed=True))
    print(row['module'],count,'native ADD / flags / fault guards PASS',flush=True)

# The kernel delta is confined to exact allowed driver identity constants and
# the PE checksum. Verify that, then exercise every site of the two new images.
sys.argv=[__file__,'--iteration=27']
g={'__file__':str(R/'test_kernel_386.py')}
exec(compile((R/'test_kernel_386.py').read_text().split('results=[]')[0],'base-exception-component-tests','exec'),g)
new_images={r['original_sha256']:r for r in drivers['modules'] if any(x.get('native_add_dead_result') for x in r['selected'])}
kernel_results=[]
for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
    path=O/name;raw=path.read_bytes();m=json.loads(path.with_name(name+'.manifest.json').read_text());assert d.sha(raw)==m['output_sha256']
    delta=m['native_add_pilot_compatibility'];old=(R/'installer-v27'/name).read_bytes();assert d.sha(old)==delta['base_kernel_sha256']
    p=g['pefile'].PE(data=raw);checksum=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    allowed=[(x,x+4) for x in delta['changed_identity_immediate_offsets']]+[(checksum,checksum+4)]
    assert len(old)==len(raw) and all(any(a<=i<b for a,b in allowed) for i,(x,y) in enumerate(zip(old,raw)) if x!=y)
    p.relocate_image(g['BASE']);payload=p.get_memory_mapped_image();ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    count=0;sites=0
    for original in m['items']:
        if original.get('domain')!='driver' or original['module']['sha256'] not in new_images:continue
        item=copy.deepcopy(original);identity=new_images[item['module']['sha256']]
        item['module'].update({k:identity[k] for k in ('checksum','image_size','sha256')})
        for seed in (0,1):g['trial'](m,payload,ex,item,seed);count+=1
        for guard in ('module_checksum','module_size','module_name'):
            g['trial'](m,payload,ex,item,1,guard);count+=1
        sites+=1
    total+=count;kernel_results.append(dict(kernel=name,sha256=m['output_sha256'],sites=sites,cases=count,passed=True,
                                          base_handler_byte_identity_verified=True))
    print(name,sites,count,'new image identity / unchanged handler PASS',flush=True)
report=dict(utc=datetime.now(timezone.utc).isoformat(),status='PASS',cases=total,drivers=results,kernels=kernel_results,
            native_add_is_in_guarded_direct_helper=True,memory_protection_and_original_fault_pc_preserved=True,
            limits='Two immediate nonfaulting overwrite proofs. Full binary conversion and full OS boot are not established.',
            iso_modified=False,vm_modified=False)
(R/'reports/iteration28-native-add-tests.json').write_text(json.dumps(report,indent=2)+'\n')
print('TOTAL',total,'PASS',flush=True)
