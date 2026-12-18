"""Retained module blocks, kernel initializers and all FLTMGR sites on v41."""
import json,collections
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
import test_advanced_386 as a
import test_indirect_fltmgr_v40 as f

R=d.R;O=R/'installer-v41';M=json.loads((O/'graphics.json').read_text())


def main():
    assert M['status']=='OFFLINE_TESTED';counts=collections.Counter()
    for row in M['modules']:
        raw=Path(row['path']).read_bytes();assert d.sha(raw)==row['sha256']
        changed={x['rva'] for x in row['v41_updates']}
        for x in row['selected']:
            if x['rva'] in changed:continue
            for base in (0xa0000000 if row['module']=='win32k.sys' else 0x10000,0xf7400000):
                for seed in range(8):
                    if x['op']=='bswap_block':a.block(raw,x,base,seed)
                    else:t.trial(raw,x,base,seed)
                    counts['retained_driver_blocks']+=1
        print(row['module'],'retained blocks PASS',flush=True)
    for k in M['kernels']:
        raw=Path(k['path']).read_bytes();km=json.loads((O/(k['name']+'.manifest.json')).read_text());assert d.sha(raw)==km['output_sha256']
        for base in (0x80400000,0x81400000):
            for family,cpus in ((3,1),(4,1),(6,1),(3,2)):
                a.selector(raw,km['direct_privileged_backend'],base,family,cpus);counts['retained_kernel_selector']+=1
    fm=json.loads((O/'fltmgr-indirect.json').read_text());raw=Path(fm['path']).read_bytes();assert d.sha(raw)==fm['sha256']
    f.M=fm;f.RAW=raw;f.previous.M=fm;f.previous.RAW=raw;f.previous.v38.RAW=raw
    for k in fm['accepted_kernels']:
        for base in (0x10000,0xfc400000):
            for family,cpus in ((3,1),(4,1),(3,2)):
                f.previous.select(base,k,0x80400000,family,cpus);counts['retained_FLTMGR_full_selector_chain']+=1
        for x in fm['plans'][:-1]:
            for seed in range(8):
                old=f.previous.loop(x,0xfc400000,k,0x80400000,seed,False,race=True,runtime=True)
                new=f.previous.loop(x,0xfc400000,k,0x80400000,seed,True,race=True,runtime=True)
                assert old['finished']==new['finished'] and old['memory']==new['memory'];counts['retained_FLTMGR_v39']+=1
        for seed in range(8):
            old=f.run(0xfc400000,k,0x80400000,seed,False,race=True,runtime=True)
            new=f.run(0xfc400000,k,0x80400000,seed,True,race=True,runtime=True)
            assert all(old[key]==new[key] for key in ('finished','faults','memory','comparator_slot'));counts['retained_FLTMGR_v40']+=1
            old=f.previous.v38.function(0xfc400000,k,0x80400000,seed,False,race=True,runtime_kernel=True)
            new=f.previous.v38.function(0xfc400000,k,0x80400000,seed,True,race=True,runtime_kernel=True)
            assert old['finished']==new['finished'] and old['memory']==new['memory'];counts['retained_FLTMGR_v38']+=1
    report=dict(status='PASS',cases=sum(counts.values()),by_category=dict(counts),modules={x['module']:x['sha256'] for x in M['modules']},
        kernels={k['name']:k['sha256'] for k in M['kernels']},fltmgr_sha256=fm['sha256'],vm_modified=False,live_boot_tested=False)
    path=R/'reports/graphics-v41/regression.json';path.write_text(json.dumps(report,indent=2)+'\n')
    print('PASS',report['cases'],dict(counts),flush=True)


if __name__=='__main__':main()
