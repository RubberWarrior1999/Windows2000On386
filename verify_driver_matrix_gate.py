"""Require complete per-site driver testing bound to the exact ISO kernels."""
from pathlib import Path
import json, hashlib, collections, sys
R=Path(__file__).resolve().parent

def verify(iteration, report_override=None):
    pointer=(dict(status='PASS',smoke=False,report=str(report_override)) if report_override else
             json.loads((R/f'reports/iteration{iteration}-all-driver-tests-latest.json').read_text()))
    assert pointer['status']=='PASS' and not pointer['smoke'], 'Full driver matrix required'
    path=Path(pointer['report']);report=json.loads(path.read_text())
    assert report['status']=='PASS' and report['complete'] and report['all_sites_tested']
    recorded=collections.defaultdict(set);counts=collections.Counter()
    with (path.parent/'cases.jsonl').open() as f:
        for line in f:
            row=json.loads(line);assert row['passed']
            key=(row['kernel'],row['module_sha256'],row['rva'])
            token=(row['test'],row.get('guard'),row.get('seed'),row.get('address'),row.get('mode'))
            assert token not in recorded[key], 'Duplicate test result'
            recorded[key].add(token);counts[row['kernel']]+=1
    assert sum(counts.values())==report['cases_passed']
    verified=[];compiled=set()
    for name in ['ntoskrnl.exe','ntkrnlmp.exe']:
        kernel=R/f'installer-v{iteration}'/name
        digest=hashlib.sha256(kernel.read_bytes()).hexdigest()
        man=json.loads(kernel.with_name(name+'.manifest.json').read_text())
        if name=='ntoskrnl.exe':
            compiled={(x['module']['sha256'],x['rva'],x['bytes']) for x in man['items'] if x.get('module')}
        run=next(x for x in report['kernels'] if x['kernel']==name)
        assert digest==man['output_sha256']==run['kernel_sha256']
        sites=[x for x in man['items'] if x.get('domain')=='driver']
        assert run['sites_tested']==run['all_compiled_driver_sites']==len(sites)
        for item in sites:
            got=recorded[(name,item['module']['sha256'],hex(item['rva']))]
            expected={('real_UD_entry_IRETD',None,seed,None,None) for seed in range(4)}
            expected.update(('identity_or_cpu_guard',guard,1,None,None) for guard in
                ['cpu','smp','bytes','module_checksum','module_name','module_size'])
            if iteration>=19 and item['module_name'].casefold()=='tcpip.sys' and item['rva']==0x45bad:
                expected.update(('runtime_vs_boot_module_list',None,seed,None,mode)
                                for mode in ['stale_boot','early_boot','partial_runtime'] for seed in range(4))
            if 'memory' in item:
                for seed in ([0,1] if item['op'].startswith('cmpxchg') else [1]):
                    expected.update(('memory_guard',guard,seed,None,None) for guard in
                        ['pde_missing','pte_missing','cow','readonly','large','vga','outside_ram','cross_page'])
                    width=8 if item['op']=='cmpxchg8b' else 4
                    expected.update(('last_page_operand_or_unaligned',None,seed,hex(address),None)
                                    for address in [0x81000ffc if width==4 else 0x81000ff8,0x81000043])
            assert got==expected, (name,item['module_name'],hex(item['rva']),expected-got,got-expected)
        assert run['cases']==counts[name]
        verified.append(dict(kernel=name,sha256=digest,sites=len(sites),cases=counts[name]))
    # Testing only compiled sites would have missed the earlier AFD omission.
    # Independently cross-check the installed inventory against final bytes.
    accounting=json.loads((R/f'reports/iteration{iteration}-current-driver-accounting.json').read_text())
    assert accounting['all_installed_pe_drivers_accounted'] and not accounting['missing']
    inventory=json.loads((R/'reports/driver-audit-20261010T0940/inventory.json').read_text())['modules']
    additions=R/f'reports/iteration{iteration}-inventory-additions.json'
    if additions.exists():
        for module in json.loads(additions.read_text()):
            assert hashlib.sha256(Path(module['binary']).read_bytes()).hexdigest()==module['sha256']
            inventory.append(module)
    installed={x['sha256'] for x in accounting['verified']}
    aliases={(x['sha256'],x['audit_rva']):x for x in json.loads(
        (R/'reports/iteration16-canonical-atomics.json').read_text())['already_covered_prefix_aliases']}
    overlaps={(x['sha256'],x['rva']):x for x in json.loads(
        (R/'reports/iteration16-overlap-review.json').read_text())['decisions'] if x.get('overlap_evidence')}
    unaccounted=[]
    for module in inventory:
        if module['sha256'] not in installed:continue
        for site in module['sites']:
            if site['op'] not in ['xadd','cmpxchg','bswap','cmpxchg8b']:continue
            if site['evidence'] not in ['control-flow-reached','observed-runtime-fault']:continue
            key=(module['sha256'],site['rva'],site['bytes'])
            if key in compiled:continue
            alias=aliases.get(key[:2])
            if alias:
                assert (alias['sha256'],alias['canonical_rva'],alias['canonical_bytes']) in compiled
                continue
            if key[:2] in overlaps:continue
            if module['name']=='atmuni.sys' and site['rva']==0x30b96:
                # Explicitly reviewed data-table terminator + CC padding,
                # documented separately from executable BSWAP ESP.
                continue
            unaccounted.append(dict(module=module['name'],rva=hex(site['rva']),bytes=site['bytes']))
    assert not unaccounted, ('Installed arithmetic sites omitted',unaccounted)
    # Sites recovered from indirect calls (including the second AFD failure)
    # must not disappear just because the original audit marked them linear.
    validated_sites_checked=0
    for n in sorted({15,16,iteration}):
        catalog_path=R/f'reports/iteration{n}-validated-catalog.json'
        if not catalog_path.exists():continue
        for module in json.loads(catalog_path.read_text()):
            for site in module['items']:
                assert (module['sha256'],site['rva'],site['bytes']) in compiled, (
                    'Validated catalog site omitted',module['name'],hex(site['rva']))
                validated_sites_checked+=1
    return dict(status='PASS',report=str(path),kernels=verified,
                all_compiled_driver_sites_and_required_cases_accounted=True,
                installed_pe_driver_files_accounted=accounting['pe_driver_files'],
                installed_arithmetic_control_flow_candidates_unaccounted=unaccounted,
                validated_catalog_entries_checked=validated_sites_checked,
                scope='Arithmetic driver coverage; separate feature/device analysis remains necessary.')

if __name__=='__main__':
    print(json.dumps(verify(int(sys.argv[1])),indent=2))
