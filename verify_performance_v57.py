"""Final byte-level, proof, reference, source and media integrity verification."""
import ast,csv,hashlib,json,re,sys,zipfile
from pathlib import Path
import performance_v57 as p
from finalize_performance_v57 import TESTS

def main():
    catalog=p.read(p.O/'catalog-final.json');assert not catalog['production_promoted'] and not catalog['Windows_stability_certified'] and catalog['ISO_changes']==0
    for name in TESTS:assert p.read(p.O/name)['status'].startswith('PASS'),name
    proof_paths=set();raw_paths=set();records=0
    def inspect(value):
        nonlocal records
        if isinstance(value,dict):
            if 'query' in value and 'sha256' in value:
                path=Path(value['query']);path=path if path.is_absolute() else p.R/path;assert p.sha(path)==value['sha256'],path
                if value.get('proved'):assert value.get('result')=='unsat' and value.get('precondition_satisfiable',True),path
                proof_paths.add(str(path));records+=1
            if 'raw_result' in value:
                path=Path(value['raw_result']);expected=value.get('raw_result_sha256',value.get('sha256'));assert expected and p.sha(path)==expected,path;raw_paths.add(str(path))
            for child in value.values():inspect(child)
        elif isinstance(value,list):
            for child in value:inspect(child)
    inspect(catalog)
    for name in TESTS:inspect(p.read(p.O/name))
    for name in ['diagnostic-variants.json','remainder-chain-proofs.json','arithmetic-components.json']:inspect(p.read(p.O/name))
    arithmetic=p.read(p.O/'arithmetic-components.json');diag=p.read(p.O/'diagnostic-variants.json');profiles=p.read(p.O/'experimental-profiles.json')
    binaries=[]
    def compare(source,target,ranges,expected_sha=None):
        a=Path(source).read_bytes();b=Path(target).read_bytes();assert len(a)==len(b)
        if expected_sha:assert p.sha(target)==expected_sha
        allowed={at for start,size in ranges for at in range(start,start+size)};changed=[at for at,(x,y) in enumerate(zip(a,b)) if x!=y]
        assert all(at in allowed for at in changed),(target,[hex(x) for x in changed if x not in allowed][:20])
        pe=p.d.pefile.PE(data=b,fast_load=True);assert pe.verify_checksum()
        binaries.append(dict(path=str(target),source=str(source),sha256=p.sha(target),size=len(b),changed_file_bytes=len(changed),allowed_file_ranges=ranges,all_other_bytes_identical=True))
    for item in [*arithmetic['kernels'],*arithmetic['kernel32']]:
        assert p.sha(item['source'])==item['source_sha256'];q=p.d.pefile.PE(item['source'],fast_load=True);ranges=[(q.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),4)]
        if item.get('module')=='ntoskrnl.exe':ranges.append((item['file_offset'],item['old_bytes']))
        else:
            for change in item['changes']:
                row=next(x for x in catalog['sites'] if x['module']=='kernel32.dll' and x['source_sha256']==item['source_sha256'] and x['rva'] in [s['rva'] for s in change['source_sites']])
                ranges.append((q.get_offset_from_rva(row['rva']),row['old_bytes']))
        compare(item['source'],item['path'],ranges,item['sha256'])
    old_win=next(x for x in p.read(p.R/'installer-v41/graphics.json')['modules'] if x['module']=='win32k.sys');old_driver=p.read(p.R/'installer-v41/fltmgr-indirect.json')
    for profile in profiles['profiles']:
        assert profile['production_promoted'] is False
        for item in profile['kernels']:
            source=next(x for x in diag['sites'] if x['module']==item['name']);assert p.sha(source['source'])==source['source_sha256']
            q=p.d.pefile.PE(source['source'],fast_load=True);ranges=[(q.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),4)]
            if item['name']=='ntoskrnl.exe':ranges.append((q.get_offset_from_rva(arithmetic['kernels'][0]['rva']),17))
            if item['diagnostic']!='original':ranges.append((q.get_offset_from_rva(source['outer_rva']),46))
            else:assert p.d.pefile.PE(item['path'],fast_load=True).get_data(source['outer_rva'],46).hex()==source['original']
            compare(source['source'],item['path'],ranges,item['sha256'])
        win=profile['win32k'];q=p.d.pefile.PE(old_win['path'],fast_load=True)
        compare(old_win['path'],win['path'],[(q.get_offset_from_rva(x['rva']),8) for x in win['v57_checksum_pairs']],win['sha256'])
        driver=profile['fltmgr'];q=p.d.pefile.PE(old_driver['path'],fast_load=True)
        ranges=[(q.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),4)]+[(q.get_offset_from_rva(x['rva'])+x['field'],4) for x in driver['v57_identity_changes']]
        compare(old_driver['path'],driver['path'],ranges,driver['sha256'])
    # Original old-reference inventory, including strict v47 and v54/v55.
    maintenance=p.R/'documentation/maintenance-20261203';refresh={r['path']:r['current_sha256'] for r in p.read(maintenance/'evidence-index-refresh.json')['updated_after_historical_summary_export']};old=[]
    with (maintenance/'evidence-index.csv').open(encoding='utf-8-sig',newline='') as stream:
        for row in csv.DictReader(stream):
            if re.match(r'^(reports/(movzx-v47|maxperf-v54|superopt-v55)/|installer-v(47|54)/)',row['path']):
                assert p.sha(p.R/row['path'])==refresh.get(row['path'],row['sha256']);old.append(row['path'])
    assert len(old)>100
    for row in p.read(p.O/'baseline.json')['strict_and_previous_records']:assert p.sha(row['path'])==row['sha256'],row['path']
    for row in p.read(maintenance/'source-index.json')['files']:
        path=Path(row['path'])
        if path.parent==p.R and any(v in path.name for v in ['v47','v54','v55']):assert p.sha(path)==row['sha256']
    transfer=p.read(p.O/'generic-transfer.json');assert transfer['projects_validated']==8
    for project in transfer['projects']:
        validation=p.read(project['validation']);assert validation['status']=='PASS' and p.sha(project['validation'])==project['validation_sha256']
        for file in project['files']:assert p.sha(file['path'])==file['sha256']==p.sha(p.R/file['filename'])
        inspect(p.read(Path(project['directory'])/'validation.json'));inspect(p.read(Path(project['directory'])/'permutation-validation.json'))
    selection=p.read(p.O/'qualified-selection.json');assert p.sha(selection['profile_manifest'])==selection['profile_manifest_sha256']
    for path in p.R.glob('*v57.py'):ast.parse(path.read_text(encoding='utf-8'),filename=str(path))
    for link in re.findall(r'\]\(([^)]+)\)',(p.O/'RESULTADO-ES.md').read_text(encoding='utf-8')):
        if not link.startswith('https://') and link!='verification.json':assert (p.O/link).exists(),link
    # Snapshot the exact new sources, imported local dependencies and profiles.
    sources=set(p.R.glob('*v57.py'))
    for module in list(sys.modules.values()):
        filename=getattr(module,'__file__',None)
        if filename:
            path=Path(filename).resolve()
            if path.suffix=='.py' and path.is_relative_to(p.R.parent) and '.codex' not in path.parts:sources.add(path)
    for file in transfer['projects'][0]['files']:sources.add(p.R/file['filename'])
    sources.update([p.R/'AGENTS.md',p.R/'optimization_policy_v57.json',p.O/'RESULTADO-ES.md',p.O/'catalog-final.json',p.O/'catalog-final.csv'])
    sources.update((p.R/'installer-v57-performance-lab').rglob('*.json'))
    archive=p.O/'source-snapshot.zip';snapshot=[]
    with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as pack:
        for path in sorted(sources):
            entry=path.relative_to(p.R.parent).as_posix();pack.write(path,entry);snapshot.append(dict(path=str(path),archive_path=entry,sha256=p.sha(path)))
    with zipfile.ZipFile(archive) as pack:
        for row in snapshot:assert hashlib.sha256(pack.read(row['archive_path'])).hexdigest()==row['sha256']
    p.dump(p.O/'source-snapshot.json',dict(archive=str(archive),sha256=p.sha(archive),files=snapshot))
    # Stream the two retained media once, only after all VM work has finished.
    media=[]
    for row in p.read(maintenance/'cleanup-plan.json')['preserved']:
        path=Path(row['path']);assert path.stat().st_size==row['bytes'] and p.sha(path)==row['sha256'];media.append(row)
        print('UNCHANGED MEDIA',path.name,flush=True)
    isos=list(p.R.rglob('*.iso'))+list(p.R.parent.glob('Windows 2000*.iso'))
    disks=[x for x in p.R.rglob('*') if x.is_file() and x.suffix.lower() in ['.img','.qcow','.qcow2','.vhd','.vhdx','.vmdk']]
    assert len(isos)==len(disks)==1
    qemu=[x for x in p.R.rglob('*') if x.is_file() and 'qemu' in x.name.lower() and x.suffix.lower() not in ['.md','.json','.txt','.csv','.jsonl']];assert not qemu
    p.dump(p.O/'verification.json',dict(status='PASS',previous_reference_artifacts_hash_verified=len(old),component_binary_deltas=binaries,
        all_other_binary_bytes_identical=True,proof_query_records_hash_verified=records,distinct_proof_queries=len(proof_paths),raw_ROM_results_hash_verified=len(raw_paths),
        preserved_media=media,retained_ISOs=1,retained_disks=1,QEMU_used=False,QEMU_files_remaining=0,portable_projects_validated=8,
        snapshot_files=len(snapshot),source_snapshot_sha256=p.sha(archive),source_snapshot_verified=True,all_new_links_resolve=True,
        engine_exclusions=p.read(p.O/'generic-method-tests.json')['engine_exclusions'],unknown_results_not_accepted_as_proofs=True,
        Windows_installation_and_stability_certified=False,physical_hardware_certified=False,experimental_component_integration=True,ISO_changes=0,production_promoted=False))
    print('V57 FINAL VERIFICATION PASS',len(old),'old references;',len(binaries),'component deltas;',len(proof_paths),'distinct proofs;1 ISO/1 disk unchanged',flush=True)
if __name__=='__main__':main()
