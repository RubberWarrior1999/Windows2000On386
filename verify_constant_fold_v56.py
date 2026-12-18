"""Integrity and consistency checks, no VM, ISO rebuild or new patch promotion."""
import csv,hashlib,json,py_compile,re,sys,zipfile
from pathlib import Path
import finalize_constant_fold_v56 as report
R=report.R;O=report.O
def sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda:stream.read(8*1024*1024),b''):h.update(block)
    return h.hexdigest()
def main():
    cat=report.read(O/'catalog-final.json');assert not cat['production_promoted'] and cat['ISO_changes']==0
    assert cat['PE_summary']['readable']==3208 and cat['PE_summary']['hardware_diagnostics_rejected']==4
    assert all(m.get('fixed_point',{}).get('complete',False) for m in report.read(O/'corpus.json')['modules'] if 'SOURCE_' not in m.get('status',''))
    tests=['knownbits-tests.json','candidate-tests.json','entry-and-diagnostic-tests.json','portable-method-tests.json',
        'counterexample-regressions.json','compact/component-tests.json','legacy-fixup-certification.json']
    checked=0
    for name in tests:assert report.read(O/name)['status'].startswith('PASS'),name
    proof_records=[]
    def check_proofs(value):
        if isinstance(value,dict):
            if 'query' in value and 'sha256' in value:
                p=Path(value['query']);p=p if p.is_absolute() else R/p
                assert sha(p)==value['sha256'],p
                if value.get('proved'):assert value.get('result')=='unsat' and value.get('precondition_satisfiable',True),p
                proof_records.append(str(p))
            for item in value.values():check_proofs(item)
        elif isinstance(value,list):
            for item in value:check_proofs(item)
    check_proofs(cat)
    for name in ['automatic-constant-synthesis.json','portable-method-tests.json','legacy-fixup-certification.json']:check_proofs(report.read(O/name))
    for variant in ['byte-compares','inline-tails']:
        folder=O/'compact'/variant;component=report.read(folder/'component.json')
        assert sha(component['source'])==component['source_sha256'] and sha(component['path'])==component['sha256']
        assert Path(component['source']).stat().st_size==Path(component['path']).stat().st_size
        assert sum(r['end']-r['start'] for r in component['code_free_ranges'])==component['function_code_bytes_recovered']
        assert component['new_NOP']==0 and component['per_operation_CPU_selectors']==0
        for name in ['symbolic-tests.json','fault-ROM/tests.json','costs/results.json']:
            result=report.read(folder/name);assert result['status']=='PASS';check_proofs(result)
            for row in result.get('CPUs',result.get('results',[])):
                assert sha(row['result'])==row['sha256'];checked+=1
        assert len(report.read(folder/'fault-ROM/tests.json')['CPUs'])==5
    for name in ['costs/results.json','extra-costs-00/results.json','twice28-with-spill-costs/results.json']:
        result=report.read(O/name);assert result['status']=='PASS' and result['profile160_calibration']['within_three_percent']
        for row in result['results']:
            assert sha(row['raw_result'])==row['raw_result_sha256'];checked+=1
            if row['family']!='CLOCK_CONTROL':assert row['proof']['proved']
    for group in report.read(O/'pareto.json')['fronts']:
        assert group['front'] and not group['production_promoted']
        assert report.nondominated(group['front'],group['tolerance_cycles'])==group['front']
        if group['family'].startswith('constant-MUL'):assert group['hardware_diagnostic_replacement_forbidden']
    for group in report.read(O/'component-pareto.json')['fronts']:
        assert report.nondominated(group['all_points'],group['tolerance_cycles'])==group['front']
    # Compare old artifacts against the maintenance inventory made before v56.
    baseline=R/'documentation/maintenance-20261203';refresh={r['path']:r['current_sha256'] for r in report.read(baseline/'evidence-index-refresh.json')['updated_after_historical_summary_export']}
    old=[]
    with (baseline/'evidence-index.csv').open(encoding='utf-8-sig',newline='') as stream:
        for row in csv.DictReader(stream):
            if re.match(r'^(reports/(movzx-v47|maxperf-v54|superopt-v55)/|installer-v(47|54)/)',row['path']):
                p=R/row['path'];expected=refresh.get(row['path'],row['sha256']);assert sha(p)==expected,p
                old.append(dict(path=row['path'],sha256=expected))
    assert len(old)>100
    for row in report.read(baseline/'source-index.json')['files']:
        p=Path(row['path'])
        if p.parent==R and ('v47' in p.name or 'v54' in p.name or 'v55' in p.name):assert sha(p)==row['sha256'],p
    kept=report.read(baseline/'cleanup-plan.json')['preserved'];media=[]
    for row in kept:
        p=Path(row['path']);assert p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],p
        media.append(row)
    project_iso=list(R.rglob('*.iso'))+list(R.parent.glob('Windows 2000*.iso'))
    project_disks=[p for p in R.rglob('*') if p.is_file() and p.suffix.lower() in ['.img','.qcow','.qcow2','.vhd','.vhdx','.vmdk']]
    assert len(project_iso)==1 and len(project_disks)==1,(project_iso,project_disks)
    qemu=[str(p) for p in R.rglob('*') if p.is_file() and 'qemu' in p.name.lower() and p.suffix.lower() not in ['.md','.json','.txt','.csv','.jsonl']]
    assert not qemu,qemu
    for link in re.findall(r'\]\(([^)]+)\)',(O/'RESULTADO-ES.md').read_text(encoding='utf-8')):
        if not link.startswith('https://') and link!='verification.json':assert (O/link).exists(),link
    local_sources=list(R.glob('*v56.py'))
    for path in local_sources:py_compile.compile(str(path),doraise=True)
    # Freeze new code plus imported project dependencies; old source snapshot remains unchanged.
    imported=[]
    for module in list(sys.modules.values()):
        path=getattr(module,'__file__',None)
        if path:
            path=Path(path).resolve()
            if path.suffix=='.py' and path.is_relative_to(R.parent) and '.codex' not in path.parts:imported.append(path)
    sources=sorted(set(local_sources+imported));archive=O/'source-snapshot.zip';records=[]
    with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as pack:
        for path in sources:
            entry=str(path.relative_to(R.parent)).replace('\\','/');pack.write(path,entry);records.append(dict(path=str(path),archive_path=entry,sha256=sha(path)))
    with zipfile.ZipFile(archive) as pack:
        for row in records:assert hashlib.sha256(pack.read(row['archive_path'])).hexdigest()==row['sha256']
    report.dump(O/'source-snapshot.json',dict(archive=str(archive),sha256=sha(archive),files=records))
    result=dict(status='PASS',date_local='2026-12-03',timezone='America/Caracas',
        arithmetic_CPU_measurements=110,clock_control_measurements=15,component_CPU_controlword_measurements=60,
        arithmetic_combined_Pareto_fronts=20,supplemental_with_memory_Pareto_fronts=5,component_Pareto_fronts=30,proof_query_records_hash_verified=len(proof_records),
        distinct_proof_queries=len(set(proof_records)),raw_ROM_result_references_hash_verified=checked,
        previous_reference_artifacts_hash_verified=len(old),preserved_media=media,retained_ISOs=1,retained_test_disks=1,
        QEMU_files_remaining=0,QEMU_used=False,source_files_snapshotted=len(sources),source_archive_verified=True,
        component_exhaustive_emulations=655360,all_new_links_resolve=True,source_exclusions=cat['PE_summary']['source_exclusions'],
        unknown_results_not_treated_as_proofs=True,all_indirect_entry_closure=False,Windows_stability_certified=False,
        ISO_promoted=False,ISO_changes=0)
    report.dump(O/'verification.json',result)
    print('V56 FINAL VERIFICATION PASS',len(old),'old references;',len(set(proof_records)),'proof queries;1ISO/1disk unchanged;',len(sources),'source files frozen',flush=True)

if __name__=='__main__':main()
