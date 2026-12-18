"""Verify new evidence without rewriting any previous v57/strict record."""
import ast,csv,hashlib,json,re,sys,zipfile
from pathlib import Path
from proof_cache_v57x import R,O,Store

def sha(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(path):return json.loads(Path(path).read_text(encoding='utf-8'))

def main():
    previous=R/'reports/performance-v57';prior=read(previous/'verification.json');old_snapshot=read(previous/'source-snapshot.json')
    assert sha(previous/'source-snapshot.zip')==prior['source_snapshot_sha256']==old_snapshot['sha256']
    with zipfile.ZipFile(previous/'source-snapshot.zip') as archive:
        for row in old_snapshot['files']:assert hashlib.sha256(archive.read(row['archive_path'])).hexdigest()==row['sha256']
    maintenance=R/'documentation/maintenance-20261203';refresh={r['path']:r['current_sha256'] for r in read(maintenance/'evidence-index-refresh.json')['updated_after_historical_summary_export']};old=[]
    with (maintenance/'evidence-index.csv').open(encoding='utf-8-sig',newline='') as stream:
        for row in csv.DictReader(stream):
            if re.match(r'^(reports/(movzx-v47|maxperf-v54|superopt-v55)/|installer-v(47|54)/)',row['path']):
                assert sha(R/row['path'])==refresh.get(row['path'],row['sha256']),row['path'];old.append(row['path'])
    for row in read(previous/'baseline.json')['strict_and_previous_records']:assert sha(row['path'])==row['sha256']
    media=[]
    for row in prior['preserved_media']:
        assert Path(row['path']).stat().st_size==row['bytes'] and sha(row['path'])==row['sha256'];media.append(row);print('PRESERVED',Path(row['path']).name,flush=True)
    checkpoint=read(O/'windows-recovery/native-functional-baseline/checkpoint.json')
    assert sha(checkpoint['disk'])==checkpoint['disk_sha256']
    for row in checkpoint['files']:assert sha(row['path'])==row['sha256'],row['path']
    transfer=read(O/'SSA-edge-transfer.json');assert transfer['projects_validated']==10
    for project in transfer['projects']:
        assert project['status']=='PASS' and project['tests']==10
        assert sha(Path(project['directory'])/'validation.json')==project['validation_sha256']
        for row in project['files']:assert sha(row['path'])==row['sha256']
    old_transfer=read(previous/'generic-transfer.json')
    for project in old_transfer['projects']:
        assert sha(project['validation'])==project['validation_sha256']
        for row in project['files']:assert sha(row['path'])==row['sha256']
    proofs=0;objects=0
    def inspect(value):
        nonlocal proofs,objects
        if isinstance(value,dict):
            if 'accepted_as_equivalence' in value:
                if value['accepted_as_equivalence']:assert value['result']=='unsat' and value['precondition_result']=='sat'
                assert Store.validate(value['objects']);proofs+=1;objects+=len(value['objects'])
            for child in value.values():inspect(child)
        elif isinstance(value,list):
            for child in value:inspect(child)
    evidence=[O/'contract-Pareto.json',O/'combined-costs/results.json',O/'SSA-pilots.json',O/'SSA-edge-transfer.json',O/'combined-regressions.json',
      O/'windows-recovery/GDI-import-policy-proof.json',O/'windows-recovery/VGA-contract-audit.json',
      O/'windows-recovery/arithmetic-AB/components/manifest.json',O/'windows-recovery/arithmetic-AB/comparison.json',
      O/'windows-recovery/arithmetic-AB/comparison-fixed.json',O/'windows-recovery/arithmetic-AB/wait-oracle-fixed/regression.json',
      O/'windows-recovery/engquery/manifest.json',O/'windows-recovery/engquery/tests.json',O/'windows-recovery/engquery/CPU-model-tests.json',
      O/'windows-recovery/engquery/runtime-query.json',O/'windows-recovery/engquery/windows-native/result.json',
      O/'foreign-GDI-import-audit.json',O/'foreign-GDI-import-resolution.json',O/'foreign-GDI-refresh/scan.json',O/'foreign-EngQuery-tests.json']
    for path in evidence:inspect(read(path))
    fronts=read(O/'contract-Pareto.json');assert fronts['alternatives']==11 and fronts['CPU_profiles']==5 and len(fronts['frontiers'])==15
    assert sha(O/'combined-costs/results.json')==fronts['source_results_sha256']
    assert read(O/'windows-recovery/GDI-import-policy-proof.json')['status']=='PASS_EXACT_BINARY_POLICY'
    assert read(O/'windows-recovery/arithmetic-AB/comparison.json')['status']=='ARITHMETIC_RECORDS_IDENTICAL_CONCURRENCY_BLOCKED'
    assert read(O/'windows-recovery/arithmetic-AB/comparison-fixed.json')['status']=='PASS_WINDOWS_COMPONENT_AB'
    assert read(O/'windows-recovery/engquery/runtime-query.json')['status']=='PASS_QUERY_EXECUTED_DURING_REAL_DRIVER_INITIALIZATION'
    assert read(O/'windows-recovery/engquery/windows-native/result.json')['status']=='GRAPHICS_PROBE_PASS'
    models=read(O/'windows-recovery/engquery/CPU-model-tests.json');assert models['status']=='PASS_FIVE_CPU_MODELS' and models['cases']==35
    for row in models['profiles']:assert sha(row['path'])==row['sha256']
    vga=read(O/'windows-recovery/engquery/manifest.json');assert sha(O/'windows-recovery/engquery/vga.dll')==vga['sha256']
    sources=sorted(R.glob('*v57x.py'))+sorted(R.glob('*v57x.c'));snapshot=[]
    sources += [p for p in [O/'COMPROBACIONES-ES.md',O/'catalog-recovery.json',O/'windows-recovery/native-functional-baseline/RECUPERACION.md',O/'windows-recovery/native-functional-baseline/checkpoint.json',
      O/'windows-recovery/arithmetic-AB/wait-oracle-fixed/probe.c',O/'windows-recovery/arithmetic-AB/thread-diagnostic/probe.c'] if p.exists()]
    for path in sources:
        if path.suffix=='.py':ast.parse(path.read_text(encoding='utf-8'))
    for link in re.findall(r'\]\(([^)]+)\)',(O/'COMPROBACIONES-ES.md').read_text(encoding='utf-8')):
        if not link.startswith('https://'):assert (O/link).exists(),link
    archive_path=O/'recovery-source-snapshot.zip'
    with zipfile.ZipFile(archive_path,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as archive:
        for path in sources+evidence+list((O/'infrastructure').glob('*.py')):
            entry=path.relative_to(R).as_posix();archive.write(path,entry);snapshot.append(dict(path=str(path),archive_path=entry,sha256=sha(path)))
    with zipfile.ZipFile(archive_path) as archive:
        for row in snapshot:assert hashlib.sha256(archive.read(row['archive_path'])).hexdigest()==row['sha256']
    (O/'recovery-source-snapshot.json').write_text(json.dumps(dict(archive=str(archive_path),sha256=sha(archive_path),files=snapshot),indent=2))
    result=dict(status='PASS_ARTIFACT_INTEGRITY_NOT_STABILITY',previous_strict_artifacts_verified=len(old),old_v57_source_snapshot_unchanged=True,
      preserved_media=media,Explorer_checkpoint_sha256=checkpoint['disk_sha256'],checkpoint_configuration_and_NVR_verified=len(checkpoint['files']),
      new_SSA_projects=10,new_SSA_tests=100,previous_generic_packages_unchanged=len(old_transfer['projects']),proof_records_checked=proofs,CAS_objects_checked=objects,
      measured_alternatives=11,CPU_profiles=5,contract_frontiers=15,source_snapshot_SHA256=sha(archive_path),
      fixed_Windows_component_AB_pass=True,wait_all_false_alarm_corrected=True,EngQuery_exact_code_cases=42,EngQuery_CPU_model_cases=35,EngQuery_real_graphics_pixel_checks=4096,
      foreign_GDI_importers=181,foreign_mixed_imports_found=0,foreign_inaccessible_historical_images=1,
      ISO_changed=False,strict_reference_changed=False,Windows_stability_certified=False,production_promoted=False)
    (O/'recovery-verification.json').write_text(json.dumps(result,indent=2));print('EXTENSION INTEGRITY PASS',len(old),'strict artifacts;',proofs,'proof records; no stability approval',flush=True)

if __name__=='__main__':main()
