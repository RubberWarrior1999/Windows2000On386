"""Read-only discovery and concrete cleanup plan; deletion is a separate step."""
import datetime,gzip,hashlib,json,subprocess
from pathlib import Path

R=Path(__file__).resolve().parent;O=R/'documentation/maintenance-20261203'
KEEP_ISO=R.parent/'Windows 2000 - 386 installer v43 experimental.iso'
KEEP_DISK=R/'reports/movzx-v47/windows/486/disk.img'
RETIRED_SCRIPTS=['run_movzx_qemu486_v47.py','qemu_superopt_exceptions_v55.py','run_superopt_windows_v55.py',
    'control_windows_hive_v55.py','prepare_superopt_windows_v55.py','movzx_skip_lab_autochk_v47.py']

def sha(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def dump(p,x):p.write_text(json.dumps(x,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')

def main():
    O.mkdir(parents=True,exist_ok=True)
    assert not (O/'cleanup-result.json').exists(),'Maintenance already executed; do not recreate retired artifacts'
    paths=[R/p for p in subprocess.check_output(['rg','--files','--hidden','-g','!**/.git/**'],cwd=R,text=True).splitlines()]
    retired={};result_paths={
      'whole_function':R/'reports/superopt-v55/qemu-exceptions/whole-function/result.json',
      'RF':R/'reports/superopt-v55/qemu-exceptions/RF/result.json',
      'windows':R/'reports/superopt-v55/windows-v0/qemu-pentium/result.json',
      'baseline_control':R/'reports/superopt-v55/windows-v0/qemu-native-control/result.json'}
    for key,p in result_paths.items():
        data=json.loads(p.read_text(encoding='utf-8'))
        retired[key]={k:data[k] for k in ['status','completed_cases','benchmark_marker','exact_original_hive_and_Winlogon_restored','source_clone_unchanged','candidate_DLL_not_loaded'] if k in data}
        retired[key].update(original_report=str(p),original_report_sha256=sha(p),raw_artifacts_retired_by_user=True,historical_result_not_rerun=True)
    retired.update(scope='Historical findings only: QEMU runners, disk and raw artifacts are removed at user request; no executable QEMU content is retained in this summary.',
        Windows_validation_passed=False,production_promoted=False)
    dump(O/'retired-validation-summary.json',retired)
    # A loader is support media, not another retained test disk. Archive it so
    # the old two-drive 86Box configuration can be recreated explicitly later.
    boot=KEEP_DISK.parent/'boot.img';boot_archive=O/'recovery/86box-loader-v47.support.gz'
    with boot.open('rb') as src,gzip.open(boot_archive,'wb',compresslevel=6) as dest:
        for b in iter(lambda:src.read(1024*1024),b''):dest.write(b)
    with gzip.open(boot_archive,'rb') as f:restored=hashlib.file_digest(f,'sha256').hexdigest()
    assert restored==sha(boot)
    dump(O/'86box-loader-support.json',dict(original=str(boot),archive=str(boot_archive.relative_to(O)),sha256=restored,
        archive_sha256=sha(boot_archive),bytes=boot.stat().st_size,roundtrip_verified=True,not_an_active_second_disk=True))
    candidates={}
    def add(p,reason):
        p=p.resolve();assert p.is_relative_to(R) or p.parent==R.parent
        if p.is_file():candidates[p]=reason
    for p in R.parent.glob('Windows 2000 - 386 installer v*.iso'):
        if p.resolve()!=KEEP_ISO.resolve():add(p,'OLD_PROJECT_ISO_EXACT_RECOVERY_ARCHIVED')
    for p in paths:
        rel=p.relative_to(R);low=str(rel).lower().replace('\\','/')
        if p.suffix.lower()=='.img' and p.resolve()!=KEEP_DISK.resolve():add(p,'OLDER_TEST_OR_BOOT_DISK')
        if any('qemu' in part.lower() for part in rel.parts) or low.startswith('reports/superopt-v55/windows-v0/'):
            add(p,'RETIRED_QEMU_ARTIFACT')
    for name in RETIRED_SCRIPTS:
        add(R/name,'RETIRED_QEMU_RUNNER_OR_PREPARATION')
        for p in (R/'__pycache__').glob(Path(name).stem+'.*.pyc'):add(p,'RETIRED_QEMU_BYTECODE')
    rows=[]
    for p,reason in sorted(candidates.items(),key=lambda x:str(x[0])):
        rows.append(dict(path=str(p),bytes=p.stat().st_size,sha256=sha(p),reason=reason))
    preserved=[dict(path=str(p),bytes=p.stat().st_size,sha256=sha(p),role=role) for p,role in [(KEEP_ISO,'LATEST_PROJECT_ISO'),(KEEP_DISK,'LATEST_86BOX_TEST_DISK')]]
    dump(O/'cleanup-plan.json',dict(status='PREPARED_NOT_DELETED',date_local='2026-12-03',timezone='America/Caracas',
        authorization='User: document everything, remove older ISO/test disks, retain only newest ISO and newest test disk; remove project QEMU work.',
        scope=str(R),preserved=preserved,delete=rows,bytes_to_remove=sum(x['bytes'] for x in rows),
        other_projects_and_shared_installed_software_out_of_scope=True,
        latest_QEMU_only_disk_removed=True,latest_86Box_disk_not_certified_bootable_or_stable=True))
    print('PREPARED',len(rows),'files;',sum(x['bytes'] for x in rows),'bytes',flush=True)

if __name__=='__main__':main()
