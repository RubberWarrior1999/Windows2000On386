"""Record VGA bytes despite disk drift, without relaxing the strict attestor.

This is a diagnostic observation using the previously qualified NT5 PTE layout,
not a new kernel qualification or a successful persistence/stability certificate.
"""
import gzip,hashlib,inspect,json
from perf_storage_v59 import R,OUT,sha,locked_read
from recover_windows_v57x import FAT16
import inspect_vga_sessions_v58 as previous

def main():
    label='am386-combined-resume';case=OUT/'windows'/label;target=case/'VGA-FINAL-ATTESTATION.json';assert not target.exists()
    drift=case/'KERNEL-DRIFT.json';assert json.loads(drift.read_text())['status']=='PERSISTENCE_BLOCKED_KERNEL_REPLACED_ON_PRIVATE_DISK'
    result=R/'reports'/('perf-v59-'+label)/'result.json';assert json.loads(result.read_text())['stopped_snapshot']
    source=inspect.getsource(previous.main);needle="label.removeprefix('v58-')";assert source.count(needle)==1;source=source.replace(needle,"label.removeprefix('perf-v59-')")
    reference=case/'reference-v58-reader.py';reference.write_text(inspect.getsource(previous))
    with locked_read(case/'vm/disk.img') as guard:
        disk_hash=hashlib.file_digest(guard,'sha256').hexdigest();namespace=dict(previous.__dict__);namespace['OUT']=OUT
        exec(compile(source,'v59-diagnostic-VGA-during-kernel-drift','exec'),namespace);namespace['main']('perf-v59-'+label)
        report_path=OUT/'runtime'/('perf-v59-'+label+'-VGA-sessions.json');observation=json.loads(report_path.read_text());assert observation['frozen']
        matches=[o for o in observation['session_observations'] if o['state']==[1,1,3,1] and o['all_thirteen_match'] and all(s.get('flag')==1 for s in o['sites'])]
        fs=FAT16(case/'vm/disk.img')
        try:pagefile=fs.content('/PAGEFILE.SYS')
        finally:fs.close()
        archive=case/'captured-PAGEFILE.SYS.gz';assert not archive.exists()
        with gzip.open(archive,'xb',compresslevel=1) as f:f.write(pagefile)
        pfhash=hashlib.sha256(pagefile).hexdigest();assert hashlib.sha256(gzip.decompress(archive.read_bytes())).hexdigest()==pfhash==observation['pagefile_sha256']
        report=dict(status='KERNEL_PERSISTENCE_BLOCKED_VGA_DIAGNOSTIC_ONLY',strict_attestor_passed=False,strict_attestor_rejection='On-disk NTOSKRNL identity changed from the qualified reference',kernel_drift_SHA256=sha(drift),RAM_SHA256=sha(result.parent/'guest-ram.bin'),result_SHA256=sha(result),disk_SHA256=disk_hash,pagefile_SHA256=pfhash,pagefile_archive_SHA256=sha(archive),reference_reader_SHA256=sha(reference),observation_SHA256=sha(report_path),observed_state=[1,1,3,1] if matches else None,observed_thirteen_sites=bool(matches),matching_session_maps=len(matches),paging_layout_scope='Diagnostic NT5 non-PAE reader; no new exact-kernel contract established by these observations. Exact stub and individual site bytes are cross-checked, not inferred from physical signatures alone.',loaded_kernel_identity_complete=False,production_promoted=False,full_stability_certified=False,guest_writes=False)
        states=[o for o in observation['session_observations'] if o['state']==[1,1,3,1]]
        report.update(observed_state=[1,1,3,1] if states else None,state_session_maps=len(states),maximum_verified_sites=max((sum(s.get('matches',False) and s.get('flag')==1 for s in o['sites']) for o in states),default=0),missing_site_is_not_a_byte_mismatch=True)
        guard.seek(0);assert hashlib.file_digest(guard,'sha256').hexdigest()==disk_hash
    target.write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))

if __name__=='__main__':main()
