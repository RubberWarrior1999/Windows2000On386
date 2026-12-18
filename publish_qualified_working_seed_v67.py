"""Publish a derived storage seed only after native Autochk/desktop/power evidence."""
import hashlib,json,sys
from pathlib import Path
from v67_common import *
from qualify_reference_v67 import qualify
from recover_windows_v57x import FAT16
import archive_v67

def main(number,label):
    case=OUT/'original-boot'/f'run{number:02d}';host=json.loads((case/'result.json').read_text());cert=json.loads((case/'native-clean-shutdown-qualified.json').read_text());build=json.loads((case/'build.json').read_text())
    assert host['status']=='COMPLETED_NATIVE_SHUTDOWN' and host['native_shutdown'] and host['all_expected_phases_observed'] and not host['consumer_failures']
    assert cert['observed'] and cert['kernel_shutdown_observed'] and cert['filesystem_clean_mark']
    cps=[json.loads((case/f'checkpoint-{i}.json').read_text()) for i in [1,2]];assert [c['phase']['values'][1] for c in cps]==[1,3]
    assert all(c['phase']['values'][7]==0 and c['all_RAM_record_checksums_valid'] and c['raw_disk']['all_expected_files_exact'] and c['native_maintenance'][11]==1 for c in cps)
    gate=qualify(WORK/'disk.img');assert gate['status']=='PASS_REFERENCE_GATES'
    fs=FAT16(WORK/'disk.img')
    try:
        receipts={p:hashlib.sha256(fs.content(p)).hexdigest() for p in build['expected_persistent_file_receipts']}
        assert receipts==build['expected_persistent_file_receipts']
        assert '/B67M01.BIN' not in fs.files
    finally:fs.close()
    canonical=lambda p:'\n'.join(line for line in p.read_text(encoding='utf-8-sig').splitlines() if not line.strip().startswith('uuid ='))
    assert canonical(WORK/'86box.cfg')==canonical(BASE/'86box.cfg')
    (case/'post-close-qualified-storage.json').write_text(json.dumps(dict(gates=gate,persistent_files=receipts,hardware_config_matches_protected_except_UUID=True,prolonged_parent_case='original-boot/run05',prolonged_tests_predate_the12byte_allocation_correction=True,scope='Corrected storage, native Autochk allowed, desktop/Win32 workload, native shutdown and prior data persistence; not a new quantified performance gain'),indent=2))
    archive_v67.main(label);record=json.loads((OUT/'slot-archives'/(label+'.json')).read_text())
    replay=OUT/'qualified-working-sidecar-replay.json';replay.write_text(json.dumps(dict(sidecar_archive=record['sidecars'],sidecars=record['sidecar_files']),indent=2))
    seed=dict(status='QUALIFIED_DERIVED_STORAGE_REFERENCE',protected_reference_SHA256=REFERENCE_SHA,protected_reference_kept_immutable=True,protected_reference_known_limitation='One surplus WIN32K cluster exposed when Autochk ran; original RAW and CAS retained unchanged',disk_SHA256=record['disk_SHA256'],manifest=record['manifest'],manifest_SHA256=record['manifest_SHA256'],sidecar_replay=str(replay),sidecar_replay_SHA256=sha(replay),qualifying_case=str(case),storage_gate_file=str(case/'post-close-qualified-storage.json'),allocation_repair_journal=str(OUT/'original-boot/run06/WIN32K-overlong-chain-repair.json'),emulator='Exact86Box5.2',CPU='Am386DX40',boot_timer_ms=200,OS_code_bytes_changed_by_allocation_repair=0,additional_full_RAW_created=False,performance_optimization_admitted=False)
    dest=OUT/'qualified-working-reference.json';assert not dest.exists();dest.write_text(json.dumps(seed,indent=2));sample('qualified derived storage seed',True);print('QUALIFIED_DERIVED_SEED_PUBLISHED',seed['disk_SHA256'],flush=True)

if __name__=='__main__':main(int(sys.argv[1]),sys.argv[2])
