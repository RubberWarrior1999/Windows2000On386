"""Bind a separate native confirmation to retained functional evidence."""
import hashlib
import json
import struct
import sys
from io_patterns_v66 import fnv
from perf_storage_v59 import locked_read
from qualify_reference_v67 import qualify
from recover_windows_v57x import FAT16
from v67_common import OUT,WORK,sha


def main(number=18):
    case=OUT/'original-boot'/f'run{number:02d}';b=json.loads((case/'build.json').read_text())
    assert b['parent_case']=='original-boot/run17' and b['original_system_code_only']
    parent=OUT/'original-boot/run17';prior=json.loads((parent/'functional-result-with-host-certificate-limitation.json').read_text())
    assert sha(b['parent_functional_evidence'])==b['parent_functional_evidence_SHA256']
    assert prior['all_three_variants_pass'] and prior['post_close_volume_clean']
    original_host=json.loads((parent/'result.json').read_text());assert original_host['status']=='INCOMPLETE'
    stages=[]
    for path in sorted(case.glob('checkpoint-*.json'),key=lambda p:int(p.stem.split('-')[-1])):
        c=json.loads(path.read_text());phase=c['phase']['values']
        bound=(c['source_payload_SHA256']==b['exe_sha256'] and c['all_RAM_record_checksums_valid']
               and c['RAM_roundtrip_verified'] and all(w['matches'] for w in c['images']+c['kernel_live_windows']))
        stages.append(dict(phase=phase[1],failures=phase[7],source_bound=bound,
                           native_Autochk=c['native_maintenance'][11]==1,
                           stored48_exact=c['raw_disk']['all_expected_files_exact'],SHA256=sha(path)))
    result=dict(status='NATIVE_AFTER_MATH_PARTIAL',stages=stages,
                parent_functional_evidence_SHA256=sha(b['parent_functional_evidence']),
                original_run17_host_result_SHA256=sha(parent/'result.json'),
                original_run17_host_status_retained='INCOMPLETE',no_retroactive_run17_native_certificate=True,
                KERNEL32_candidate_cases_repeated=False,global_optimization_admitted=False)
    final=case/'result.json'
    if final.exists():
        host=json.loads(final.read_text());assert (WORK/'disk.img').stat().st_mtime_ns<=final.stat().st_mtime_ns
        with locked_read(WORK/'disk.img'):
            gate=qualify(WORK/'disk.img');fs=FAT16(WORK/'disk.img')
            try:
                receipts={p:hashlib.sha256(fs.content(p)).hexdigest() for p in b['expected_persistent_file_receipts']}
                marker=fs.content(b['expected_marker']) if b['expected_marker'] in fs.files else b''
            finally:fs.close()
        marker_pass=False
        if len(marker)==128:
            v=struct.unpack('<32I',marker)
            marker_pass=(v[0]==0x66ba5001 and v[1]==3 and v[3]==0 and v[8]==1 and fnv(marker[:124])==v[31])
        cert_path=case/'native-clean-shutdown-qualified.json'
        cert=json.loads(cert_path.read_text()) if cert_path.exists() else {}
        preflight_path=case/'qualified-video-observer-preflight.json'
        preflight=json.loads(preflight_path.read_text()) if preflight_path.exists() else {}
        native=(cert.get('observed') and cert.get('kernel_shutdown_observed') and cert.get('filesystem_clean_mark')
                and len(cert.get('evidence',[]))==3
                and all(e.get('HAL_HLT') and not e.get('IF_enabled') and e.get('bugcheck')==[0]*5
                        and e.get('native_safe_shutdown_phrase_region_matches') for e in cert.get('evidence',[]))
                and (not cert.get('Event6006_required',True) or cert.get('Event6006_present_after_emulator_close')))
        passed=(host['status']=='COMPLETED_NATIVE_SHUTDOWN' and [s['phase'] for s in stages]==[1,3]
                and all(s['source_bound'] and not s['failures'] and s['native_Autochk'] and s['stored48_exact'] for s in stages)
                and gate['status']=='PASS_REFERENCE_GATES' and receipts==b['expected_persistent_file_receipts']
                and marker_pass and native and preflight.get('inspect_exit_code')==0
                and preflight.get('watcher_started_only_after_metadata'))
        result.update(status='NATIVE_FOLLOWUP_PASS_RETAINED_FUNCTIONAL_EVIDENCE' if passed else 'NATIVE_FOLLOWUP_INCOMPLETE_OR_FAILED',
                      host_result=host,post_close_storage=gate,persistent_file_SHA256=receipts,
                      all_expected_persistent_hashes_exact=receipts==b['expected_persistent_file_receipts'],
                      new_marker_valid=marker_pass,separate_native_certificate_valid=bool(native),
                      Event6006_required_by_existing_certificate=cert.get('Event6006_required',True),
                      fresh_Event6006_observed=cert.get('Event6006_present_after_emulator_close',False),
                      native_certificate_SHA256=sha(cert_path) if cert_path.exists() else None,
                      observer_preflight=preflight)
    (case/'native-after-math-analysis.json').write_text(json.dumps(result,indent=2));print(result['status'])
    return result


if __name__=='__main__':main(int(sys.argv[1]) if len(sys.argv)>1 else 18)
