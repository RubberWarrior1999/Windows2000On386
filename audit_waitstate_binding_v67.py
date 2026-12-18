"""Post-close causal-control binding checks, separate from fixed decision bounds."""
import configparser
import json
import zipfile
from pathlib import Path
from select_performance_profile_v57 import choose,QUALIFIED_SHA
from v67_common import OUT,WORK,sha


def parse(text):
    p=configparser.ConfigParser(interpolation=None);p.read_string('[__global__]\n'+text)
    return {s:dict(p[s]) for s in p.sections()}


def main(number=16):
    case=OUT/'original-boot'/f'run{number:02d}'
    final=case/'result.json';host=json.loads(final.read_text())
    assert host['status']=='COMPLETED_NATIVE_SHUTDOWN'
    assert (WORK/'disk.img').stat().st_mtime_ns<=final.stat().st_mtime_ns,'WORK reused; inspect CAS'
    decision=json.loads((case/'waitstate-control-analysis.json').read_text())
    assert decision['status']=='CONTROLLED_CONFIG_REMOVES_MEASURED_WARM_SLOWDOWN'
    b=json.loads((case/'build.json').read_text());a=json.loads((OUT/'original-boot/run15/build.json').read_text())
    receipt=Path(b['configuration_receipt']);r=json.loads(receipt.read_text());plan=json.loads((case/'plan.json').read_text())
    assert sha(receipt)==b['configuration_receipt_SHA256']
    assert plan['config_SHA256']==r['after_file_SHA256']
    assert a['expected_disk_SHA256']==b['expected_disk_SHA256']==r['disk_SHA256_unchanged']
    assert a['exe_sha256']==b['exe_sha256']
    assert sha(b['predeclared_control_analyzer'])==b['predeclared_control_analyzer_SHA256']
    archive_path=OUT/'slot-archives/v67-prefetch-two-seven-native-complete.json';archive=json.loads(archive_path.read_text())
    assert archive['roundtrip_verified'] and sha(archive['sidecars'])==archive['sidecar_SHA256']
    with zipfile.ZipFile(archive['sidecars']) as z:old=parse(z.read('86box.cfg').decode('utf-8-sig'))
    current=parse((WORK/'86box.cfg').read_text(encoding='utf-8-sig'))
    assert 'cpu_waitstates' not in old['Machine'] and current['Machine']['cpu_waitstates']=='1'
    delta=[]
    for section in sorted(set(old)|set(current)):
        for key in sorted(set(old.get(section,{}))|set(current.get(section,{}))):
            before=old.get(section,{}).get(key);after=current.get(section,{}).get(key)
            if before!=after:delta.append(dict(section=section,key=key,before=before,after=after))
    hardware_delta=[d for d in delta if d['key']!='uuid' and d['section'] not in ['__global__','General']]
    assert hardware_delta==[dict(section='Machine',key='cpu_waitstates',before=None,after='1')]
    host_profile=choose('precomputed',QUALIFIED_SHA,current['Machine']);assert host_profile['diagnostic_exception_allowed']
    result=dict(status='WAITSTATE_CONTROL_BINDING_AND_HOST_PROFILE_PASS',same_initial_RAW_SHA256=b['expected_disk_SHA256'],
                same_guest_executable_SHA256=b['exe_sha256'],prelaunch_config_SHA256_matches_receipt=True,
                same_qualified_seed_SHA256=b['working_reference_disk_SHA256'],
                predeclared_decision_source_SHA256=b['predeclared_control_analyzer_SHA256'],
                configuration_receipt_SHA256=sha(receipt),baseline_archive_SHA256=sha(archive_path),
                all_post_close_configuration_differences=delta,hardware_delta=hardware_delta,
                host_profile_gate=host_profile,qualified_measurement_profile_only=True,
                canonical_reference_or_sidecar_replay_modified=False,
                kernel_or_emulator_binary_patch=False,system_optimization_promoted=False,
                scope='Confirms the same initial disk and guest executable and the sole hardware setting difference. The primary default-waitstate reference remains protected; this is a separate measured configuration.')
    (case/'waitstate-control-binding-audit.json').write_text(json.dumps(result,indent=2));print(result['status'])
    return result


if __name__=='__main__':main()
