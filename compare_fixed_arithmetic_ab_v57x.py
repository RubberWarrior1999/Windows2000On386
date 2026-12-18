"""Final component A/B after correcting the wait-all test oracle."""
import hashlib,json,re
from recover_windows_v57x import O,FAT16

def main():
    root=O/'arithmetic-AB';rows=[];outputs=[]
    for arm in ['A','B']:
        case=root/(arm+'-fixed');result=json.loads((case/'result.json').read_text());log=result['log']
        assert result['status']=='GUEST_COMPONENT_PASS' and 'ARM='+arm in log
        assert all(s in log for s in ['EXACT_HELPER_CASES=5999 PASS','CONCURRENCY PASS','PERMISSIONS PASS','COW PASS','END V57X ARITHMETIC AB PASS'])
        data=(case/'B57DATA.BIN').read_bytes();assert len(data)==239960;outputs.append(data)
        fs=FAT16(case/'vm/disk.img')
        try:identities={p:hashlib.sha256(fs.content(p)).hexdigest() for p in ['/WINNT.1/SYSTEM32/KERNEL32.DLL',*result['plan']['graphics']]}
        finally:fs.close()
        assert all(identities[p]==h for p,h in result['plan']['graphics'].items())
        expected='a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6' if arm=='A' else json.loads((root/'components/manifest.json').read_text())['sha256'];assert identities['/WINNT.1/SYSTEM32/KERNEL32.DLL']==expected
        rows.append(dict(arm=arm,post_boot_components=identities,configuration_sha256=result['plan']['configuration_sha256'],probe_sha256=result['plan']['changes'][0]['after_sha256'],
          output_sha256=hashlib.sha256(data).hexdigest(),helper_calls_timed=59990,guest_elapsed_ms=int(re.search(r'HELPER_59990_CALLS_MS=(\d+)',log)[1]),
          WaitAll_return=int(re.search(r'WAIT_ALL_STATUS=(\d+)',log)[1]),probe_complete=True,Explorer_observed=any(p['name'].lower()=='explorer.exe' for p in result['boot']['processes']),
          post_logon_observation_seconds=result['boot']['logon_subsystem_observed_seconds']))
    assert outputs[0]==outputs[1] and rows[0]['configuration_sha256']==rows[1]['configuration_sha256'] and rows[0]['probe_sha256']==rows[1]['probe_sha256']
    result=dict(status='PASS_WINDOWS_COMPONENT_AB',arms=rows,compared_records=5999,byte_identical_output_bytes=239960,
      false_alarm_resolved='Original oracle incorrectly rejected WAIT_OBJECT_0+1 for wait-all. Both worker exit codes were0 and count8000. Fixed oracle accepts the documented bounded range and checks exit codes.',
      concurrency_permissions_COW_passed=True,graphics='original in both arms',arithmetic='only equal-size DIV10/DIV100 windows in KERNEL32',
      timing='Single guest-tick observations on WinChip2A under varying host load, not a reproducible speedup or target-CPU measurement.',
      remaining=['Long stability','Full Windows boot on Am386 and 486 profiles','Integration obligations for compact 9-byte candidates'],production_promoted=False,ISO_changes=0)
    (root/'comparison-fixed.json').write_text(json.dumps(result,indent=2));print('FIXED WINDOWS COMPONENT AB PASS;239960 bytes identical',flush=True)

if __name__=='__main__':main()
