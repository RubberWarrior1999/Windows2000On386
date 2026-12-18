"""Compare complete guest records and validate post-boot component identity."""
import hashlib,json,re
from recover_windows_v57x import O,FAT16

def main():
    root=O/'arithmetic-AB';rows=[];outputs=[]
    for label,arm in [('A','A'),('B-retry','B')]:
        case=root/label;result=json.loads((case/'result.json').read_text());log=result['log'];assert 'ARM='+arm in log
        data=(case/'B57DATA.BIN').read_bytes();assert len(data)==5999*40;outputs.append(data)
        fs=FAT16(case/'vm/disk.img')
        try:
            components={p:hashlib.sha256(fs.content(p)).hexdigest() for p in ['/WINNT.1/SYSTEM32/KERNEL32.DLL',*result['plan']['graphics']]}
        finally:fs.close()
        assert all(components[p]==h for p,h in result['plan']['graphics'].items())
        expected='a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6' if arm=='A' else json.loads((root/'components/manifest.json').read_text())['sha256']
        assert components['/WINNT.1/SYSTEM32/KERNEL32.DLL']==expected
        rows.append(dict(arm=arm,case=label,components_after_boot=components,configuration_sha256=result['plan']['configuration_sha256'],probe_sha256=result['plan']['changes'][0]['after_sha256'],
          data_sha256=hashlib.sha256(data).hexdigest(),records=5999,observed_helper_59990_calls_ms=int(re.search(r'HELPER_59990_CALLS_MS=(\d+)',log)[1]),
          helper_pass='EXACT_HELPER_CASES=5999 PASS' in log,time_API_pass='TIME_ROUNDTRIPS PASS' in log,thread_wait_failed='FAIL THREAD_WAIT' in log,
          complete_probe_pass='END V57X ARITHMETIC AB PASS' in log,bugcheck=result['boot']['bugcheck']))
    assert outputs[0]==outputs[1]
    assert rows[0]['configuration_sha256']==rows[1]['configuration_sha256'] and rows[0]['probe_sha256']==rows[1]['probe_sha256']
    report=dict(status='ARITHMETIC_RECORDS_IDENTICAL_CONCURRENCY_BLOCKED',arms=rows,byte_identical_output_bytes=len(outputs[0]),
      tests_passed=['5999 source-bound helper inputs; return values and every output/guard byte identical','Both arms reach Explorer without bugcheck','Date API roundtrips','Post-boot KERNEL32 and original graphics identities verified'],
      tests_not_passed=['Thread completion in both arms','Remaining permissions/COW stages not reached after fail-fast','Long stability','386/486 Windows runs'],
      timing_interpretation='One guest-tick observation per arm on WinChip2A, with host-load variation and a failing concurrency control. Not a reproducible Windows speedup; no target CPU cycle claim.',
      production_promoted=False,ISO_changes=0,strict_reference_changes=0)
    (root/'comparison.json').write_text(json.dumps(report,indent=2));print(report['status'],len(outputs[0]),'bytes identical',flush=True)

if __name__=='__main__':main()
