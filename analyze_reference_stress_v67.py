"""Qualify the complete corrected cold/warm campaign, never a partial checkpoint."""
import hashlib,json,struct,sys
from v67_common import *
from io_patterns_v66 import fnv,inspect_disk
from recover_windows_v57x import FAT16
from qualify_reference_v67 import qualify
from perf_storage_v59 import locked_read

def worker_hashes():
    result=[]
    for j in range(4):
        x=(0x67ab1234+j*0x11111111)&0xffffffff
        for i in range(65536):x=((x^i)*16777619)&0xffffffff
        result.append(x)
    return result

def main(number):
    case=OUT/'original-boot'/f'run{number:02d}';build=json.loads((case/'build.json').read_text());stages=[];expected_hashes=worker_hashes()
    for path in sorted(case.glob('checkpoint-*.json'),key=lambda p:int(p.stem.split('-')[-1])):
        c=json.loads(path.read_text());d=c['thread_and_file_diagnostics'];phase=c['phase']['values'];r=c['stress_rows'][0]
        thread_ok=0<=d[24]<4 and d[32:36]==[0]*4 and d[40:44]==[0]*4 and d[44:48]==[65536]*4 and d[48:52]==expected_hashes and d[52:56]==[0x67c001ed]*4
        row=lambda n:r['field'+str(n)]
        item=dict(checkpoint=c['number'],phase=phase[1],creation=phase[5:7],sequence=c['baseline'][1],failures=phase[7],threads_pass=thread_ok,wait_all=d[24],stored48_exact=c['raw_disk'].get('all_expected_files_exact',False),source_bound=c['source_payload_SHA256']==build['exe_sha256'] and c['all_RAM_record_checksums_valid'] and all(x['matches'] for x in c['images']) and all(x['matches'] for x in c['kernel_live_windows']),native_bootexecute_exact=c['native_maintenance'][11]==1)
        if phase[1] in [2,3]:
            errors={str(k):row(k) for k in [15,17,19,20,22,26]};counts={str(k):row(k) for k in [14,16,18,21,24,25,27]}
            item.update(stress_errors=errors,stress_counts=counts,prolonged_load_pass=not any(errors.values()) and counts['27']>=600000 and counts['21']==1 and all(counts[str(k)]>0 for k in [14,16,18,24,25]),file_roundtrip_pass=d[56:60]==[0]*4 and d[60]==16 and d[61]==item['sequence'])
        stages.append(item)
    result=dict(status='PARTIAL_NOT_QUALIFIED',stages=stages,source_payload_SHA256=build['exe_sha256'],native_reboot_qualified=False,protected_reference_attached=False,additional_full_RAW_created=False,performance_optimization_admitted=False)
    final=case/'result.json'
    if final.exists():
        host=json.loads(final.read_text());result['host_result']=host
        complete=host['status']=='COMPLETED_NATIVE_SHUTDOWN' and host.get('all_expected_phases_observed') and [s['phase'] for s in stages]==[1,2,1,3]
        if complete:
            assert (WORK/'disk.img').stat().st_mtime_ns<=final.stat().st_mtime_ns,'WORK was reused after this result; inspect its preserved CAS instead'
            with locked_read(WORK/'disk.img'):
                marker=build.get('marker_letter','R');assert marker in ['R','J']
                io_file=build.get('independent_persistence_file','B67SIO.BIN');assert io_file==('B67JIO.BIN' if marker=='J' else 'B67SIO.BIN')
                gate=qualify(WORK/'disk.img');raw=inspect_disk(WORK/'disk.img');fs=FAT16(WORK/'disk.img')
                try:
                    markers=[]
                    for seq in [2,3]:
                        name=f'/B67{marker}00{seq}.BIN';data=fs.content(name);words=struct.unpack('<32I',data);markers.append(dict(path=name,valid=len(data)==128 and words[0]==0x66ba5001 and words[1]==seq and words[3]==0 and words[31]==fnv(data[:124]),SHA256=hashlib.sha256(data).hexdigest()))
                    data=fs.content('/'+io_file);expected=b''.join(struct.pack('<I',(0x67abcdef+i*0x9e3779b9)&0xffffffff) for i in range(16384));persistent_exact=data==expected
                finally:fs.close()
            boots=stages[0]['creation']==stages[1]['creation'] and stages[2]['creation']==stages[3]['creation'] and stages[0]['creation']!=stages[2]['creation'] and [s['sequence'] for s in stages]==[2,2,3,3]
            passed=boots and gate['status']=='PASS_REFERENCE_GATES' and raw['all_expected_files_exact'] and all(m['valid'] for m in markers) and persistent_exact and all(s['failures']==0 and s['threads_pass'] and s['stored48_exact'] and s['source_bound'] and s['native_bootexecute_exact'] for s in stages) and all(s.get('prolonged_load_pass',False) and s.get('file_roundtrip_pass',False) for s in stages if s['phase'] in [2,3])
            result.update(status='PASS_PROLONGED_REFERENCE_COLD_WARM_NATIVE_STOP_AND_PERSISTENCE' if passed else 'FAIL_FULL_REFERENCE_QUALIFICATION',native_reboot_qualified=boots,native_shutdown=host['native_shutdown'],post_close_reference_gates=gate,stored48_post_close=raw,boot_markers=markers,persistent64KiB_exact=persistent_exact)
    (case/'reference-stress-analysis.json').write_text(json.dumps(result,indent=2));print('REFERENCE_STRESS_ANALYSIS',result['status'],len(stages),'checkpoints',flush=True)
    return result

if __name__=='__main__':main(int(sys.argv[1]))
