"""Boot-first486 decision, separate from prolonged stability and performance."""
import hashlib
import json
import struct
import sys
from analyze_reference_stress_v67 import worker_hashes
from analyze_original_recovery_v66 import animation
from recover_windows_v57x import FAT16
from io_patterns_v66 import fnv, inspect_disk
from qualify_reference_v67 import qualify
from v67_common import OUT, WORK, sha
from perf_storage_v59 import locked_read


def main(number):
    case=OUT/'original-boot'/f'run{number:02d}'
    build=json.loads((case/'build.json').read_text())
    assert build['CPU_profile'] in ['dx2','dx4','am5x86-133','am5x86-160']
    host=json.loads((case/'result.json').read_text())
    stages=[];expected=worker_hashes()
    for path in sorted(case.glob('checkpoint-*.json'),key=lambda p:int(p.stem.split('-')[-1])):
        c=json.loads(path.read_text());d=c['thread_and_file_diagnostics'];phase=c['phase']['values']
        r=c['stress_rows'][0];field=lambda n:r['field'+str(n)]
        threads=(0<=d[24]<4 and d[32:36]==[0]*4 and d[40:44]==[0]*4
                 and d[44:48]==[65536]*4 and d[48:52]==expected and d[52:56]==[0x67c001ed]*4)
        bound=(c['source_payload_SHA256']==build['exe_sha256'] and c['all_RAM_record_checksums_valid']
               and c['RAM_roundtrip_verified'] and all(x['matches'] for x in c['images']+c['kernel_live_windows'])
               and c['actual_CPU']==build['configured_cpu'] and c['boot_timer_period']==50
               and c['emulator_SHA256']=='3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9')
        stage=dict(checkpoint=c['number'],phase=phase[1],creation=phase[5:7],sequence=c['baseline'][1],
                   failures=phase[7],source_bound=bound,threads_pass=threads,
                   stored48_exact=c['raw_disk']['all_expected_files_exact'],
                   native_Autochk=c['native_maintenance'][11]==1,
                   checkpoint_SHA256=sha(path),observed_unix=c['observed_unix'])
        if phase[1] in [2,3]:
            stage['smoke_activity_pass']=(not any(field(k) for k in [15,17,19,20,22,26])
                 and all(field(k)>0 for k in [14,16,18,24,25]) and field(21)==1
                 and field(27)>=build['stability_guest_ms_per_boot'])
            stage['persistence_roundtrip_pass']=d[56:60]==[0]*4 and d[60]==16 and d[61]==stage['sequence']
        stages.append(stage)
    complete=(host['status']=='COMPLETED_NATIVE_SHUTDOWN' and host.get('all_expected_phases_observed')
              and [s['phase'] for s in stages]==[1,2,1,3]
              and [s['sequence'] for s in stages]==[2,2,3,3])
    result=dict(status='CPU_BOOT_INCOMPLETE_OR_FAILED',profile=build['CPU_profile'],stages=stages,
                host_result=host,physical_hardware_certified=False,
                comparative_performance_measured=False,prolonged_stability_certified=False)
    if complete:
        assert (WORK/'disk.img').stat().st_mtime_ns<=(case/'result.json').stat().st_mtime_ns,'WORK was reused; inspect the archived CAS'
        with locked_read(WORK/'disk.img'):
            gate=qualify(WORK/'disk.img',component_overrides=build['component_overrides'])
            raw=inspect_disk(WORK/'disk.img');fs=FAT16(WORK/'disk.img');letter=build['marker_letter']
            try:
                markers=[]
                for seq in [2,3]:
                    name=f'/B67{letter}00{seq}.BIN';data=fs.content(name);v=struct.unpack('<32I',data)
                    markers.append(dict(path=name,SHA256=hashlib.sha256(data).hexdigest(),
                                        valid=len(data)==128 and v[0]==0x66ba5001 and v[1]==seq and v[3]==0 and fnv(data[:124])==v[31]))
                data=fs.content(f'/B67{letter}IO.BIN')
                expected_data=b''.join(struct.pack('<I',(0x67abcdef+i*0x9e3779b9)&0xffffffff) for i in range(16384))
                persistent=data==expected_data
            finally:fs.close()
        boots=(stages[0]['creation']==stages[1]['creation'] and stages[2]['creation']==stages[3]['creation']
               and stages[0]['creation']!=stages[2]['creation'])
        passed=(boots and gate['status']=='PASS_REFERENCE_GATES' and raw['all_expected_files_exact']
                and persistent and all(m['valid'] for m in markers)
                and all(s['source_bound'] and s['failures']==0 and s['threads_pass'] and s['stored48_exact'] and s['native_Autochk'] for s in stages)
                and all(s.get('smoke_activity_pass',False) and s.get('persistence_roundtrip_pass',False) for s in stages if s['phase'] in [2,3]))
        graphics={}
        for key,bounds in [('cold',dict(before=stages[0]['observed_unix'])),
                           ('warm',dict(after=stages[1]['observed_unix'],before=stages[2]['observed_unix']))]:
            try:graphics[key]=animation(case,**bounds)
            except (AssertionError,FileNotFoundError) as error:graphics[key]=dict(inconclusive=str(error))
        animation_pass=all('inconclusive' not in v for v in graphics.values())
        result.update(status=('CPU_BOOT_ANIMATION_NATIVE_STOP_AND_PERSISTENCE_PASS' if animation_pass else 'CPU_BOOT_FUNCTIONAL_PASS_ANIMATION_UNDEROBSERVED') if passed else 'CPU_BOOT_FULL_QUALIFICATION_FAILED',
                      post_close_storage=gate,stored48_post_close=raw,markers=markers,persistent64KiB_exact=persistent,
                      independent_cold_warm_processes=boots,retained_animation=graphics)
    (case/'cpu-boot-analysis.json').write_text(json.dumps(result,indent=2))
    print(result['profile'],result['status'],flush=True)
    return result


if __name__=='__main__':main(int(sys.argv[1]))
