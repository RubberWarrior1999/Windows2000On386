"""Read-only state/clock comparison; no causal or optimization promotion."""
import json
import struct
import sys
from analyze_calibration_v67 import main as calibration
from recover_windows_v57x import FAT16
from qualify_reference_v67 import qualify
from perf_storage_v59 import locked_read
from io_patterns_v66 import fnv
from v67_common import OUT,WORK,sha


def main(number):
    case=OUT/'original-boot'/f'run{number:02d}'
    build=json.loads((case/'build.json').read_text());assert build['capture_emulator_prefetch']
    clock=calibration(number);binding=json.loads((case/'emulator-prefetch-binary-binding.json').read_text())
    stages=[];by_owner={}
    for path in sorted(case.glob('checkpoint-*.json'),key=lambda p:int(p.stem.split('-')[-1])):
        c=json.loads(path.read_text());state=c['emulator_prefetch'];phase=c['phase']['values'];key=tuple(phase[5:7])
        bound=(state['code_and_relocation_verified'] and not state['memory_written']
               and state['global_RVA']==binding['global_RVA']
               and c['emulator_SHA256']==binding['exe_SHA256']
               and struct.unpack('<i',bytes.fromhex(state['raw_hex']))[0]==state['value']
               and c['source_payload_SHA256']==build['exe_sha256']
               and c['all_RAM_record_checksums_valid'] and c['RAM_roundtrip_verified']
               and all(x['matches'] for x in c['images']+c['kernel_live_windows']))
        stages.append(dict(checkpoint=c['number'],phase=phase[1],creation=key,failures=phase[7],
                           interpreter_prefetch_cycles=state['value'],source_bound=bound,
                           native_Autochk=c['native_maintenance'][11]==1,
                           stored48_exact=c['raw_disk']['all_expected_files_exact'],SHA256=sha(path)))
        by_owner.setdefault(key,[]).append(state['value'])
    values=[dict(creation=k,values=v,constant_at_both_checkpoints=len(set(v))==1) for k,v in by_owner.items()]
    result=dict(status='PREFETCH_PROBE_PARTIAL',stages=stages,per_boot=values,
                clock_analysis=clock['status'],warm_over_cold=clock['warm_over_cold'],
                prefetch_change_observed=(len(values)==2 and len(set(values[0]['values']))==1
                    and len(set(values[1]['values']))==1 and values[0]['values'][0]!=values[1]['values'][0]),
                cause_is_not_established_by_correlation=True,emulator_or_firmware_modified=False,
                global_timer_modified=False,optimization_admitted=False)
    final=case/'result.json'
    if final.exists():
        host=json.loads(final.read_text());result['host_result']=host
        complete=(host['status']=='COMPLETED_NATIVE_SHUTDOWN' and host.get('all_expected_phases_observed')
                  and [s['phase'] for s in stages]==[1,2,1,3] and len(by_owner)==2
                  and all(s['failures']==0 and s['source_bound'] and s['native_Autochk'] and s['stored48_exact'] for s in stages))
        if complete:
            assert (WORK/'disk.img').stat().st_mtime_ns<=final.stat().st_mtime_ns,'WORK has been reused; inspect CAS'
            with locked_read(WORK/'disk.img'):
                gate=qualify(WORK/'disk.img');fs=FAT16(WORK/'disk.img')
                try:
                    marker_pass=True
                    for seq in [2,3]:
                        data=fs.content(f'/B67T00{seq}.BIN');v=struct.unpack('<32I',data)
                        marker_pass=marker_pass and len(data)==128 and v[0]==0x66ba5001 and v[1]==seq and v[3]==0 and fnv(data[:124])==v[31]
                    data=fs.content('/B67TIO.BIN')
                    expected=b''.join(struct.pack('<I',(0x67abcdef+i*0x9e3779b9)&0xffffffff) for i in range(16384))
                    persistent=data==expected
                finally:fs.close()
            passed=(gate['status']=='PASS_REFERENCE_GATES' and marker_pass and persistent
                    and clock['status']=='TWO_BOOT_CALIBRATION_DATA_PASS')
            result.update(status='PREFETCH_CLOCK_PROBE_NATIVE_AND_STORAGE_PASS' if passed else 'PREFETCH_PROBE_QUALIFICATION_FAILED',
                          post_close_storage=gate,new_markers_valid=marker_pass,persistent64KiB_exact=persistent)
    (case/'prefetch-state-analysis.json').write_text(json.dumps(result,indent=2))
    print(result['status'],flush=True)
    return result


if __name__=='__main__':main(int(sys.argv[1]))
