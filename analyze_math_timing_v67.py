"""Finite cost decision; a passing cost alone cannot approve integration."""
import hashlib
import json
import struct
import sys
from pathlib import Path
from io_patterns_v66 import fnv
from matched_api_timing_v67 import matrix,words
from perf_storage_v59 import locked_read
from qualify_reference_v67 import qualify
from recover_windows_v57x import FAT16
from v67_common import OUT,WORK,sha


def main(number=19):
    case=OUT/'original-boot'/f'run{number:02d}';b=json.loads((case/'build.json').read_text())
    assert sha(Path(__file__))==b['cost_analyzer_source_SHA256']
    assert sha(b['timing_decision_policy'])==b['timing_decision_policy_SHA256']
    assert b['timing_measurements'] and b['no_breakpoints_or_TF_in_timing']
    assert sha(b['binary_timing_ordering'])==b['binary_timing_ordering_SHA256']
    ordering=json.loads(Path(b['binary_timing_ordering']).read_text())
    assert ordering['status']=='BINARY_PUBLIC_API_AND_QPC_ORDERING_PASS' and ordering['exe_SHA256']==b['exe_sha256']
    assert sha(b['prerequisite_functional'])==b['prerequisite_functional_SHA256']
    assert sha(b['prerequisite_native_followup'])==b['prerequisite_native_followup_SHA256']
    functional=json.loads(Path(b['prerequisite_functional']).read_text())
    native=json.loads(Path(b['prerequisite_native_followup']).read_text())
    assert functional['all_three_variants_pass'] and native['status']=='NATIVE_FOLLOWUP_PASS_RETAINED_FUNCTIONAL_EVIDENCE'
    assert native['parent_functional_evidence_SHA256']==b['prerequisite_functional_SHA256']
    original_analysis=json.loads((OUT/'original-boot/run17/math-functional-analysis.json').read_text())
    expected=original_analysis['variants'][0]['cases'][0]
    stages=[];boots={};consistent=True
    for path in sorted(case.glob('checkpoint-*.json'),key=lambda p:int(p.stem.split('-')[-1])):
        c=json.loads(path.read_text());phase=c['phase']['values'];key=tuple(phase[5:7])
        t=c['remainder_api_records'];r=[words(x) for x in c['rows']]
        valid=(c['source_payload_SHA256']==b['exe_sha256'] and c['all_RAM_record_checksums_valid']
               and c['RAM_roundtrip_verified'] and all(w['matches'] for w in c['images']+c['kernel_live_windows']+c['additional_live_windows'])
               and all(fnv(struct.pack('<31I',*row[:31]))==row[31] for row in t))
        stage=dict(number=c['number'],phase=phase[1],creation=key,failures=phase[7],source_bound=valid,
                   stored48_exact=c['raw_disk'].get('all_expected_files_exact',False),SHA256=sha(path),
                   residency_and_stack=(all(r[0][i]==1 for i in [3,4,5,6]) and r[0][24]>=4096))
        if phase[1] in [1,2,3]:
            clock=t[4];frequency=clock[1]+(clock[2]<<32)
            controlled=(frequency>0 and clock[3]==0x7c570000 and clock[4]==clock[5]==clock[10]==clock[11]==1
                        and clock[12]==3 and clock[13]==72 and clock[6]==expected['returned']
                        and clock[7]==expected['buffer_FNV'] and all(row[5]==15 for row in t[12:84]))
            tests={}
            if controlled:
                for candidate in [1,2]:
                    at=12+(candidate-1)*36;assert all(row[1]==candidate for row in t[at:at+36])
                    tests['remainder'+str(10 if candidate==1 else 100)]=matrix(t[at:at+36],[256,1024,4096],frequency,clock[6])
            stage.update(controlled_matrix=controlled,timings=tests)
            packed=b''.join(struct.pack('<32I',*row) for row in t)
            if key in boots:
                consistent=consistent and boots[key]['table_SHA256']==hashlib.sha256(packed).hexdigest()
            else:boots[key]=dict(creation=key,table_SHA256=hashlib.sha256(packed).hexdigest(),tests=tests,
                                QPC_frequency=frequency,controlled_matrix=controlled)
        stages.append(stage)
    result=dict(status='MATH_COST_CAMPAIGN_PARTIAL',stages=stages,boots=list(boots.values()),
                repeated_snapshots_consistent=consistent,discarded_observations=0,
                functional_evidence_retained=True,separate_native_followup_evidence_retained=True,
                injected_fault_and_real_concurrency_gates_still_open=True,
                global_optimization_admitted=False,consumer_integration_eligible=False,
                timings_are_not_exclusive_cycles_or_whole_Windows_speedup=True)
    final=case/'result.json'
    if final.exists():
        host=json.loads(final.read_text());result['host_result']=host
        complete=(host['status']=='COMPLETED_NATIVE_SHUTDOWN' and host.get('all_expected_phases_observed')
                  and [s['phase'] for s in stages]==[6,1,2,6,1,3] and len(boots)==2 and consistent
                  and all(s['source_bound'] and s['stored48_exact'] and not s['failures'] and s['residency_and_stack'] for s in stages)
                  and all(v['controlled_matrix'] for v in boots.values()))
        if complete:
            assert (WORK/'disk.img').stat().st_mtime_ns<=final.stat().st_mtime_ns,'WORK reused; inspect CAS'
            with locked_read(WORK/'disk.img'):
                gate=qualify(WORK/'disk.img');fs=FAT16(WORK/'disk.img')
                try:
                    journals=[];markers=[]
                    for index,seq in enumerate([2,3]):
                        data=fs.content(b['durable_journals'][index]);rows=[list(struct.unpack_from('<32I',data,at)) for at in range(0,len(data)-127,128)]
                        valid=(len(data)==75*128 and len(rows)==75
                               and all(r[0]==0x67d1a902 and fnv(struct.pack('<31I',*r[:31]))==r[31] for r in rows)
                               and [r[1] for r in rows]==[1]+[70]*72+[80,40]
                               and [r[3] for r in rows[1:73]]==list(range(12,84))
                               and [r[4] for r in rows[1:73]]==[1]*36+[2]*36
                               and all(r[5]==0 for r in rows) and rows[0][3]==rows[-1][3]==seq
                               and rows[0][4]==rows[-1][4]==0 and rows[-2][4]==72)
                        journals.append(dict(path=b['durable_journals'][index],SHA256=hashlib.sha256(data).hexdigest(),valid=valid,records=rows))
                        data=fs.content(b['expected_new_markers'][index]);m=list(struct.unpack('<32I',data)) if len(data)==128 else [0]*32
                        owner=list(boots.values())[index]
                        passed=(len(data)==128 and m[0]==0x67a11900 and m[1]==seq and m[3]==0 and m[8]==72
                                and tuple(m[4:6])==tuple(owner['creation']) and m[6]+(m[7]<<32)==owner['QPC_frequency']
                                and fnv(data[:124])==m[31])
                        markers.append(dict(path=b['expected_new_markers'][index],valid=passed,values=m))
                    DLLs={name:hashlib.sha256(fs.content('/WINNT.1/SYSTEM32/'+name)).hexdigest()
                          for name in original_analysis['system_DLL_SHA256']}
                finally:fs.close()
            receipt=json.loads(Path(b['configuration_receipt']).read_text());plan=json.loads((case/'plan.json').read_text())
            profile=(sha(b['configuration_receipt'])==b['configuration_receipt_SHA256']
                     and plan['config_SHA256']==receipt['after_file_SHA256']
                     and receipt['changed_keys']==['Machine.cpu_waitstates'] and receipt['after']==1
                     and sha(receipt['measurement_profile_qualification'])==receipt['measurement_profile_qualification_SHA256'])
            qualified=(gate['status']=='PASS_REFERENCE_GATES' and all(j['valid'] for j in journals)
                       and all(m['valid'] for m in markers) and DLLs==original_analysis['system_DLL_SHA256'] and profile)
            decisions={}
            for subject in ['remainder10','remainder100']:
                tests=[v['tests'][subject] for v in boots.values()];common=[max(t['common_per_operation_interval'][0] for t in tests),min(t['common_per_operation_interval'][1] for t in tests)]
                passed=(qualified and len({t['QPC_frequency'] for t in tests})==1
                        and all(t['all_loads_exceed_AA'] and t['common_interval_nonempty'] for t in tests)
                        and common[0]<=common[1])
                decisions[subject]=dict(decision='FINITE_COST_PASS_RUNTIME_GATES_STILL_OPEN' if passed else 'REJECT_MEASURED_PERFORMANCE_ADMISSION',
                                        matched_cost_gate=passed,all_non_timing_campaign_gates=qualified,
                                        common_saved_QPC_ticks_per_operation=common,independent_boot_processes=2,
                                        consumer_integration_eligible=False,global_System32_integration_approved=False)
            result.update(status='FINITE_MATH_COST_CAMPAIGN_DECIDED' if qualified else 'MATH_COST_CAMPAIGN_QUALIFICATION_FAILED',
                          decisions=decisions,post_close_storage=gate,journals=journals,markers=markers,
                          system_DLL_SHA256=DLLs,qualified_measurement_profile_bound=profile)
        else:result['status']='MATH_COST_CAMPAIGN_INCOMPLETE_OR_FAILED'
    (case/'math-cost-analysis.json').write_text(json.dumps(result,indent=2));print(result['status'])
    return result


if __name__=='__main__':main(int(sys.argv[1]) if len(sys.argv)>1 else 19)
