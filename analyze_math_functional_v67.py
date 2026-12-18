"""Decide the finite functional comparison, with no performance admission."""
import json
import hashlib
import struct
import sys
from io_patterns_v66 import fnv
from matched_api_timing_v67 import words
from perf_storage_v59 import locked_read
from qualify_reference_v67 import qualify
from recover_windows_v57x import FAT16
from v67_common import OUT,WORK,sha


def main(number):
    case=OUT/'original-boot'/f'run{number:02d}'
    build=json.loads((case/'build.json').read_text())
    assert build['family']=='public-api-diagnostic' and build['code_alternatives_applied']
    assert not build['timing_measurements'] and not build['candidates_combined']
    stages=[];final_rows=None
    for path in sorted(case.glob('checkpoint-*.json'),key=lambda p:int(p.stem.split('-')[-1])):
        c=json.loads(path.read_text());rows=[words(x) for x in c['rows']]
        bound=(c['source_payload_SHA256']==build['exe_sha256'] and c['all_RAM_record_checksums_valid']
               and c['RAM_roundtrip_verified'] and all(w['matches'] for w in c['images']+c['kernel_live_windows']+c['additional_live_windows']))
        phase=c['phase']['values'][1]
        stages.append(dict(number=c['number'],phase=phase,failures=c['phase']['values'][7],
                           source_bound=bound,
                           stored48_exact=c['raw_disk']['all_expected_files_exact'],SHA256=sha(path)))
        if phase==3:final_rows=rows
    result=dict(status='MATH_FUNCTIONAL_PARTIAL',stages=stages,
                performance_measurements=0,global_optimization_admitted=False,
                system_integration_admitted=False,candidates_combined=False,
                fault_recovery_and_concurrency_not_certified=True,
                causal_RF_regression_proven=False)
    if final_rows is not None:
        rows=final_rows;variants=[]
        for variant in range(3):
            row=rows[1+variant];witnesses=[]
            for slot,offset,divisor in [(0,4,10),(1,12,100)]:
                q,rem,initial,flags=row[offset+1:offset+5]
                witnesses.append(dict(divisor=divisor,count=row[slot+1],case=row[25+slot],
                                      quotient=q,remainder=rem,input=initial,EFlags=flags,
                                      domain_pass=q*divisor+rem==initial and rem<divisor,
                                      first_instruction_steps=row[27+slot]))
            cases=[]
            for index in range(38):
                record=rows[4+index];at=1+variant*5
                n,error,digest,test,mismatches=record[at:at+5]
                cases.append(dict(index=index,case=test,returned=n,last_error=error,buffer_FNV=digest,
                                  accumulated_mismatches=mismatches,
                                  original_return_matches=n==record[1],
                                  relevant_error_matches=bool(n) or error==record[2],
                                  original_full_buffer_hash_matches=digest==record[3]))
            valid=(row[29]==0 and row[30]==0 and row[4]==0 and row[17]==38 and row[21]>=4096
                   and all(w['count']==1 and w['case']==7 and w['domain_pass'] and w['first_instruction_steps']==1 for w in witnesses)
                   and all(c['case']==(c['index']-1 if c['index'] else 7) and not c['accumulated_mismatches']
                           and c['original_return_matches'] and c['relevant_error_matches'] and c['original_full_buffer_hash_matches'] for c in cases))
            variants.append(dict(variant=variant,pass_functional_and_one_step_debug=valid,
                                 wait_status=row[29],thread_exit=row[30],completed_calls=row[17],
                                 worker_stack_margin=row[21],witnesses=witnesses,cases=cases,
                                 post_first_instruction_registers=rows[42+variant]))
        result['variants']=variants
    final=case/'result.json'
    if final.exists():
        host=json.loads(final.read_text());result['host_result']=host
        assert (WORK/'disk.img').stat().st_mtime_ns<=final.stat().st_mtime_ns,'WORK reused; inspect CAS'
        with locked_read(WORK/'disk.img'):
            gate=qualify(WORK/'disk.img');fs=FAT16(WORK/'disk.img')
            try:
                path=build['durable_journal'];data=fs.content(path) if path in fs.files else b''
                system_DLLs={n:hashlib.sha256(fs.content('/WINNT.1/SYSTEM32/'+n)).hexdigest()
                             for n in ['KERNEL32.DLL','CRYPT32.DLL','MSVCRT.DLL']}
            finally:fs.close()
        records=[list(struct.unpack_from('<32I',data,at)) for at in range(0,len(data)-127,128)]
        valid_journal=(bool(records) and len(data)%128==0 and len(records)<=build['journal_max_normal_records']
                       and all(r[0]==0x67d1a902 and fnv(struct.pack('<31I',*r[:31]))==r[31] for r in records))
        calls=[[r[3] for r in records if r[1]==21 and r[2]==variant] for variant in range(3)]
        negative=[r[:8] for r in records if r[1] in [90,99]]
        waits=[r for r in records if r[1]==30]
        journal_pass=(valid_journal and len(records)==236 and records[0][1]==1 and records[-1][1]==40
                      and records[0][4]==records[-1][4]==0
                      and calls==[[7]+list(range(37))]*3 and not negative
                      and [r[2] for r in waits]==[0,1,2] and all(r[4]==r[5]==0 for r in waits))
        profile_pass=True
        if build.get('configuration_receipt'):
            receipt_path=build['configuration_receipt'];receipt=json.loads(open(receipt_path).read())
            qualification=receipt['measurement_profile_qualification'];q=json.loads(open(qualification).read())
            plan=json.loads((case/'plan.json').read_text())
            profile_pass=(sha(receipt_path)==build['configuration_receipt_SHA256']
                          and sha(qualification)==receipt['measurement_profile_qualification_SHA256']
                          and q['status']=='WAITSTATE_CONTROL_BINDING_AND_HOST_PROFILE_PASS'
                          and receipt['changed_keys']==['Machine.cpu_waitstates']
                          and plan['config_SHA256']==receipt['after_file_SHA256'])
        unchanged=(system_DLLs==dict(zip(['KERNEL32.DLL','CRYPT32.DLL','MSVCRT.DLL'],[
                   'a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6',
                   'a2c3201f1d6a04ef3e7ad39935c236d84fdd0e27b3aa71fa68224efdd6e1c6e8',
                   '0a94de325d750e80463ea40e2731177f0f192fd1d7ce5807b185bb34f62af3f3'])))
        passed=(host['status']=='COMPLETED_NATIVE_SHUTDOWN' and host.get('all_expected_phases_observed')
                and [s['phase'] for s in stages]==[2,4,5,3]
                and all(s['source_bound'] and not s['failures'] and s['stored48_exact'] for s in stages)
                and final_rows is not None and all(v['pass_functional_and_one_step_debug'] for v in result['variants'])
                and journal_pass and profile_pass and unchanged and gate['status']=='PASS_REFERENCE_GATES')
        result.update(status='MATH_FUNCTIONAL_AND_ONE_STEP_DEBUG_PASS' if passed else 'MATH_FUNCTIONAL_INCOMPLETE_OR_FAILED',
                      journal=dict(path=path,bytes=len(data),records=len(records),valid=valid_journal,
                                   case_order=calls,negative_events=negative,raw_records=records),
                      post_close_storage=gate,system_DLL_SHA256=system_DLLs,system_DLLs_unchanged=unchanged,
                      qualified_measurement_profile_bound=profile_pass)
    (case/'math-functional-analysis.json').write_text(json.dumps(result,indent=2))
    print(result['status'],flush=True)
    return result


if __name__=='__main__':main(int(sys.argv[1]))
