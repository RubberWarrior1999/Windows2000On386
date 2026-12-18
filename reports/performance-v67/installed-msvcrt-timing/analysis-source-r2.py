"""Fixed AA policy for one finite actual-installed-source API campaign."""
import hashlib
import json
import struct
import sys
from pathlib import Path
from io_patterns_v66 import fnv
from matched_api_timing_v67 import words,matrix
from perf_storage_v59 import locked_read
from qualify_reference_v67 import qualify
from recover_windows_v57x import FAT16
from v67_common import OUT,WORK,sha


def main(number=22):
    case=OUT/'original-boot'/f'run{number:02d}';b=json.loads((case/'build.json').read_text());dest=case/'installed-msvcrt-cost-analysis.json';assert not dest.exists()
    assert b['loads']==[16384,65536,262144] and b['no_breakpoints_or_TF_in_timing']
    stages=[];boots=[]
    for p in sorted(case.glob('checkpoint-*.json'),key=lambda p:int(p.stem.split('-')[-1])):
        c=json.loads(p.read_text());r=[words(x) for x in c['rows']];extra=c['installed_api_records'];phase=c['phase']['values']
        source=(c['source_payload_SHA256']==b['exe_sha256'] and c['all_RAM_record_checksums_valid'] and c['RAM_roundtrip_verified']
                and all(w['matches'] for w in c['images']+c['kernel_live_windows']+c['additional_live_windows']))
        stages.append(dict(phase=phase[1],creation=phase[5:7],failures=phase[7],source_bound=source,
                           stored48_exact=c['raw_disk']['all_expected_files_exact'],residency_and_stack=r[0][3:8]==[1]*5 and r[0][24]>=4096,SHA256=sha(p)))
        if phase[1]==1 and phase[7]==0:
            priority=extra[3];assert priority[3:5]==[1,1] and priority[5:8]==[128,2,3] and priority[8:10]==priority[1:3]
            assert extra[0][13]==72 and extra[4][6]==extra[5][6]==36
            assert all(row[5]==15 for row in extra[12:84])
            freq=extra[0][1]+(extra[0][2]<<32)
            apis=[]
            for a,name in enumerate(['_controlfp','_control87']):
                meta=extra[4+a];assert meta[1]==0x78000000+([0x1ec9,0x1edf][a]) and meta[5]==a
                costs=matrix(extra[12+a*36:48+a*36],b['loads'],freq,meta[2],True)
                apis.append(dict(name=name,metadata=meta,costs=costs))
            boots.append(dict(creation=phase[5:7],seq=r[0][2],freq=freq,apis=apis,all_functional_rows_valid=True))
    host_path=case/'result.json';assert host_path.exists();host=json.loads(host_path.read_text());assert (WORK/'disk.img').stat().st_mtime_ns<=host_path.stat().st_mtime_ns
    with locked_read(WORK/'disk.img'):
        gate=qualify(WORK/'disk.img');fs=FAT16(WORK/'disk.img');journals=[];markers=[]
        try:
            dlls={n:hashlib.sha256(fs.content('/WINNT.1/SYSTEM32/'+n)).hexdigest() for n in ['KERNEL32.DLL','CRYPT32.DLL','MSVCRT.DLL']}
            for index,seq in enumerate([2,3]):
                path=b['durable_journals'][index];data=fs.content(path) if path in fs.files else b''
                records=[list(struct.unpack_from('<32I',data,k)) for k in range(0,len(data)-127,128)]
                valid=(len(data)%128==0 and len(records)==75 and all(row[0]==0x67c02201 and row[6]==0 and fnv(struct.pack('<31I',*row[:31]))==row[31] for row in records))
                timed=[row for row in records if row[1]==70]
                order=(len(timed)==72 and [row[3] for row in timed]==list(range(12,84)) and [row[4] for row in timed]==[0]*36+[1]*36)
                cw_sw=False
                if len(boots)==2 and valid and order:
                    cw_sw=all(row[8:12]==[boots[index]['apis'][row[4]]['metadata'][3]]*4 and row[12:16]==[boots[index]['apis'][row[4]]['metadata'][4]]*4 and row[5]==0 for row in timed)
                envelope=(valid and [row[1] for row in records]==[1]+[70]*72+[80,40] and records[0][3]==seq and records[0][4]==0 and records[-2][3:6]==[seq,72,0] and records[-1][3:6]==[seq,0,0])
                journals.append(dict(path=path,bytes=len(data),records=len(records),valid=valid,row_order_valid=order,x87_native_CW_status_all_legs_match=cw_sw,pass_all=bool(envelope and order and cw_sw),SHA256=hashlib.sha256(data).hexdigest(),raw_records=records))
                path=b['expected_new_markers'][index];data=fs.content(path) if path in fs.files else b'';valid=False
                if len(data)==128 and len(boots)==2:
                    row=list(struct.unpack('<32I',data));valid=(row[0]==0x67c02200 and row[1]==seq and row[3]==0 and row[4:6]==boots[index]['creation'] and row[6]+(row[7]<<32)==boots[index]['freq'] and row[8]==72 and fnv(data[:124])==row[31])
                markers.append(dict(path=path,bytes=len(data),valid=valid,SHA256=hashlib.sha256(data).hexdigest()))
        finally:fs.close()
    unchanged=dlls==dict(zip(['KERNEL32.DLL','CRYPT32.DLL','MSVCRT.DLL'],['a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6','a2c3201f1d6a04ef3e7ad39935c236d84fdd0e27b3aa71fa68224efdd6e1c6e8',b['installed_source_SHA256']]))
    cert_path=case/'native-clean-shutdown-qualified.json';cert=json.loads(cert_path.read_text()) if cert_path.exists() else {}
    native=(cert.get('observed') and cert.get('kernel_shutdown_observed') and cert.get('filesystem_clean_mark') and len(cert.get('evidence',[]))==3
            and all(e.get('HAL_HLT') and not e.get('IF_enabled') and e.get('bugcheck')==[0]*5 and e.get('native_safe_shutdown_phrase_region_matches') for e in cert.get('evidence',[]))
            and (not cert.get('Event6006_required',True) or cert.get('Event6006_present_after_emulator_close')))
    receipt=json.loads(Path(b['configuration_receipt']).read_text());plan=json.loads((case/'plan.json').read_text())
    profile=(sha(b['configuration_receipt'])==b['configuration_receipt_SHA256'] and receipt['changed_keys']==['Machine.cpu_waitstates'] and plan['config_SHA256']==receipt['after_file_SHA256'] and sha(receipt['measurement_profile_qualification'])==receipt['measurement_profile_qualification_SHA256'])
    prereq=json.loads(Path(b['prerequisite_functional']).read_text())
    bindings=(sha(b['prerequisite_functional'])==b['prerequisite_functional_SHA256'] and prereq['status']=='INSTALLED_CRT_CONTROLLED_FUNCTIONAL_THREADS_CODEFAULT_TF_NATIVE_PASS'
              and sha(b['cost_analyzer_source'])==b['cost_analyzer_source_SHA256'] and sha(b['matched_parser_source'])==b['matched_parser_source_SHA256'] and sha(b['callsite_audit'])==b['callsite_audit_SHA256'])
    complete=(host['status']=='COMPLETED_NATIVE_SHUTDOWN' and host.get('all_expected_phases_observed') and [s['phase'] for s in stages]==[6,1,2,6,1,3]
              and all(s['source_bound'] and not s['failures'] and s['stored48_exact'] and s['residency_and_stack'] for s in stages)
              and len(boots)==2 and [x['seq'] for x in boots]==[2,3] and boots[0]['creation']!=boots[1]['creation']
              and all(j['pass_all'] for j in journals) and all(m['valid'] for m in markers) and unchanged and gate['status']=='PASS_REFERENCE_GATES' and native and profile and bindings)
    decisions={}
    for a,name in enumerate(['_controlfp','_control87']):
        costs=[boot['apis'][a]['costs'] for boot in boots]
        common=[max(x['common_per_operation_interval'][0] for x in costs),min(x['common_per_operation_interval'][1] for x in costs)] if costs else None
        gain=(complete and len(costs)==2 and all(x['all_loads_exceed_AA'] and x['common_interval_nonempty'] for x in costs) and common[0]>0 and common[0]<=common[1])
        decisions[name]=dict(decision=('MEASURED_API_COST_PASS_SYSTEM_CONTRACTS_STILL_SEPARATE' if gain else 'REJECT_MEASURED_PERFORMANCE_ADMISSION') if complete else 'INCOMPLETE_DO_NOT_ADMIT',
                             all_non_timing_campaign_gates=bool(complete),crossboot_common_saved_ticks_per_operation=common,
                             fixed_AA_policy_pass=bool(gain),global_System32_integration_approved=False,actual_file_or_page_reduction_bytes=0)
    shared_gain=complete and all(d['fixed_AA_policy_pass'] for d in decisions.values())
    shared_decision=('MEASURED_SHARED_HELPER_COST_PASS_SYSTEM_GATES_OPEN' if shared_gain else 'REJECT_SHARED_HELPER_PERFORMANCE_ADMISSION') if complete else 'INCOMPLETE_DO_NOT_ADMIT'
    result=dict(status='FINITE_INSTALLED_CRT_COST_CAMPAIGN_DECIDED' if complete else 'INSTALLED_CRT_COST_INCOMPLETE',stages=stages,boots=boots,decisions=decisions,
                shared_helper_decision=shared_decision,both_public_APIs_must_pass_for_shared_replacement=True,
                host_result=host,journals=journals,markers=markers,post_close_storage=gate,system_DLL_SHA256=dlls,system_DLLs_unchanged=unchanged,
                native_certificate_valid=bool(native),Event6006_required=cert.get('Event6006_required',True),fresh_Event6006_observed=cert.get('Event6006_present_after_emulator_close',False),
                qualified_measurement_profile_bound=profile,frozen_source_and_prerequisite_bindings=bindings,
                system_integration_admitted=False,discarded_observations=0,old_private_costs_transferred=False)
    dest.write_text(json.dumps(result,indent=2));print(result['status']);print(json.dumps(decisions));return result


if __name__=='__main__':main(int(sys.argv[1]) if len(sys.argv)>1 else 22)
