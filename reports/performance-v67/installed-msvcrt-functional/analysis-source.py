"""Decide the source-bound, finite installed-CRT diagnostic without promotion."""
import hashlib
import json
import struct
import sys
from pathlib import Path
from io_patterns_v66 import fnv
from matched_api_timing_v67 import words
from perf_storage_v59 import locked_read
from qualify_reference_v67 import qualify
from recover_windows_v57x import FAT16
from v67_common import OUT,WORK,sha


def main(number=21):
    case=OUT/'original-boot'/f'run{number:02d}';b=json.loads((case/'build.json').read_text())
    assert b['installed_source_SHA256']=='0a94de325d750e80463ea40e2731177f0f192fd1d7ce5807b185bb34f62af3f3'
    assert not b['has_timed_work'] and not b['timing_measurements']
    stages=[];final_rows=None
    for path in sorted(case.glob('checkpoint-*.json'),key=lambda p:int(p.stem.split('-')[-1])):
        c=json.loads(path.read_text());phase=c['phase']['values'];rows=[words(x) for x in c['rows']]
        bound=(c['source_payload_SHA256']==b['exe_sha256'] and c['all_RAM_record_checksums_valid']
               and c['RAM_roundtrip_verified'] and all(w['matches'] for w in c['images']+c['kernel_live_windows']+c['additional_live_windows']))
        stages.append(dict(phase=phase[1],failures=phase[7],source_bound=bound,
                           stored48_exact=c['raw_disk']['all_expected_files_exact'],SHA256=sha(path)))
        if phase[1]==3:final_rows=rows
    result=dict(status='INSTALLED_CRT_FUNCTIONAL_PARTIAL',stages=stages,
                binary_on_disk_modified=False,system_integration_admitted=False,
                performance_measured=False,global_memory_exception_entry_contract_certified=False)
    variants=[]
    if final_rows:
        rows=final_rows
        for v in [0,1]:
            direct,api,threads=rows[2+v],rows[6+v],rows[4+v]
            repairs=[rows[10+v*2+t] for t in [0,1]]
            domains=[rows[20+v],rows[22+v]]
            stacks=(len(set(threads[21:25]))==4 and all(sp>=limit+4096 for sp,limit in zip(threads[21:25],threads[25:29]))
                    and all(d[1]>=d[2]+4096 and d[3]==0x1000 and d[4]==4 and d[5]==0x20000 for d in domains))
            passed=(direct[1]==11 and direct[2]==516 and direct[3]==0
                    and api[1]==12 and api[2]==32 and api[3]==0
                    and threads[1]==13 and threads[2]==4096 and threads[3]==0 and threads[4]<4
                    and threads[5:13]==[0]*8 and threads[13:17]==[1024]*4 and threads[17:21]==[0]*4
                    and all(r[1]==14 and r[2]==t and r[3]==r[4]==0 and r[5]==1 and r[6]==t for t,r in enumerate(repairs))
                    and stacks)
            variants.append(dict(variant=v,pass_functional_threads_code_AV_and_TF=passed,
                                 direct_cases=direct[2],direct_errors=direct[3],public_API_cases=api[2],public_API_errors=api[3],
                                 threads=threads,private_stack_domains=domains,private_committed_stack_gate=stacks,
                                 code_fetch_fault_and_one_step_records=repairs))
        result.update(variants=variants,original_hot_and_cold_restored=rows[0][2:4]==rows[0][4:6],
                      baseline_hashes_match=all(rows[a][column]==rows[b_][column] for a,b_,column in [(2,3,4),(6,7,4),(4,5,29)]),
                      installed_module_base=rows[0][1])
    host_path=case/'result.json'
    if host_path.exists():
        host=json.loads(host_path.read_text());assert (WORK/'disk.img').stat().st_mtime_ns<=host_path.stat().st_mtime_ns,'Slot reused; inspect CAS instead'
        with locked_read(WORK/'disk.img'):
            gate=qualify(WORK/'disk.img');fs=FAT16(WORK/'disk.img')
            try:
                data=fs.content(b['durable_journal']) if b['durable_journal'] in fs.files else b''
                dlls={n:hashlib.sha256(fs.content('/WINNT.1/SYSTEM32/'+n)).hexdigest() for n in ['KERNEL32.DLL','CRYPT32.DLL','MSVCRT.DLL']}
            finally:fs.close()
        records=[list(struct.unpack_from('<32I',data,at)) for at in range(0,len(data)-127,128)]
        valid=(len(data)%128==0 and len(records)==12 and all(r[0]==0x67c7f021 and not r[6] and fnv(struct.pack('<31I',*r[:31]))==r[31] for r in records))
        order=[(r[1],r[2],r[3]) for r in records]
        expected=[(1,0,0)]+[(stage,v,test) for v in [0,1] for stage,test in [(11,0),(12,0),(13,0),(14,0),(14,1)]]+[(40,0,0)]
        journal_pass=(valid and order==expected and all((r[4]==516 and r[5]==0) if r[1]==11 else (r[4]==32 and r[5]==0) if r[1]==12 else (r[4]<4 and r[5]==0) if r[1]==13 else (r[4]==0 and r[5]==(1|(r[3]<<16))) if r[1]==14 else r[4]==0 for r in records))
        dll_pass=dlls==dict(zip(['KERNEL32.DLL','CRYPT32.DLL','MSVCRT.DLL'],[
            'a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6',
            'a2c3201f1d6a04ef3e7ad39935c236d84fdd0e27b3aa71fa68224efdd6e1c6e8',b['installed_source_SHA256']]))
        cert_path=case/'native-clean-shutdown-qualified.json';cert=json.loads(cert_path.read_text()) if cert_path.exists() else {}
        native=(cert.get('observed') and cert.get('kernel_shutdown_observed') and cert.get('filesystem_clean_mark') and len(cert.get('evidence',[]))==3
                and all(e.get('HAL_HLT') and not e.get('IF_enabled') and e.get('bugcheck')==[0]*5 and e.get('native_safe_shutdown_phrase_region_matches') for e in cert.get('evidence',[]))
                and (not cert.get('Event6006_required',True) or cert.get('Event6006_present_after_emulator_close')))
        receipt=json.loads(Path(b['configuration_receipt']).read_text());plan=json.loads((case/'plan.json').read_text())
        profile=(sha(b['configuration_receipt'])==b['configuration_receipt_SHA256'] and receipt['changed_keys']==['Machine.cpu_waitstates'] and plan['config_SHA256']==receipt['after_file_SHA256']
                 and sha(receipt['measurement_profile_qualification'])==receipt['measurement_profile_qualification_SHA256'])
        source_bindings=(sha(b['wrapper_check'])==b['wrapper_check_SHA256'] and all(sha(p)==h for p,h in b['prerequisite_proofs'].items()))
        passed=(host['status']=='COMPLETED_NATIVE_SHUTDOWN' and host.get('all_expected_phases_observed')
                and [s['phase'] for s in stages]==[2,4,3] and all(s['source_bound'] and not s['failures'] and s['stored48_exact'] for s in stages)
                and final_rows and len(variants)==2 and all(v['pass_functional_threads_code_AV_and_TF'] for v in variants)
                and result['original_hot_and_cold_restored'] and result['baseline_hashes_match'] and result['installed_module_base']==0x78000000
                and journal_pass and dll_pass and gate['status']=='PASS_REFERENCE_GATES' and native and profile and source_bindings)
        result.update(status='INSTALLED_CRT_CONTROLLED_FUNCTIONAL_THREADS_CODEFAULT_TF_NATIVE_PASS' if passed else 'INSTALLED_CRT_FUNCTIONAL_INCOMPLETE_OR_FAILED',
                      host_result=host,post_close_storage=gate,system_DLL_SHA256=dlls,system_DLLs_unchanged=dll_pass,
                      durable_journal=dict(path=b['durable_journal'],bytes=len(data),records=len(records),valid=valid,expected_order=order==expected,pass_all=journal_pass,raw_records=records),
                      native_certificate_valid=bool(native),native_certificate_SHA256=sha(cert_path) if cert_path.exists() else None,
                      Event6006_required_by_existing_contract=cert.get('Event6006_required',True),fresh_Event6006_observed=cert.get('Event6006_present_after_emulator_close',False),
                      qualified_measurement_profile_bound=profile,prerequisite_proofs_and_wrapper_bound=source_bindings,
                      remaining=['General guard/data-fault and externally observed private-stack cases not certified.',
                                 'Arbitrary computed entries and external PDB stack walking not certified.',
                                 'No timing campaign, system DLL integration or prolonged modified-system stability yet.'])
    dest=case/'installed-msvcrt-functional-analysis.json';assert not dest.exists(),'Preserve previous analysis'
    dest.write_text(json.dumps(result,indent=2));print(result['status']);return result


if __name__=='__main__':main(int(sys.argv[1]) if len(sys.argv)>1 else 21)
