"""Source-bound finite decisions for the prepared real Windows API consumers."""
import hashlib,json,sys
from pathlib import Path
from v67_common import *
from matched_api_timing_v67 import matrix,words
from analyze_msvcrt_campaign_v66 import functional,stability
from recover_windows_v57x import FAT16
from qualify_reference_v67 import qualify
from perf_storage_v59 import locked_read

def main(number):
    case=OUT/'original-boot'/f'run{number:02d}';build=json.loads((case/'build.json').read_text());family=build.get('family','msvcrt');stages=[]
    assert family in ['msvcrt','crypto-public','remainder-api'] or build.get('additional_record_tables',[{}])[0].get('key')=='remainder_api_records'
    if build.get('additional_record_tables',[{}])[0].get('key')=='remainder_api_records':family='remainder-api'
    for path in sorted(case.glob('checkpoint-*.json'),key=lambda p:int(p.stem.split('-')[-1])):
        c=json.loads(path.read_text());phase=c['phase']['values'];rows=[words(r) for r in c['rows']]
        bound=c['source_payload_SHA256']==build['exe_sha256'] and c['all_RAM_record_checksums_valid'] and c['RAM_roundtrip_verified'] and all(x['matches'] for x in c['images']) and all(x['matches'] for x in c['kernel_live_windows'])
        stage=dict(number=c['number'],phase=phase[1],creation=phase[5:7],failures=phase[7],source_bound=bound,timings={},native_restart_receipt=phase[15]==1)
        if 'baseline' in c:stage['native_boot_sequence']=c['baseline'][1]
        if phase[7]:
            stage.update(functional_pass=False,raw_failure_checkpoint=str(path),raw_failure_checkpoint_SHA256=sha(path),numerical_admission_attempted=False)
            stages.append(stage);continue
        if family=='msvcrt':
            stage['functional_pass']=functional(c['rows']) and 0<=rows[0][29]<4 and all(rows[i][28:30]==[0,0] for i in range(2,6))
            if phase[1] in [6,4,3]:
                clock=rows[10];api=clock[13];assert api in [0,1]
                assert clock[6]==rows[0][2]+build['public_APIs'][api]['RVA'] and clock[7]==1 and clock[14]==1
                name=build['public_APIs'][api]['name'];stage['timings'][name]=matrix(rows[12:],[16384,65536,262144],clock[2]+(clock[3]<<32),clock[11],True)
                stage['actual_x87_CW']=clock[12];stage['public_API_VA']=clock[6]
                if phase[1] in [4,3]:stage['application_stability']=stability(c['rows'][0])
        elif family=='crypto-public':
            if phase[1] in [6,4,3]:
                required=[1,2,7,9,10,15,*range(3,7),*range(11,15)]
                good=all(rows[i][3]==0 for i in required) and rows[1][2]==rows[9][2]==32 and rows[2][2]==rows[10][2]==16 and rows[7][2]==rows[15][2]==8
                good=good and all(rows[i][2]==256 and rows[i][20]>=4096 for i in [*range(3,7),*range(11,15)]) and rows[0][24]>=4096 and all(0<=rows[0][20+i]<4 for i in [0,1])
                retries=[]
                for i in range(16,24):
                    r=rows[i];supported=r[30]==0;passed=supported and r[3]==0 and r[13]==1 and r[14]==(r[6]+1)&0xffffffff and r[16]==r[6]
                    if r[5]:passed=passed and r[15]==(r[7]+1)&0xffffffff and r[17]==r[7]
                    retries.append(dict(row=i,variant=(i-16)//4,case=(i-16)%4,supported=supported,passed=passed,EIP=r[8],EAX=r[9],CF=bool(r[10]&1),access_kind=r[11],fault_address=r[12],repair_count=r[13]))
                stage.update(functional_pass=good,recovery_cases=retries,all_recovery_cases_pass=all(r['passed'] for r in retries))
                historical=[]
                for i in range(24,28):
                    r=rows[i];mode=1+(i-24)%2
                    historical.append(dict(row=i,variant=(i-24)//2,mode=mode,passed=r[1]==9 and r[2]==mode and r[3]==0 and r[13]==1 and r[14]==0x80000000 and r[15]==7 and r[8]==0x7c740000+(0xd570 if mode==1 else 0xd573),EAX=r[9],CF=bool(r[10]&1)))
                debug=[]
                for variant in [0,1]:
                    r=rows[28+variant]
                    debug.append(dict(variant=variant,passed=r[1]==10 and r[2]==1 and r[3]==0 and r[4]==1 and r[10]==2 and r[8]==r[9]==0 and r[5]==0x7c740000+(0xd570 if variant else 0xd56e),step_stop_EIP=r[5],EAX=r[6],CF=bool(r[7])))
                stage.update(historical_following_read_retries=historical,actual_API_debug=debug,historical_and_debug_pass=all(x['passed'] for x in historical+debug))
                t=c['crypto_timing_records'];clock=t[0];assert clock[4]==clock[10] and clock[5]==clock[11] and all(clock[i]>0 for i in [6,7,8,9]) and clock[12:16]==[1]*4
                stage['timings']['duplicate_and_release_certificate']=matrix(t[12:],[256,1024,4096],clock[1]+(clock[2]<<32),2)
                stage['live_system_source_windows_pass']=all(w['matches'] for w in c['additional_live_windows'])
        else:
            t=c['remainder_api_records'];clock=t[4]
            stage['functional_pass']=all(t[i][3]==0 and t[i][20]==37 and t[i][22:24]==[0,0] for i in range(3))
            hits=[t[i][1:3] for i in range(3)];stage['dynamic_hits_by_variant']=hits
            stage['coverage_pass']=all(h==hits[0] for h in hits) and all(v>0 for v in hits[0])
            stage['domain_witnesses_pass']=all(t[i][4]*10+t[i][5]==t[i][6] and t[i][5]<10 and t[i][12]*100+t[i][13]==t[i][14] and t[i][13]<100 for i in range(3))
            assert clock[4:6]==[1,1] and clock[6]>0
            for candidate in [1,2]:
                lo=12+(candidate-1)*36;stage['timings']['remainder'+str(10 if candidate==1 else 100)]=matrix(t[lo:lo+36],[256,1024,4096],clock[1]+(clock[2]<<32),clock[6])
            stage['live_system_source_windows_pass']=all(w['matches'] for w in c['restored_system_windows'])
        stages.append(stage)
    result=dict(status='PARTIAL_NO_ADMISSION',family=family,stages=stages,system_DLLs_replaced=False,production_promoted=False,whole_Windows_savings=None,new_global_optimization_admitted=False)
    final=case/'result.json'
    if final.exists():
        host=json.loads(final.read_text());result['host_result']=host
        complete=host['status']=='COMPLETED_NATIVE_SHUTDOWN' and host.get('all_expected_phases_observed') and [s['phase'] for s in stages]==build['expected_phases'] and all(s['source_bound'] and s['failures']==0 for s in stages)
        half=len(build['expected_phases'])//2
        if complete:
            complete=len({tuple(s['creation']) for s in stages[:half]})==1 and len({tuple(s['creation']) for s in stages[half:]})==1 and stages[0]['creation']!=stages[-1]['creation']
            if family in ['msvcrt','crypto-public']:complete=complete and stages[-1]['native_restart_receipt']
            else:complete=complete and [s['native_boot_sequence'] for s in stages]==[2,2,3,3]
        if complete:
            assert (WORK/'disk.img').stat().st_mtime_ns<=final.stat().st_mtime_ns,'WORK was reused after this result; inspect its preserved CAS instead'
            with locked_read(WORK/'disk.img'):
                gate=qualify(WORK/'disk.img');fs=FAT16(WORK/'disk.img')
                try:
                    hashes={n:hashlib.sha256(fs.content('/WINNT.1/SYSTEM32/'+n)).hexdigest() for n in ['KERNEL32.DLL','CRYPT32.DLL','MSVCRT.DLL']}
                    payloads=[dict(path=e['path'],matches=hashlib.sha256(fs.content(e['path'])).hexdigest()==e['SHA256']) for e in build.get('extra_files',[])]
                finally:fs.close()
            unchanged=hashes=={'KERNEL32.DLL':'a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6','CRYPT32.DLL':'a2c3201f1d6a04ef3e7ad39935c236d84fdd0e27b3aa71fa68224efdd6e1c6e8','MSVCRT.DLL':'0a94de325d750e80463ea40e2731177f0f192fd1d7ce5807b185bb34f62af3f3'}
            runtime=gate['status']=='PASS_REFERENCE_GATES' and unchanged and all(p['matches'] for p in payloads)
            result.update(reference_gates=gate,post_close_system_DLL_hashes=hashes,private_payloads=payloads,runtime_storage_pass=runtime)
            subjects=sorted({name for s in stages for name in s['timings']});decisions={}
            for subject in subjects:
                by_owner={};consistent=True;observations=0
                for s in stages:
                    if subject not in s['timings']:continue
                    observations+=1;key=tuple(s['creation']);value=s['timings'][subject]
                    if key in by_owner and by_owner[key]!=value:consistent=False
                    by_owner[key]=value
                tests=list(by_owner.values())
                clock_set={t['QPC_frequency'] for t in tests}
                intervals=[t['common_per_operation_interval'] for t in tests]
                common=[max(x[0] for x in intervals),min(x[1] for x in intervals)]
                timing_pass=consistent and len(tests)==2 and len(clock_set)==1 and all(t['all_loads_exceed_AA'] and t['common_interval_nonempty'] for t in tests) and common[0]<=common[1]
                semantic=all(s.get('functional_pass',True) for s in stages)
                if family=='crypto-public':semantic=semantic and all(s.get('all_recovery_cases_pass',True) and s.get('live_system_source_windows_pass',True) and s.get('historical_and_debug_pass',True) for s in stages)
                if family=='remainder-api':semantic=semantic and all(s['coverage_pass'] and s['domain_witnesses_pass'] and s['live_system_source_windows_pass'] for s in stages)
                if family=='msvcrt':semantic=semantic and all(s.get('application_stability',{'passed':True})['passed'] for s in stages)
                eligible=runtime and semantic and timing_pass
                status='ELIGIBLE_FOR_ONE_CONSUMER_SCOPED_INTEGRATION' if eligible else 'REJECT_PERFORMANCE_ADMISSION_OR_KEEP_CONDITIONAL'
                if family=='msvcrt':status='NO_SYSTEM_ADMISSION_PRIVATE_IMAGE_MISMATCH' if timing_pass else 'REJECT_PRIVATE_PERFORMANCE_GAIN_NOT_ABOVE_AA_NO_SIZE_UTILITY'
                decisions[subject]=dict(decision=status,functional_gate=semantic,timing_gate=timing_pass,independent_process_boots=len(tests),repeated_snapshots_of_same_matrix=observations-len(tests),repeated_snapshots_consistent=consistent,common_saved_guest_QPC_ticks_per_operation=common,consumer_integration_eligible=eligible and family!='msvcrt',global_System32_integration_approved=False)
            result.update(status='FINITE_CAMPAIGN_DECIDED',decisions=decisions)
    (case/'public-api-analysis.json').write_text(json.dumps(result,indent=2));print('PUBLIC_API_ANALYSIS',family,result['status'],flush=True)
    return result

if __name__=='__main__':main(int(sys.argv[1]))
