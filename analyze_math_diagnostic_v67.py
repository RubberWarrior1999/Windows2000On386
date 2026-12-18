"""Original-only diagnostic decision; never admit timing or code changes here."""
import json
import struct
import sys
from matched_api_timing_v67 import words
from recover_windows_v57x import FAT16
from qualify_reference_v67 import qualify
from io_patterns_v66 import fnv
from v67_common import OUT, WORK, sha
from perf_storage_v59 import locked_read


def main(number):
    case=OUT/'original-boot'/f'run{number:02d}'
    build=json.loads((case/'build.json').read_text())
    assert build['family']=='public-api-diagnostic' and not build['code_alternatives_applied']
    assert (case/'result.json').exists(),'Read the disk only after the owned VM has ended'
    host=json.loads((case/'result.json').read_text())
    stages=[]
    for path in sorted(case.glob('checkpoint-*.json'),key=lambda p:int(p.stem.split('-')[-1])):
        c=json.loads(path.read_text());r=[words(x) for x in c['rows']]
        bound=(c['source_payload_SHA256']==build['exe_sha256'] and c['all_RAM_record_checksums_valid']
               and c['RAM_roundtrip_verified'] and all(w['matches'] for w in c['images']+c['kernel_live_windows']+c['additional_live_windows']))
        stage=dict(checkpoint=c['number'],phase=c['phase']['values'][1],failures=c['phase']['values'][7],
                   source_bound=bound,checkpoint_SHA256=sha(path))
        if stage['phase']==3:
            witnesses=[]
            for divisor,offset,slot in [(10,4,0),(100,12,1)]:
                q,rem,initial,flags=r[1][offset+1:offset+5]
                witnesses.append(dict(divisor=divisor,count=r[1][slot+1],case=r[1][25+slot],
                                      quotient=q,remainder=rem,input=initial,EFlags=flags,
                                      domain_pass=q*divisor+rem==initial and rem<divisor))
            stage.update(wait_status=r[0][10],wait_GetLastError=r[0][11],thread_exit_code=r[0][12],
                         GetExitCodeThread_succeeded=bool(r[0][13]),completed_cases=r[0][19],
                         main_stack_margin=r[0][24],worker_stack_margin=r[1][21],witnesses=witnesses,
                         worker_completed=r[0][10]==0 and r[0][12]==0 and bool(r[0][13]) and r[0][19]==37,
                         requested_case7_coverage=all(x['count']==1 and x['case']==7 and x['domain_pass'] for x in witnesses))
        stages.append(stage)
    assert (WORK/'disk.img').stat().st_mtime_ns<=(case/'result.json').stat().st_mtime_ns,'WORK was reused; inspect the archived CAS'
    with locked_read(WORK/'disk.img'):
        fs=FAT16(WORK/'disk.img')
        try:
            path=build['durable_journal']
            data=fs.content(path) if path in fs.files else b''
        finally:fs.close()
        gate=qualify(WORK/'disk.img')
    records=[list(struct.unpack_from('<32I',data,at)) for at in range(0,len(data)-127,128)]
    journal_valid=bool(records) and len(data)%128==0 and all(r[0]==0x67d1a901 and fnv(struct.pack('<31I',*r[:31]))==r[31] for r in records)
    after=[r[2] for r in records if r[1]==21]
    final=next((s for s in stages if s['phase']==3),{})
    passed=(host['status']=='COMPLETED_NATIVE_SHUTDOWN' and [s['phase'] for s in stages]==[2,3]
            and all(s['source_bound'] and s['failures']==0 for s in stages)
            and final.get('worker_completed',False) and final.get('requested_case7_coverage',False)
            and final.get('main_stack_margin',0)>=4096 and final.get('worker_stack_margin',0)>=4096
            and journal_valid and after==list(range(37)) and gate['status']=='PASS_REFERENCE_GATES')
    result=dict(status='ORIGINAL_API_DIAGNOSTIC_PASS' if passed else 'ORIGINAL_API_DIAGNOSTIC_INCOMPLETE_OR_FAILED',
                stages=stages,host_result=host,journal=dict(path=path,bytes=len(data),valid=journal_valid,
                records=records,recorded_wait_events=[r[:8] for r in records if r[1]==30],
                recorded_exception_or_failure_events=[r[:8] for r in records if r[1] in [90,91,99]]),
                post_close_storage=gate,performance_observations=0,code_alternatives_applied=False,
                global_optimization_admitted=False,causal_RF_regression_proven=False)
    (case/'math-diagnostic-analysis.json').write_text(json.dumps(result,indent=2))
    print(result['status'],flush=True)
    return result


if __name__=='__main__':main(int(sys.argv[1]))
